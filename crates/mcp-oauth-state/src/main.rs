use std::fs;
use std::io::Read;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{bail, Context, Result};
use mcp_oauth_state::{Authority, Config, GeodeSource, Grant, SecretSource};
use tiny_http::{Header, Method, Request, Response, Server};
use zeroize::Zeroizing;

fn main() {
    if let Err(error) = run() {
        eprintln!("mcp-oauth-state: {error:#}");
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    let args = Args::parse()?;
    if let Some(upstream) = args.upstream.clone() {
        return serve_forwarder(args, upstream);
    }
    let mut config = Config::new(args.records_root.clone(), args.owner.clone());
    config.book = args.book.clone();
    config.issuer = args.issuer.clone();
    config.audience = args.audience.clone();
    config.resource = args.resource.clone();
    config.key_ref = args.key_ref.clone();
    config.key_purpose = args.key_purpose.clone();
    config.admin_ref = args.admin_ref.clone();
    config.admin_purpose = args.admin_purpose.clone();
    config.access_ttl = args.access_ttl;
    config.refresh_ttl = args.refresh_ttl;
    config.unibus_config = args.unibus_config.clone();
    config.opaque = args.opaque;
    config.admin_hashes = args.admin_hashes.clone();
    config.key_introspect_url = args.key_introspect_url.clone();
    config.key_issuer = args.key_issuer.clone();
    config.key_audience = args.key_audience.clone();
    config.key_resource = args.key_resource.clone();
    if !args.import_states.is_empty() {
        let summary = mcp_oauth_state::import_legacy(&config, &args.import_states)?;
        println!("{}", serde_json::to_string_pretty(&summary)?);
        return Ok(());
    }
    let source = Arc::new(HybridSecrets {
        geode: GeodeSource::new(args.geode_socket.clone()),
        admin_file: args.admin_token_file.clone(),
        admin_ref: args.admin_ref.clone(),
    });
    let authority = Authority::open(config, Box::new(source))?;
    let server = Server::http(&args.listen).map_err(|error| anyhow::anyhow!("{error}"))?;
    eprintln!(
        "mcp-oauth-state authority listen={} records={} issuer={}",
        args.listen,
        args.records_root.display(),
        args.issuer
    );
    for request in server.incoming_requests() {
        if let Err(error) = handle_authority(request, &authority) {
            eprintln!("mcp-oauth-state request error: {error:#}");
        }
    }
    Ok(())
}

struct HybridSecrets {
    geode: GeodeSource,
    admin_file: Option<PathBuf>,
    admin_ref: String,
}

impl SecretSource for HybridSecrets {
    fn lease(&self, reference: &str, purpose: &str, ttl_ms: u64) -> Result<Zeroizing<Vec<u8>>> {
        if reference == self.admin_ref {
            if let Some(path) = &self.admin_file {
                let text = fs::read_to_string(path)
                    .with_context(|| format!("read admin token {}", path.display()))?;
                return Ok(Zeroizing::new(text.trim().as_bytes().to_vec()));
            }
        }
        self.geode.lease(reference, purpose, ttl_ms)
    }
}

fn handle_authority(mut request: Request, authority: &Authority) -> Result<()> {
    let path = request.url().split('?').next().unwrap_or("/").to_string();
    if request.method() == &Method::Get && path == "/health" {
        return respond_json(request, 200, &authority.health());
    }
    if request.method() == &Method::Get && path == "/.well-known/jwks.json" {
        return respond_json(request, 200, &authority.jwks());
    }
    if !path.starts_with("/v1/") {
        return respond_json(request, 404, &serde_json::json!({"error":"not_found"}));
    }
    let token = bearer(&request).unwrap_or_default();
    if !authority.admin_matches(token) {
        return respond_json(request, 401, &serde_json::json!({"error":"admin_required"}));
    }
    let body = read_body(&mut request)?;
    let value: serde_json::Value = serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null);
    let result = match path.as_str() {
        "/v1/key/reload" => authority.reload_key().map(|health| (200, health)),
        "/v1/token/issue" => {
            let grant: Grant = serde_json::from_value(value).context("invalid grant")?;
            authority
                .issue(grant)
                .map(|issued| (200, serde_json::to_value(issued).unwrap()))
        }
        "/v1/token/refresh" => {
            let client_id = value
                .get("client_id")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            let token = value
                .get("refresh_token")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            authority
                .refresh(client_id, token)
                .map(|issued| (200, serde_json::to_value(issued).unwrap()))
        }
        "/v1/token/validate" => {
            let token = value
                .get("access_token")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            let scope = value
                .get("required_scope")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("mcp:read");
            authority.validate(token, scope).map(|view| (200, view))
        }
        "/v1/token/revoke" => {
            let token = value
                .get("token")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            authority.revoke(token).map(|view| (200, view))
        }
        _ => Ok((404, serde_json::json!({"error":"not_found"}))),
    };
    match result {
        Ok((status, value)) => respond_json(request, status, &value),
        Err(error) => respond_json(
            request,
            400,
            &serde_json::json!({"error":"state_error","detail":format!("{error:#}")}),
        ),
    }
}

fn serve_forwarder(args: Args, upstream: String) -> Result<()> {
    let token = if let Some(path) = &args.admin_token_file {
        fs::read_to_string(path)
            .with_context(|| format!("read admin token {}", path.display()))?
            .trim()
            .to_string()
    } else {
        let source = GeodeSource::new(args.geode_socket.clone());
        let bytes = source.lease(&args.admin_ref, &args.admin_purpose, 60_000)?;
        String::from_utf8(bytes.to_vec()).context("admin token is not UTF-8")?
    };
    let upstream = upstream.trim_end_matches('/').to_string();
    let server = Server::http(&args.listen).map_err(|error| anyhow::anyhow!("{error}"))?;
    eprintln!(
        "mcp-oauth-state follower listen={} upstream={upstream}",
        args.listen
    );
    for mut request in server.incoming_requests() {
        let path = request.url().to_string();
        let method = request.method().as_str().to_string();
        let body = read_body(&mut request).unwrap_or_default();
        let url = format!("{upstream}{path}");
        let mut call =
            ureq::request(&method, &url).set("authorization", &format!("Bearer {token}"));
        if !body.is_empty() {
            call = call.set("content-type", "application/json");
        }
        let result = if body.is_empty() {
            call.call()
        } else {
            call.send_bytes(&body)
        };
        match result {
            Ok(response) => {
                let status = response.status();
                let mut bytes = Vec::new();
                response.into_reader().read_to_end(&mut bytes)?;
                respond_bytes(request, status, &bytes, "application/json")?;
            }
            Err(ureq::Error::Status(status, response)) => {
                let mut bytes = Vec::new();
                response.into_reader().read_to_end(&mut bytes)?;
                respond_bytes(request, status, &bytes, "application/json")?;
            }
            Err(error) => respond_json(
                request,
                503,
                &serde_json::json!({"error":"authority_unavailable","detail":error.to_string()}),
            )?,
        }
    }
    Ok(())
}

fn read_body(request: &mut Request) -> Result<Vec<u8>> {
    let mut body = Vec::new();
    request
        .as_reader()
        .take(256 * 1024)
        .read_to_end(&mut body)?;
    Ok(body)
}

fn bearer(request: &Request) -> Option<&str> {
    request
        .headers()
        .iter()
        .find(|header| header.field.equiv("authorization"))
        .and_then(|header| header.value.as_str().strip_prefix("Bearer "))
}

fn respond_json(request: Request, status: u16, value: &serde_json::Value) -> Result<()> {
    let body = serde_json::to_vec(value)?;
    respond_bytes(request, status, &body, "application/json")
}

fn respond_bytes(request: Request, status: u16, body: &[u8], content_type: &str) -> Result<()> {
    let header = Header::from_bytes("content-type", content_type).unwrap();
    request.respond(
        Response::from_data(body.to_vec())
            .with_status_code(status)
            .with_header(header),
    )?;
    Ok(())
}

struct Args {
    records_root: PathBuf,
    book: String,
    owner: String,
    listen: String,
    issuer: String,
    audience: String,
    resource: String,
    geode_socket: PathBuf,
    key_ref: String,
    key_purpose: String,
    admin_ref: String,
    admin_purpose: String,
    admin_token_file: Option<PathBuf>,
    access_ttl: u64,
    refresh_ttl: u64,
    unibus_config: Option<PathBuf>,
    upstream: Option<String>,
    opaque: bool,
    admin_hashes: Vec<String>,
    import_states: Vec<PathBuf>,
    key_introspect_url: Option<String>,
    key_issuer: String,
    key_audience: String,
    key_resource: String,
}

impl Args {
    fn parse() -> Result<Self> {
        let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
        let mut args = Self {
            records_root: PathBuf::from(format!("{home}/.local/share/mycelium/mcp-oauth-state")),
            book: "mcp/oauth".into(),
            owner: hostname(),
            listen: "127.0.0.1:18831".into(),
            issuer: "https://mcp.fpl.dev".into(),
            audience: "https://mcp.fpl.dev/mcp".into(),
            resource: "https://mcp.fpl.dev/mcp".into(),
            geode_socket: PathBuf::from(format!("{home}/.geode/geode.sock")),
            key_ref: "geode://mcp/oauth/signing-key".into(),
            key_purpose: "oauth2.id".into(),
            admin_ref: "geode://mcp/oauth/state-admin".into(),
            admin_purpose: "mcp.invoke".into(),
            admin_token_file: None,
            access_ttl: 3600,
            refresh_ttl: 30 * 24 * 3600,
            unibus_config: None,
            upstream: None,
            opaque: false,
            admin_hashes: Vec::new(),
            import_states: Vec::new(),
            key_introspect_url: None,
            key_issuer: "https://sso.fpl.dev".into(),
            key_audience: "mycelium-mcp".into(),
            key_resource: "https://mcp.fpl.dev/mcp".into(),
        };
        let mut iter = std::env::args().skip(1);
        while let Some(arg) = iter.next() {
            let mut val = |flag: &str| -> Result<String> {
                iter.next().with_context(|| format!("{flag} needs a value"))
            };
            match arg.as_str() {
                "--records-root" => args.records_root = val("--records-root")?.into(),
                "--book" => args.book = val("--book")?,
                "--owner" => args.owner = val("--owner")?,
                "--listen" => args.listen = val("--listen")?,
                "--issuer" => args.issuer = val("--issuer")?,
                "--audience" => args.audience = val("--audience")?,
                "--resource" => args.resource = val("--resource")?,
                "--geode-socket" => args.geode_socket = val("--geode-socket")?.into(),
                "--key-ref" => args.key_ref = val("--key-ref")?,
                "--key-purpose" => args.key_purpose = val("--key-purpose")?,
                "--admin-ref" => args.admin_ref = val("--admin-ref")?,
                "--admin-purpose" => args.admin_purpose = val("--admin-purpose")?,
                "--admin-token-file" => {
                    args.admin_token_file = Some(val("--admin-token-file")?.into())
                }
                "--access-ttl" => args.access_ttl = val("--access-ttl")?.parse()?,
                "--refresh-ttl" => args.refresh_ttl = val("--refresh-ttl")?.parse()?,
                "--unibus-config" => args.unibus_config = Some(val("--unibus-config")?.into()),
                "--upstream" => args.upstream = Some(val("--upstream")?),
                "--opaque-tokens" => args.opaque = true,
                "--admin-token-sha256" => args.admin_hashes.push(val("--admin-token-sha256")?),
                "--import-state" => args.import_states.push(val("--import-state")?.into()),
                "--mycelium-key-introspect-url" => {
                    args.key_introspect_url = Some(val("--mycelium-key-introspect-url")?)
                }
                "--mycelium-key-issuer" => args.key_issuer = val("--mycelium-key-issuer")?,
                "--mycelium-key-audience" => args.key_audience = val("--mycelium-key-audience")?,
                "--mycelium-key-resource" => args.key_resource = val("--mycelium-key-resource")?,
                "-h" | "--help" => {
                    println!("usage: mcp-oauth-state [--records-root DIR] [--listen ADDR] [--upstream URL] [--geode-socket PATH] [--key-ref REF] [--admin-ref REF] [--admin-token-file FILE] [--opaque-tokens] [--admin-token-sha256 HEX]... [--import-state FILE]... [--unibus-config FILE] [--mycelium-key-introspect-url URL] [--mycelium-key-issuer URL] [--mycelium-key-audience NAME] [--mycelium-key-resource URL]");
                    std::process::exit(0);
                }
                other => bail!("unknown argument {other}"),
            }
        }
        Ok(args)
    }
}

fn hostname() -> String {
    std::process::Command::new("hostname")
        .output()
        .ok()
        .and_then(|out| String::from_utf8(out.stdout).ok())
        .map(|text| text.trim().to_string())
        .filter(|text| !text.is_empty())
        .unwrap_or_else(|| "mcp-oauth-authority".into())
}
