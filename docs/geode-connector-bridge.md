# Geode connector bridge (GitHub first)

Status: typed broker core + `geoded` socket wiring + fixture tests. The
existing encrypted store, same-UID socket, FPL Auth account vault, and identity
authority are reused; no new server or provider token copy is introduced.

## Trusted provenance: signed workload delegation

The broker does **not** accept caller-authored identity, tenant, project,
consent, or grant context (and `geoded` no longer has a connector `context`
request field). Every connector request carries a short-lived `delegation`
token in the existing Mycelium MCP gateway format:

```text
base64url(JSON claims) + "." + base64url(HMAC-SHA256(secret, body))
```

This is the exact v1 format of `theseus/scripts/mcp-delegation.mjs`
(`{v:1, iss, aud, sub, principal, issuer, tenant, project?, client_id,
scopes, consent, grants?, exp, nbf?, iat?}`). The broker:

- leases the HMAC verification secret from the canonical Geode store using
  `delegation_secret_ref` / `delegation_secret_purpose` at startup (never from
  config plaintext, env, or a caller-authored file);
- verifies the constant-time HMAC-SHA256 signature, exact `iss` (configured
  gateway issuer), exact `aud` (configured broker audience), `v == 1`, expiry,
  bounded lifetime (`delegation_max_ttl_secs`, default 300s), `nbf`/`iat`, and
  required SSO issuer/subject/principal/tenant claims;
- derives consent, caller scopes, optional project, and explicit grants only
  from the verified token. A signed grants claim is required for shared
  connections; a delegation omitting `grants` may select only the authenticated
  principal's own personal connection. An explicit empty grants list grants
  nothing. Malformed grant bindings (for example user owner marked shared) are
  rejected.

No local file or unsigned context is authority. Caller/agent attempts to spoof
issuer+subject, tenant, project, grant, consent, or expiry fail signature or
claim validation before any FPL Auth lookup or provider call.

## Contract

`geode-connectors` defines the typed broker context built only from verified
claims:

- authenticated `issuer` + `subject` + `principal` + `tenant`/workspace and
  optional `project`;
- explicit `personal`/`shared` grant entries (`owner_kind`, `owner_id`,
  operation allowlist, expiry);
- current consent entries bound to `CONSENT_REVISION = 1`;
- caller MCP scopes (`mcp:read`, `mcp:dispatch`).

Tool discovery filters by connection status, caller scope, explicit grant, and
current consent. Invocation re-checks the same tuple, asks FPL Auth's existing
vault for the connection token, invokes the provider inside the broker process,
and drops the token. A returned result/error never contains the token.

## GitHub operations

- `github.identity` (read, OAuth `read:user`/`user`/`user:email`)
- `github.repo.get` (read, OAuth `repo`)
- `github.issue.create` (write, OAuth `repo`, for disposable sandbox fixtures)

The adapter validates `owner/name` repository syntax and supports injected or
loopback fixture API URLs. It never shells out to `gh`.

## Existing geoded protocol

`geoded` keeps `lease` unchanged and adds backward-compatible requests:

- `connector_status { delegation }`
- `connector_list { delegation }`
- `connector_invoke { delegation, provider, operation, arguments, idempotency_key? }`

Connector config is an explicit `--connector-config FILE` (or
`GEODE_CONNECTOR_CONFIG`). It contains FPL Auth/GitHub URLs, the existing FPL
Auth credential-client secret env name, `delegation_issuer`,
`delegation_audience`, `delegation_secret_ref`,
`delegation_secret_purpose`, and optional `delegation_max_ttl_secs`; it never
contains a secret. Live provider tokens remain in FPL Auth's existing encrypted
connection vault, not in Geode or configuration.

## Evidence / tests

`cargo test -p geode-connectors` covers two distinct fixture identities and
credentials, cross-principal/grant denial, consent revision filtering, scope
denial, revocation/missing statuses, write idempotency replay, an HTTP fixture
of the FPL Auth typed endpoints with redacted Debug output, and delegation
forgery/tamper/audience/issuer/expiry/missing-verifier fail-closed checks.
