#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    palisade::init();

    let config_manager = palisade::config_manager::ConfigManager::new("./config.toml");
    palisade::reload_on_sighup(config_manager.clone());
    let admin_cm = config_manager.clone();
    let admin = config_manager.load().admin.clone();
    // Config is the source of truth for the listen address; PALISADE_ADMIN_ADDR
    // still overrides it for candidate/deploy use. Invalid addresses fail here,
    // before the gateway starts.
    let admin_addr = match std::env::var("PALISADE_ADMIN_ADDR").ok() {
        Some(value) => parse_admin_addr(Some(value))?,
        None => parse_admin_addr(Some(admin.listen_addr.clone()))?,
    };

    // Spawn admin API server
    if admin.enabled {
        tokio::spawn(async move {
            if let Err(e) = palisade::admin::run_admin_server(
                std::sync::Arc::new(admin_cm),
                &admin_addr.to_string(),
            )
            .await
            {
                tracing::error!("Admin server failed: {:?}", e);
            }
        });
    }

    palisade::gateway::gateway(config_manager).await
}

fn parse_admin_addr(
    value: Option<String>,
) -> Result<std::net::SocketAddr, std::net::AddrParseError> {
    value.as_deref().unwrap_or("0.0.0.0:9443").parse()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn candidate_admin_listener_can_be_isolated_without_changing_production_default() {
        assert_eq!(parse_admin_addr(None).unwrap().to_string(), "0.0.0.0:9443");
        assert_eq!(
            parse_admin_addr(Some("127.0.0.1:29443".into()))
                .unwrap()
                .to_string(),
            "127.0.0.1:29443"
        );
    }

    #[test]
    fn invalid_admin_listener_fails_before_gateway_startup() {
        assert!(parse_admin_addr(Some("not-an-address".into())).is_err());
    }
}
