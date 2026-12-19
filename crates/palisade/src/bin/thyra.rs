#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    palisade::init();

    let config_manager = palisade::config_manager::ConfigManager::new("./thyra.toml");
    // A rollout can reload thyra the same way it reloads the gateway: SIGHUP for
    // a supervisor, or the admin API when this binary serves one.
    palisade::reload_on_sighup(config_manager.clone());

    palisade::gateway::thyra(config_manager).await
}
