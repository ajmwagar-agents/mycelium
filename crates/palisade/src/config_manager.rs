use crate::config::{load_config, load_config_result, PalisadeConfig};
use arc_swap::ArcSwap;
use sha2::{Digest, Sha256};
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc,
};
use tokio::sync::watch;

/// Thread-safe, reloadable configuration manager for Palisade.
/// Uses arc-swap for lock-free reads and atomic updates.
#[derive(Clone)]
pub struct ConfigManager {
    inner: Arc<ArcSwap<PalisadeConfig>>,
    path: String,
    /// Monotonic count of applied configurations. A listener watches this to
    /// rebuild the TLS acceptor after a reload.
    generation: Arc<AtomicU64>,
    changed: watch::Sender<u64>,
}

impl std::fmt::Debug for ConfigManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConfigManager")
            .field("path", &self.path)
            .field("generation", &self.generation())
            .finish()
    }
}

impl ConfigManager {
    pub fn new(path: &str) -> Self {
        let config = load_config(path);
        let (changed, _) = watch::channel(0);
        Self {
            inner: Arc::new(ArcSwap::from(config)),
            path: path.to_string(),
            generation: Arc::new(AtomicU64::new(0)),
            changed,
        }
    }

    /// Bump the generation and wake every listener that watches it.
    fn publish(&self, config: PalisadeConfig) -> Arc<PalisadeConfig> {
        let config = Arc::new(config);
        self.inner.store(config.clone());
        let generation = self.generation.fetch_add(1, Ordering::SeqCst) + 1;
        // No receivers is not an error: nothing is listening yet.
        let _ = self.changed.send(generation);
        config
    }

    /// How many configurations have been applied, starting at zero.
    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::SeqCst)
    }

    /// Watch for applied configurations. The first change observed is the next
    /// generation, so a listener can rebuild without polling.
    pub fn subscribe(&self) -> watch::Receiver<u64> {
        self.changed.subscribe()
    }

    /// A stable digest of the effective configuration.
    ///
    /// A rollout uses this to prove convergence: two palisades that report the
    /// same revision are running the same policy, whatever order their files
    /// were written in. Keys are sorted before hashing because parts of the
    /// config are maps, whose iteration order is not stable.
    pub fn revision(&self) -> String {
        revision_of(&self.load())
    }

    /// Load the current config (lock-free, returns an Arc that keeps the config alive).
    pub fn load(&self) -> Arc<PalisadeConfig> {
        self.inner.load_full()
    }

    /// Reload config from disk and atomically swap it in.
    /// Returns the old config so callers can compare if needed.
    pub fn reload(&self) -> Result<Arc<PalisadeConfig>, String> {
        // Parse first: a broken file is refused and the running config stays.
        let new_config = load_config_result(&self.path)?;
        let old = self.publish(new_config);
        tracing::info!(
            generation = self.generation(),
            "Config reloaded from {}",
            self.path
        );
        Ok(old)
    }

    /// Replace config with a new one parsed from a TOML string.
    /// Validates by deserializing first, then atomically swaps.
    pub fn update_from_str(&self, toml_str: &str) -> Result<Arc<PalisadeConfig>, String> {
        let new_config: PalisadeConfig = toml::de::from_str(toml_str)
            .map_err(|e| format!("Failed to parse config TOML: {}", e))?;
        let old = self.publish(new_config);
        tracing::info!(generation = self.generation(), "Config updated from string");
        Ok(old)
    }

    /// Atomically replace the live configuration without changing the static
    /// configuration file. Dynamic route state is persisted separately by the
    /// route receiver and reconstructed on restart.
    pub fn replace_live(&self, config: PalisadeConfig) -> Arc<PalisadeConfig> {
        self.publish(config)
    }

    /// Write current config to disk as TOML.
    pub fn write_to_disk(&self) -> Result<(), String> {
        let cfg = self.load();
        let toml_str = toml::to_string_pretty(&*cfg)
            .map_err(|e| format!("Failed to serialize config: {}", e))?;
        std::fs::write(&self.path, toml_str)
            .map_err(|e| format!("Failed to write config file: {}", e))?;
        tracing::info!("Config written to {}", self.path);
        Ok(())
    }

    pub fn path(&self) -> &str {
        &self.path
    }
}

/// Canonical digest of a configuration.
fn revision_of(config: &PalisadeConfig) -> String {
    let value = serde_json::to_value(config).unwrap_or(serde_json::Value::Null);
    let canonical = serde_json::to_string(&canonicalize(&value)).unwrap_or_default();
    let digest = Sha256::digest(canonical.as_bytes());
    let mut hex = String::with_capacity(digest.len() * 2);
    use std::fmt::Write;
    for byte in digest {
        write!(&mut hex, "{byte:02x}").expect("write! to String cannot fail");
    }
    hex
}

/// Sort object keys, recursively, so map iteration order cannot change a digest.
fn canonicalize(value: &serde_json::Value) -> serde_json::Value {
    match value {
        serde_json::Value::Object(map) => {
            let sorted: std::collections::BTreeMap<_, _> = map
                .iter()
                .map(|(k, v)| (k.clone(), canonicalize(v)))
                .collect();
            serde_json::Value::Object(sorted.into_iter().collect())
        }
        serde_json::Value::Array(items) => {
            serde_json::Value::Array(items.iter().map(canonicalize).collect())
        }
        other => other.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(text: &str) -> PalisadeConfig {
        toml::de::from_str(text).expect("config")
    }

    #[test]
    fn object_keys_are_sorted_before_hashing() {
        // Map iteration order is not stable, so the digest must not depend on it.
        let a = serde_json::json!({"b": 1, "a": {"d": 2, "c": 3}});
        let b = serde_json::json!({"a": {"c": 3, "d": 2}, "b": 1});
        assert_eq!(canonicalize(&a), canonicalize(&b));
    }

    #[test]
    fn the_same_config_text_has_one_revision() {
        let text = "listen_addr = \"0.0.0.0:443\"";
        assert_eq!(revision_of(&config(text)), revision_of(&config(text)));
    }

    #[test]
    fn revision_changes_when_policy_changes() {
        let before = config("listen_addr = \"0.0.0.0:443\"");
        let after = config("listen_addr = \"0.0.0.0:444\"");
        assert_ne!(revision_of(&before), revision_of(&after));
    }

    #[test]
    fn a_reload_advances_the_generation() {
        let dir = std::env::temp_dir().join(format!("palisade-reload-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.toml");
        std::fs::write(&path, "listen_addr = \"0.0.0.0:443\"\n").unwrap();
        let manager = ConfigManager::new(path.to_str().unwrap());
        assert_eq!(manager.generation(), 0);
        let before = manager.revision();
        manager.reload().expect("reload");
        assert_eq!(manager.generation(), 1);

        // A broken file is refused and the running configuration survives.
        std::fs::write(&path, "this is not toml = = =\n").unwrap();
        assert!(manager.reload().is_err());
        assert_eq!(manager.generation(), 1);
        assert_eq!(manager.revision(), before);
        assert_eq!(manager.load().listen_addr().to_string(), "0.0.0.0:443");
        std::fs::remove_dir_all(&dir).ok();
    }
}
