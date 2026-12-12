//! `[live]` in the Nest configuration. Every default keeps Live dormant until
//! root stages an image and writes `<image_root>/current`.
use std::path::{Path, PathBuf};

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct LiveConfig {
    /// Root-owned image store: `images/<ID>/` and the `current` pointer.
    pub image_root: PathBuf,
    /// Journal, encrypted copies, staff codes and TLS material. Empty:
    /// `<paths.data_dir>/live`.
    pub state_dir: PathBuf,
    /// The LAN TLS listener for seats and staff.
    pub listen_addr: String,
    /// Host in the seat and staff URLs; empty: the host of
    /// `server.public_base_url`. The server certificate must name it.
    pub public_host: String,
    pub public_port: u16,
    /// Standard Base64 raw Ed25519 keys that may sign `live-manifest.json`.
    /// Empty: `update.trusted_public_key`.
    pub trusted_public_keys: Vec<String>,
    /// The owner every staged image file must have (root on an appliance).
    pub image_owner_uid: u32,
    /// How long encrypted copies of an archived sitting stay on the Nest.
    pub retention_days: u32,
}

impl Default for LiveConfig {
    fn default() -> Self {
        Self {
            image_root: PathBuf::from("/var/cache/tiaris-nest/live"),
            state_dir: PathBuf::new(),
            listen_addr: "0.0.0.0:8443".to_string(),
            public_host: String::new(),
            public_port: 8443,
            trusted_public_keys: Vec::new(),
            image_owner_uid: 0,
            retention_days: 7,
        }
    }
}

impl LiveConfig {
    pub(crate) fn normalize(&mut self, data_dir: &Path) -> Result<()> {
        self.image_root =
            crate::config::normalize_absolute_config_path("live.image_root", &self.image_root)?;
        self.state_dir = if self.state_dir.as_os_str().is_empty() {
            data_dir.join("live")
        } else {
            crate::config::normalize_absolute_config_path("live.state_dir", &self.state_dir)?
        };
        let listener = self
            .listen_addr
            .parse::<std::net::SocketAddr>()
            .map_err(|_| anyhow::anyhow!("live.listen_addr must be an address and port"))?;
        if self.image_root == Self::default().image_root
            && (listener.port() != 8443 || self.public_port != 8443)
        {
            bail!("the appliance firewall and Live image require HTTPS port 8443");
        }
        self.public_host = self.public_host.trim().to_ascii_lowercase();
        if !self.public_host.is_empty() && !valid_host(&self.public_host) {
            bail!("live.public_host must be a DNS name or IP address");
        }
        if self.public_port == 0 {
            bail!("live.public_port must not be 0");
        }
        self.retention_days = self.retention_days.clamp(1, 90);
        for key in &self.trusted_public_keys {
            if key.trim() != key || key.is_empty() {
                bail!("live.trusted_public_keys entries must be canonical Base64");
            }
        }
        Ok(())
    }
}

/// A DNS name or an IP address, usable both in a URL and a certificate name.
pub(crate) fn valid_host(host: &str) -> bool {
    if host.parse::<std::net::IpAddr>().is_ok() {
        return true;
    }
    !host.is_empty()
        && host.len() <= 253
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_derive_the_state_dir_and_reject_bad_hosts() {
        let mut config = LiveConfig::default();
        config.normalize(Path::new("/var/lib/n")).unwrap();
        assert_eq!(config.state_dir, PathBuf::from("/var/lib/n/live"));
        for (host, ok) in [
            ("10.0.0.2", true),
            ("nest.school.example", true),
            ("::1", true),
            ("bad host", false),
            ("-x.example", false),
            ("a..b", false),
        ] {
            assert_eq!(valid_host(host), ok, "{host}");
        }
        let mut config = LiveConfig {
            public_host: "Nest.School.Example".into(),
            ..LiveConfig::default()
        };
        config.normalize(Path::new("/d")).unwrap();
        assert_eq!(config.public_host, "nest.school.example");
        let mut config = LiveConfig {
            listen_addr: "0.0.0.0:8444".into(),
            ..LiveConfig::default()
        };
        assert!(config.normalize(Path::new("/d")).is_err());
        let mut config = LiveConfig {
            listen_addr: "nope".into(),
            ..LiveConfig::default()
        };
        assert!(config.normalize(Path::new("/d")).is_err());
    }
}
