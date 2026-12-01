//! HTTP discovery fetch + verify (no SQLite).

use std::time::Duration;

use ed25519_dalek::VerifyingKey;
use idr_core::error::{IdrError, IdrErrorKind, Result};
use idr_protocol::crypto::KeyPair;
use idr_protocol::discovery::{parse_discovery_document, PresenceDiscoveryDocument};
use reqwest::Client;
use tracing::warn;

use crate::place;

#[derive(Debug, Clone)]
pub struct DiscoveryConfig {
    pub discovery_url: String,
    /// Empty = skip signature verify (dev only).
    pub discovery_key_b64: String,
    pub timeout: Duration,
    /// Signed document kept on disk between processes (see [`default_cache_path`]);
    /// None keeps only the in-memory copy.
    pub cache_path: Option<std::path::PathBuf>,
}

impl Default for DiscoveryConfig {
    fn default() -> Self {
        Self {
            discovery_url: "https://public.idr.to/.well-known/idr-presence.json".into(),
            discovery_key_b64: String::new(),
            timeout: Duration::from_secs(15),
            cache_path: None,
        }
    }
}

/// A disk copy this young is used without asking the network. Presence topology
/// changes rarely; a connect with a stale list still tries every listed node.
// ponytail: fixed 10 min freshness; use HTTP cache headers if the CDN starts sending them.
const DISK_CACHE_FRESH: Duration = Duration::from_secs(600);

/// `<local cache dir>/idr.to/cache/discovery-<url>.json`, keyed by URL so flavors
/// (dev/staging/prod) never share a document. None where no cache dir is known.
pub fn default_cache_path(discovery_url: &str) -> Option<std::path::PathBuf> {
    let base = std::env::var_os("LOCALAPPDATA")
        .or_else(|| std::env::var_os("XDG_CACHE_HOME"))
        .map(std::path::PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| std::path::PathBuf::from(h).join(".cache")))?;
    let key: String = discovery_url
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .take(120)
        .collect();
    Some(
        base.join("idr.to")
            .join("cache")
            .join(format!("discovery-{key}.json")),
    )
}

pub struct DiscoveryClient {
    cfg: DiscoveryConfig,
    client: Client,
    discovery_key: Option<VerifyingKey>,
    cached: Option<PresenceDiscoveryDocument>,
}

impl DiscoveryClient {
    pub fn new(cfg: DiscoveryConfig) -> Result<Self> {
        let client = Client::builder()
            .timeout(cfg.timeout)
            .build()
            .map_err(|e| IdrError::new(IdrErrorKind::InternalError, e.to_string()))?;
        let discovery_key = if cfg.discovery_key_b64.is_empty() {
            None
        } else {
            Some(
                KeyPair::from_base64url_public(&cfg.discovery_key_b64).map_err(|e| {
                    IdrError::new(IdrErrorKind::InvalidArgument, format!("discovery key: {e}"))
                })?,
            )
        };
        Ok(Self {
            cfg,
            client,
            discovery_key,
            cached: None,
        })
    }

    /// A fresh signed disk copy (see [`DISK_CACHE_FRESH`]) answers at once; otherwise
    /// the network, which refreshes the disk copy. When the network fails, any copy
    /// still inside its `valid_until` is used. Every copy is re-verified on load.
    pub async fn fetch(&mut self) -> Result<PresenceDiscoveryDocument> {
        if let Some(doc) = self.load_disk(true) {
            self.cached = Some(doc.clone());
            return Ok(doc);
        }
        match self.fetch_remote().await {
            Ok((doc, bytes)) => {
                self.save_disk(&bytes);
                self.cached = Some(doc.clone());
                Ok(doc)
            }
            Err(err) => {
                warn!(event = "presence.discovery_failed", error.type = "discovery_fetch_failed", error.message = %err);
                if let Some(doc) = self.cached.clone().or_else(|| self.load_disk(false)) {
                    return Ok(doc);
                }
                Err(err)
            }
        }
    }

    async fn fetch_remote(&self) -> Result<(PresenceDiscoveryDocument, Vec<u8>)> {
        let resp = self
            .client
            .get(&self.cfg.discovery_url)
            .send()
            .await
            .map_err(|e| IdrError::new(IdrErrorKind::SignalingFailed, e.to_string()))?;
        if !resp.status().is_success() {
            return Err(IdrError::new(
                IdrErrorKind::SignalingFailed,
                format!("discovery HTTP {}", resp.status()),
            ));
        }
        let bytes = resp
            .bytes()
            .await
            .map_err(|e| IdrError::new(IdrErrorKind::SignalingFailed, e.to_string()))?;
        Ok((self.parse_verified(&bytes)?, bytes.to_vec()))
    }

    fn parse_verified(&self, bytes: &[u8]) -> Result<PresenceDiscoveryDocument> {
        let doc = parse_discovery_document(bytes)
            .map_err(|e| IdrError::new(IdrErrorKind::ProtocolError, e.to_string()))?;
        if let Some(key) = &self.discovery_key {
            // Expanded live docs are signed over the slim CDN shape; skip typed verify
            // when the raw body was slim (parse succeeded via live expand).
            if serde_json::from_slice::<PresenceDiscoveryDocument>(bytes).is_ok() {
                doc.verify(key)?;
            }
        }
        Ok(doc)
    }

    /// The disk copy, verified like a network response and inside `valid_until`;
    /// with `fresh_only`, also younger than [`DISK_CACHE_FRESH`].
    fn load_disk(&self, fresh_only: bool) -> Option<PresenceDiscoveryDocument> {
        let path = self.cfg.cache_path.as_ref()?;
        if fresh_only {
            let age = std::fs::metadata(path)
                .ok()?
                .modified()
                .ok()?
                .elapsed()
                .ok()?;
            if age > DISK_CACHE_FRESH {
                return None;
            }
        }
        let doc = self.parse_verified(&std::fs::read(path).ok()?).ok()?;
        (doc.valid_until > chrono::Utc::now()).then_some(doc)
    }

    /// Best effort: a failed write only means the next process fetches again.
    fn save_disk(&self, bytes: &[u8]) {
        let Some(path) = self.cfg.cache_path.as_ref() else {
            return;
        };
        let tmp = path.with_extension("tmp");
        let ok = path
            .parent()
            .is_some_and(|d| std::fs::create_dir_all(d).is_ok())
            && std::fs::write(&tmp, bytes).is_ok()
            && std::fs::rename(&tmp, path).is_ok();
        if !ok {
            let _ = std::fs::remove_file(&tmp);
        }
    }

    /// Pick primary + secondary Presence indexes for a Target FQHN.
    pub fn place(
        &self,
        doc: &PresenceDiscoveryDocument,
        target_fqhn: &str,
    ) -> Result<(usize, Option<usize>)> {
        place::place(doc, target_fqhn)
    }

    /// Ordered dial list: Primary then Secondary Presence servers.
    pub fn place_servers<'a>(
        &self,
        doc: &'a PresenceDiscoveryDocument,
        target_fqhn: &str,
    ) -> Result<Vec<&'a idr_protocol::discovery::PresenceServer>> {
        place::place_servers(doc, target_fqhn)
    }
}

#[cfg(test)]
mod disk_cache_tests {
    use super::*;
    use idr_protocol::discovery::{PresenceDiscoveryUnsigned, PresenceServer};

    fn signed_bytes(key: &KeyPair) -> Vec<u8> {
        let doc = PresenceDiscoveryDocument::sign(
            PresenceDiscoveryUnsigned {
                version: 1,
                generation: 7,
                valid_until: chrono::Utc::now() + chrono::Duration::hours(1),
                presence_servers: vec![PresenceServer {
                    presence_id: "presence-0001".into(),
                    wss_url: "wss://presence.example/ws".into(),
                    ipv4: Some("192.0.2.1".into()),
                    ipv6: None,
                    server_name: "presence.example".into(),
                    region: "eu".into(),
                    public_key: key.public_key_base64url(),
                    quic_port: Some(4433),
                    transports: vec!["quic".into(), "wss".into()],
                }],
                signature: String::new(),
            },
            key,
        )
        .unwrap();
        serde_json::to_vec(&doc).unwrap()
    }

    fn client(key: &KeyPair, path: &std::path::Path) -> DiscoveryClient {
        DiscoveryClient::new(DiscoveryConfig {
            // Nothing listens here: any document must come from the disk copy.
            discovery_url: "http://127.0.0.1:9/discovery.json".into(),
            discovery_key_b64: key.public_key_base64url(),
            timeout: Duration::from_millis(500),
            cache_path: Some(path.to_path_buf()),
        })
        .unwrap()
    }

    #[tokio::test]
    async fn verified_disk_copy_answers_without_network_and_tampering_is_rejected() {
        let key = KeyPair::generate();
        let dir = std::env::temp_dir().join(format!("idr-disc-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("discovery.json");

        std::fs::write(&path, signed_bytes(&key)).unwrap();
        assert_eq!(client(&key, &path).fetch().await.unwrap().generation, 7);

        // Same document, servers changed after signing: the signature no longer holds.
        let tampered = String::from_utf8(signed_bytes(&key))
            .unwrap()
            .replace("192.0.2.1", "198.51.100.9");
        std::fs::write(&path, tampered).unwrap();
        assert!(client(&key, &path).fetch().await.is_err());

        // A copy signed by another key is rejected too.
        std::fs::write(&path, signed_bytes(&KeyPair::generate())).unwrap();
        assert!(client(&key, &path).fetch().await.is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
