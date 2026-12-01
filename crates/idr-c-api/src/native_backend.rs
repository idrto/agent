//! Native (libdatachannel) Source backend.

use std::time::Duration;

use idr_protocol::webrtc_signaling::SourceAuthMode;
use idr_signaling::discovery::{DiscoveryClient, DiscoveryConfig};
use idr_signaling::{PepClient, PepClientConfig};
use idr_source::SourceRuntime;
use idr_webrtc::native::NativePeerConfig;
use idr_webrtc::NativePeer;

pub struct NativeBackendConfig {
    pub source_id: String,
    pub source_region: String,
    pub auth_mode: SourceAuthMode,
    pub auth_token: String,
    pub discovery_url: String,
    pub discovery_key_b64: String,
    pub insecure_dev: bool,
}

/// Discovery once; then each call builds a fresh runtime on those Presence servers.
pub async fn native_factory(
    cfg: NativeBackendConfig,
) -> idr_core::Result<idr_source::agent::RuntimeFactory> {
    let mut discovery = DiscoveryClient::new(DiscoveryConfig {
        cache_path: idr_signaling::discovery::default_cache_path(&cfg.discovery_url),
        discovery_url: cfg.discovery_url,
        discovery_key_b64: cfg.discovery_key_b64,
        timeout: Duration::from_secs(15),
    })?;
    let started = std::time::Instant::now();
    let doc = discovery.fetch().await?;
    tracing::info!(
        event = "connection.phase.completed",
        phase = "discovery",
        duration_ms = started.elapsed().as_millis() as u64,
    );
    if doc.presence_servers.is_empty() {
        return Err(idr_core::IdrError::new(
            idr_core::IdrErrorKind::SignalingFailed,
            "discovery has no presence servers",
        ));
    }

    // All live nodes; PepClient dual-mod orders primary/secondary per Target FQHN on connect.
    let pep_cfg = PepClientConfig {
        prefer_quic: true,
        connect_timeout: Duration::from_secs(15),
        insecure_dev: cfg.insecure_dev,
        ..PepClientConfig::default()
    };
    let servers = doc.presence_servers;
    Ok(std::sync::Arc::new(move || {
        SourceRuntime::with_auth(
            Box::new(PepClient::new(servers.clone(), pep_cfg.clone())),
            || Box::new(NativePeer::new(NativePeerConfig::default()).expect("NativePeer::new")),
            cfg.source_id.clone(),
            cfg.source_region.clone(),
            cfg.auth_mode,
            Some(cfg.auth_token.clone()),
        )
    }))
}
