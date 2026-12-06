use idr_telemetry::Secret;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result};
use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
pub struct Config {
    pub target: TargetConfig,
    pub presence: PresenceConfig,
    #[serde(default)]
    pub relay_connections: RelayConnectionsConfig,
    #[serde(default)]
    pub nginx: NginxConfig,
    #[serde(default)]
    pub acme: AcmeConfig,
    #[serde(default)]
    pub sqlite: SqliteConfig,
    #[serde(default)]
    pub telemetry: TelemetryConfig,
    #[serde(default)]
    pub shutdown: ShutdownConfig,
    #[serde(default)]
    pub webrtc: WebRtcConfig,
    #[serde(default)]
    pub billing_party: BillingPartyConfig,
    /// Optional DP DeviceIdentity for Presence PEP mTLS (QUIC / WSS).
    #[serde(default)]
    pub dp: DpConfig,
    /// Entitlement JWT path / Presence auth helpers.
    #[serde(default)]
    pub auth: AuthConfig,
    #[serde(default)]
    pub plugins: PluginsConfig,
    /// Generic named services (HTTP/TCP gateway). Replaces app-specific plugins.
    #[serde(default)]
    pub services: Vec<GatewayServiceConfig>,
    #[serde(default)]
    pub web: WebConfig,
    /// File transfer with verified Sources. Off unless enabled.
    #[serde(default)]
    pub file_transfer: FileTransferConfig,
    /// Tokio runtime sizing (ADR-0020).
    #[serde(default)]
    pub runtime: RuntimeConfig,
    /// Local control IPC identity: which environment and profile this agent serves (ADR-0020).
    #[serde(default)]
    pub ipc: IpcConfig,
}

/// Tokio runtime sizing (unset = Tokio's defaults, one worker per CPU) and
/// the idle shutdown of a profile agent.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct RuntimeConfig {
    pub worker_threads: Option<usize>,
    pub max_blocking_threads: Option<usize>,
    /// Exit after this long with no client attached, no keep flag and no
    /// active session (ADR-0020: the SDK writes 60). Unset = never: an agent
    /// started the old way, as a child with no lease, must keep running.
    pub idle_shutdown_seconds: Option<u64>,
}

/// Names this agent's IPC endpoint. Both empty = the legacy per-user name
/// (`idr-target-agent-<SID>`), so an agent from before profiles keeps working.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct IpcConfig {
    /// Build flavor (`dev`, `staging`, `prod`): agents of different
    /// environments never share an endpoint.
    #[serde(default)]
    pub flavor: String,
    /// Opaque profile id (UUIDv7 from the SDK registry).
    #[serde(default)]
    pub profile_id: String,
}

impl IpcConfig {
    /// `target-agent` (legacy) or `target-agent-<flavor>-<profile_id>`.
    pub fn agent_name(&self) -> Result<String> {
        let (f, p) = (self.flavor.trim(), self.profile_id.trim());
        if f.is_empty() && p.is_empty() {
            return Ok("target-agent".into());
        }
        let ok = |s: &str, max: usize| {
            !s.is_empty()
                && s.len() <= max
                && s.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        };
        anyhow::ensure!(
            ok(f, 16) && ok(p, 64),
            "[ipc] flavor and profile_id must both be set: lowercase letters, digits and -"
        );
        Ok(format!("target-agent-{f}-{p}"))
    }
}

/// File transfer on this Target. Headless by default: an offer is denied unless
/// a peer rule (keyed by the Source's verified device SKI) auto-accepts it.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct FileTransferConfig {
    #[serde(default)]
    pub enabled: bool,
    pub receive_dir: Option<PathBuf>,
    /// Holds the transfer outbox and the CLI's IPC endpoint. Default: `target-agent-data`.
    pub data_dir: Option<PathBuf>,
    /// PEM of the entity root CA. Default: the root at the end of this device's chain.
    pub entity_root_path: Option<PathBuf>,
    /// Ask the local user (`transfer accept` / `reject`) for offers no rule auto-accepts.
    #[serde(default)]
    pub interactive: bool,
    /// Directories `transfer accept --out` may choose (besides `receive_dir`).
    #[serde(default)]
    pub permitted_dirs: Vec<PathBuf>,
    #[serde(default)]
    pub peers: Vec<FileTransferPeer>,
    /// Authorization lease for a transfer, minutes (default 15, at least 5).
    pub lease_minutes: Option<u64>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct FileTransferPeer {
    pub ski: String,
    #[serde(default)]
    pub auto_accept: bool,
    pub auto_accept_max_bytes: Option<u64>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct DpConfig {
    /// Path to DeviceIdentity JSON (ski, private_jwk, credential).
    pub identity_path: Option<PathBuf>,
}

/// Presence entitlement JWT presentation.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct AuthConfig {
    /// File containing the compact JWT (written by the Dart SDK). Prefer env
    /// `IDR_ENTITLEMENT_JWT` when set (takes precedence).
    pub entitlement_jwt_path: Option<PathBuf>,
}

/// Legacy nginx plugin toggle only (`http`/`https` connectors).
#[derive(Debug, Clone, Deserialize)]
pub struct PluginsConfig {
    /// Register built-in nginx http/https connectors (default true when section omitted).
    #[serde(default = "default_true")]
    pub http: bool,
}

impl Default for PluginsConfig {
    fn default() -> Self {
        Self { http: true }
    }
}

/// Service type for [[services]].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GatewayServiceType {
    Http,
    Tcp,
}

impl Default for GatewayServiceType {
    fn default() -> Self {
        Self::Http
    }
}

/// Who authenticates to the upstream (`credential_mode` in TOML).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum GatewayCredentialMode {
    /// Source supplies credentials on the stream (opaque byte bridge on Target).
    #[default]
    Source,
    /// Target holds secrets / local trust (e.g. inject_headers, loopback trust).
    Target,
}

impl From<GatewayCredentialMode> for idr_protocol::stream_mux::CredentialMode {
    fn from(m: GatewayCredentialMode) -> Self {
        match m {
            GatewayCredentialMode::Source => Self::Source,
            GatewayCredentialMode::Target => Self::Target,
        }
    }
}

/// Optional header injected on Target (secrets never leave Target).
#[derive(Debug, Clone, Deserialize)]
pub struct InjectHeaderConfig {
    pub name: String,
    #[serde(default)]
    pub from_env: Option<String>,
    #[serde(default)]
    pub from_file: Option<PathBuf>,
    /// Prepended to the secret value (e.g. `"Bearer "`).
    #[serde(default)]
    pub prefix: Option<String>,
}

/// One `[[services]]` entry — application-agnostic gateway endpoint.
#[derive(Debug, Clone, Deserialize)]
pub struct GatewayServiceConfig {
    /// Permanent service ID (UUID). Grants name this, never [name]: a rename
    /// keeps it, a deleted and re-added service gets a new one. Set by the SDK.
    #[serde(default)]
    pub id: Option<String>,
    pub name: String,
    #[serde(rename = "type", default)]
    pub service_type: GatewayServiceType,
    /// Full base URL for HTTP services (e.g. `http://127.0.0.1:11434`).
    #[serde(default)]
    pub base_url: Option<String>,
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub inject_headers: Vec<InjectHeaderConfig>,
    /// Who authenticates to the upstream. Default: `source`.
    #[serde(default)]
    pub credential_mode: GatewayCredentialMode,
    /// When true, Source must use TLS inside the mux stream (advertised in catalog).
    /// When omitted, Target derives a default for common DB services in source mode.
    #[serde(default)]
    pub require_upstream_tls: Option<bool>,
    /// Serve this HTTP service to browsers under this path (`/` or `/name`)
    /// on the Target's custom domains and native name. Unset: not on the web.
    #[serde(default)]
    pub web_path: Option<String>,
    /// With `web_path`: opening the path sends the browser to `/` and the app
    /// runs at the domain root (for apps that can't live under a sub-path).
    #[serde(default)]
    pub web_root: bool,
    /// Serve this service as a whole custom domain (`ollama.example.com`, one
    /// of `[acme].domains`), every path. Takes precedence over `web_path`.
    #[serde(default)]
    pub web_host: Option<String>,
    /// Who may open `web_path` in a browser. Default: `private`.
    #[serde(default)]
    pub web_access: WebAccess,
    /// Filled at registry build time from Target FQHN (not required in TOML).
    #[serde(skip)]
    pub target_fqhn: Option<String>,
}

/// Browser access to a `web_path` service.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum WebAccess {
    /// Needs `[web].access_key` (cookie, Bearer, or `?idr_key=` link).
    #[default]
    Private,
    /// Anyone with the URL.
    Public,
}

/// `[web]`: browser gateway settings shared by all `web_path` services.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct WebConfig {
    /// Key for `private` services (at least 16 characters).
    #[serde(default)]
    pub access_key: Option<Secret<String>>,
}

impl GatewayServiceConfig {
    /// Effective upstream-TLS policy for catalog advertisement.
    pub fn effective_require_upstream_tls(&self) -> bool {
        self.require_upstream_tls
            .unwrap_or_else(|| self.suggests_upstream_tls_default())
    }

    /// Suggest TLS for common DB ports/names when mode is source and TOML omitted the flag.
    fn suggests_upstream_tls_default(&self) -> bool {
        if self.credential_mode != GatewayCredentialMode::Source {
            return false;
        }
        let name = self.name.to_ascii_lowercase();
        if name.contains("postgres")
            || name.contains("pgsql")
            || name.contains("mysql")
            || name.contains("mariadb")
        {
            return true;
        }
        matches!(self.port, Some(5432 | 3306 | 5433))
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        if self.name.trim().is_empty() {
            anyhow::bail!("services entry missing name");
        }
        match self.service_type {
            GatewayServiceType::Http => {
                self.base_url_parsed()?;
            }
            GatewayServiceType::Tcp => {
                self.tcp_endpoint()?;
            }
        }
        for h in &self.inject_headers {
            if h.name.trim().is_empty() {
                anyhow::bail!("inject_headers entry missing name");
            }
            if h.from_env.is_none() && h.from_file.is_none() {
                anyhow::bail!("inject_headers {} needs from_env or from_file", h.name);
            }
        }
        Ok(())
    }

    pub fn base_url_parsed(&self) -> anyhow::Result<String> {
        if let Some(u) = &self.base_url {
            let t = u.trim();
            if t.starts_with("http://") || t.starts_with("https://") {
                return Ok(t.trim_end_matches('/').to_string());
            }
            anyhow::bail!("service {}: base_url must be http(s)://…", self.name);
        }
        let host = self
            .host
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("service {}: need base_url or host", self.name))?;
        let port = self.port.unwrap_or(80);
        Ok(format!("http://{host}:{port}"))
    }

    pub fn tcp_endpoint(&self) -> anyhow::Result<String> {
        if let Some(u) = &self.base_url {
            let t = u
                .trim()
                .trim_start_matches("https://")
                .trim_start_matches("http://")
                .trim_end_matches('/');
            let hostport = t.split('/').next().unwrap_or(t);
            if hostport.contains(':') {
                return Ok(hostport.to_string());
            }
            anyhow::bail!("service {}: tcp needs host:port", self.name);
        }
        let host = self
            .host
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("service {}: need host or base_url", self.name))?;
        let port = self
            .port
            .ok_or_else(|| anyhow::anyhow!("service {}: need port", self.name))?;
        Ok(format!("{host}:{port}"))
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct BillingPartyConfig {
    /// SSO / login of the party using this Target.
    #[serde(default = "default_using_party")]
    pub using_party: String,
    /// Optional payer login; defaults to using_party when omitted.
    #[serde(default)]
    pub paying_party: Option<String>,
}

fn default_using_party() -> String {
    "unconfigured@local".into()
}

impl Default for BillingPartyConfig {
    fn default() -> Self {
        Self {
            using_party: default_using_party(),
            paying_party: None,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct TargetConfig {
    pub fqhn: String,
    pub identity_key_path: Option<PathBuf>,
    #[serde(default = "default_agent_region")]
    pub agent_region: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PresenceConfig {
    pub discovery_url: String,
    pub discovery_key: String,
    #[serde(default = "default_reconnect_initial_ms")]
    pub reconnect_initial_ms: u64,
    #[serde(default = "default_reconnect_max_seconds")]
    pub reconnect_max_seconds: u64,
    #[serde(default = "default_prefer_quic")]
    pub prefer_quic: bool,
    #[serde(default = "default_transport_fallback_delay_ms")]
    pub transport_fallback_delay_ms: u64,
    #[serde(default = "default_presence_connect_timeout_seconds")]
    pub connect_timeout_seconds: u64,
    /// Skip TLS verify for Presence/Relay QUIC (local self-signed only).
    #[serde(default)]
    pub insecure_dev: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RelayConnectionsConfig {
    #[serde(default = "default_initial_table_capacity")]
    pub initial_table_capacity: usize,
    #[serde(default = "default_max_table_capacity")]
    pub max_table_capacity: usize,
    #[serde(default = "default_max_active")]
    pub max_active: usize,
    #[serde(default = "default_idle_timeout_seconds")]
    pub idle_timeout_seconds: u64,
    #[serde(default = "default_connect_timeout_seconds")]
    pub connect_timeout_seconds: u64,
    #[serde(default = "default_prefer_ipv6")]
    pub prefer_ipv6: bool,
    #[serde(default = "default_ipv4_fallback_delay_ms")]
    pub ipv4_fallback_delay_ms: u64,
    #[serde(default = "default_failed_retry_initial_ms")]
    pub failed_retry_initial_ms: u64,
    #[serde(default = "default_failed_retry_max_seconds")]
    pub failed_retry_max_seconds: u64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SqliteConfig {
    #[serde(default = "default_sqlite_path")]
    pub path: PathBuf,
    #[serde(default = "default_cache_kib")]
    pub cache_kib: i32,
    #[serde(default = "default_wal_autocheckpoint_pages")]
    pub wal_autocheckpoint_pages: i32,
    #[serde(default = "default_journal_size_limit_bytes")]
    pub journal_size_limit_bytes: i64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct TelemetryConfig {
    #[serde(default = "default_metrics_listen")]
    pub metrics_listen: String,
    #[serde(default = "default_log_level")]
    pub log_level: String,
    #[serde(default)]
    pub log_json: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ShutdownConfig {
    #[serde(default = "default_grace_period_seconds")]
    pub grace_period_seconds: u64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct NginxConfig {
    #[serde(default = "default_nginx_tls_upstream")]
    pub tls_upstream: std::net::SocketAddr,
    #[serde(default = "default_nginx_http_upstream")]
    pub http_upstream: std::net::SocketAddr,
    #[serde(default = "default_tunnel_enabled")]
    pub tunnel_enabled: bool,
    /// Built from `[[services]].web_path` at load; `None` keeps the upstream bridge.
    #[serde(skip)]
    pub web: Option<std::sync::Arc<crate::web::WebGateway>>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AcmeConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_acme_email")]
    pub email: String,
    #[serde(default = "default_acme_webroot")]
    pub webroot: PathBuf,
    #[serde(default = "default_acme_cert_dir")]
    pub cert_dir: PathBuf,
    #[serde(default)]
    pub staging: bool,
    #[serde(default = "default_acme_renew_days")]
    pub renew_before_days: u64,
    #[serde(default = "default_nginx_reload")]
    pub nginx_reload_command: Option<String>,
    /// Custom domains for Let's Encrypt only (not `*.idr.to` FQHNs).
    /// Native IDR names use the Relay wildcard cert; ACME is refused for them.
    #[serde(default)]
    pub domains: Vec<String>,
}

impl Default for NginxConfig {
    fn default() -> Self {
        Self {
            tls_upstream: default_nginx_tls_upstream(),
            http_upstream: default_nginx_http_upstream(),
            tunnel_enabled: default_tunnel_enabled(),
            web: None,
        }
    }
}

impl Default for AcmeConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            email: default_acme_email(),
            webroot: default_acme_webroot(),
            cert_dir: default_acme_cert_dir(),
            staging: false,
            renew_before_days: default_acme_renew_days(),
            nginx_reload_command: default_nginx_reload(),
            domains: Vec::new(),
        }
    }
}

impl Default for RelayConnectionsConfig {
    fn default() -> Self {
        Self {
            initial_table_capacity: default_initial_table_capacity(),
            max_table_capacity: default_max_table_capacity(),
            max_active: default_max_active(),
            idle_timeout_seconds: default_idle_timeout_seconds(),
            connect_timeout_seconds: default_connect_timeout_seconds(),
            prefer_ipv6: default_prefer_ipv6(),
            ipv4_fallback_delay_ms: default_ipv4_fallback_delay_ms(),
            failed_retry_initial_ms: default_failed_retry_initial_ms(),
            failed_retry_max_seconds: default_failed_retry_max_seconds(),
        }
    }
}

impl Default for SqliteConfig {
    fn default() -> Self {
        Self {
            path: default_sqlite_path(),
            cache_kib: default_cache_kib(),
            wal_autocheckpoint_pages: default_wal_autocheckpoint_pages(),
            journal_size_limit_bytes: default_journal_size_limit_bytes(),
        }
    }
}

impl Default for TelemetryConfig {
    fn default() -> Self {
        Self {
            metrics_listen: default_metrics_listen(),
            log_level: default_log_level(),
            log_json: false,
        }
    }
}

impl Default for ShutdownConfig {
    fn default() -> Self {
        Self {
            grace_period_seconds: default_grace_period_seconds(),
        }
    }
}

impl RelayConnectionsConfig {
    pub fn idle_timeout(&self) -> Duration {
        Duration::from_secs(self.idle_timeout_seconds)
    }

    pub fn connect_timeout(&self) -> Duration {
        Duration::from_secs(self.connect_timeout_seconds)
    }

    pub fn ipv4_fallback_delay(&self) -> Duration {
        Duration::from_millis(self.ipv4_fallback_delay_ms)
    }

    pub fn failed_retry_initial(&self) -> Duration {
        Duration::from_millis(self.failed_retry_initial_ms)
    }

    pub fn failed_retry_max(&self) -> Duration {
        Duration::from_secs(self.failed_retry_max_seconds)
    }
}

impl PresenceConfig {
    pub fn reconnect_initial(&self) -> Duration {
        Duration::from_millis(self.reconnect_initial_ms)
    }

    pub fn reconnect_max(&self) -> Duration {
        Duration::from_secs(self.reconnect_max_seconds)
    }

    pub fn connect_timeout(&self) -> Duration {
        Duration::from_secs(self.connect_timeout_seconds)
    }

    pub fn transport_fallback_delay(&self) -> Duration {
        Duration::from_millis(self.transport_fallback_delay_ms)
    }
}

impl ShutdownConfig {
    pub fn grace_period(&self) -> Duration {
        Duration::from_secs(self.grace_period_seconds)
    }
}

fn default_agent_region() -> String {
    "local".into()
}

#[derive(Debug, Clone, Deserialize)]
pub struct WebRtcConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_relay_mode")]
    pub relay_mode: String,
    #[serde(default = "default_stun_policy")]
    pub stun_policy: String,
    #[serde(default = "default_webrtc_max_sessions")]
    pub max_sessions: u32,
    #[serde(default = "default_turn_probe_enabled")]
    pub turn_probe_enabled: bool,
    #[serde(default = "default_webrtc_negotiation_timeout_seconds")]
    pub negotiation_timeout_seconds: u64,
    #[serde(default = "default_webrtc_idle_timeout_seconds")]
    pub idle_timeout_seconds: u64,
    #[serde(default)]
    pub byor: Option<WebRtcByorConfig>,
    #[serde(default)]
    pub stun: WebRtcStunOverrideConfig,
    #[serde(default)]
    pub policy: WebRtcPolicyConfig,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct WebRtcStunOverrideConfig {
    #[serde(default)]
    pub urls: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct WebRtcByorConfig {
    pub tenant_id: String,
    #[serde(default)]
    pub stun_servers: Vec<WebRtcByorServerConfig>,
    #[serde(default)]
    pub turn_servers: Vec<WebRtcByorServerConfig>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct WebRtcByorServerConfig {
    pub urls: Vec<String>,
    pub username: Option<String>,
    pub credential: Option<Secret<String>>,
    pub region: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct WebRtcPolicyConfig {
    #[serde(default = "default_true")]
    pub deny_private_ips: bool,
    #[serde(default)]
    pub allowed_tcp_connect_suffixes: Vec<String>,
    /// Refuse streams from Sources without a Presence-verified policy
    /// (`source.policy` in the signed offer). Off by default; on for Enterprise.
    #[serde(default)]
    pub require_source_policy: bool,
}

impl Default for WebRtcPolicyConfig {
    fn default() -> Self {
        Self {
            deny_private_ips: true,
            allowed_tcp_connect_suffixes: Vec::new(),
            require_source_policy: false,
        }
    }
}

fn default_true() -> bool {
    true
}

fn default_relay_mode() -> String {
    "platform".into()
}

fn default_stun_policy() -> String {
    "google_and_idr".into()
}

fn default_webrtc_max_sessions() -> u32 {
    64
}

fn default_turn_probe_enabled() -> bool {
    true
}

fn default_webrtc_negotiation_timeout_seconds() -> u64 {
    45
}

fn default_webrtc_idle_timeout_seconds() -> u64 {
    300
}

impl Default for WebRtcConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            relay_mode: default_relay_mode(),
            stun_policy: default_stun_policy(),
            max_sessions: default_webrtc_max_sessions(),
            turn_probe_enabled: default_turn_probe_enabled(),
            negotiation_timeout_seconds: default_webrtc_negotiation_timeout_seconds(),
            idle_timeout_seconds: default_webrtc_idle_timeout_seconds(),
            byor: None,
            stun: WebRtcStunOverrideConfig::default(),
            policy: WebRtcPolicyConfig::default(),
        }
    }
}

impl WebRtcConfig {
    pub fn relay_mode(&self) -> idr_protocol::webrtc_ice::IceRelayMode {
        match self.relay_mode.as_str() {
            "byor" => idr_protocol::webrtc_ice::IceRelayMode::Byor,
            "hybrid" => idr_protocol::webrtc_ice::IceRelayMode::Hybrid,
            _ => idr_protocol::webrtc_ice::IceRelayMode::Platform,
        }
    }

    pub fn stun_policy(&self) -> idr_protocol::webrtc_ice::StunPolicy {
        match self.stun_policy.as_str() {
            "idr_only" => idr_protocol::webrtc_ice::StunPolicy::IdrOnly,
            "google_only" => idr_protocol::webrtc_ice::StunPolicy::GoogleOnly,
            "explicit" => idr_protocol::webrtc_ice::StunPolicy::Explicit,
            _ => idr_protocol::webrtc_ice::StunPolicy::GoogleAndIdr,
        }
    }

    pub fn negotiation_timeout(&self) -> Duration {
        Duration::from_secs(self.negotiation_timeout_seconds)
    }

    pub fn idle_timeout(&self) -> Duration {
        Duration::from_secs(self.idle_timeout_seconds)
    }
}

fn default_reconnect_initial_ms() -> u64 {
    250
}
fn default_reconnect_max_seconds() -> u64 {
    30
}
fn default_prefer_quic() -> bool {
    true
}
fn default_transport_fallback_delay_ms() -> u64 {
    150
}
fn default_presence_connect_timeout_seconds() -> u64 {
    10
}
fn default_initial_table_capacity() -> usize {
    1024
}
fn default_max_table_capacity() -> usize {
    4096
}
fn default_max_active() -> usize {
    64
}
fn default_idle_timeout_seconds() -> u64 {
    120
}
fn default_connect_timeout_seconds() -> u64 {
    5
}
fn default_prefer_ipv6() -> bool {
    true
}
fn default_ipv4_fallback_delay_ms() -> u64 {
    150
}
fn default_failed_retry_initial_ms() -> u64 {
    250
}
fn default_failed_retry_max_seconds() -> u64 {
    30
}
fn default_sqlite_path() -> PathBuf {
    PathBuf::from("target-quic.db")
}
fn default_cache_kib() -> i32 {
    1024
}
fn default_wal_autocheckpoint_pages() -> i32 {
    256
}
fn default_journal_size_limit_bytes() -> i64 {
    8_388_608
}
fn default_metrics_listen() -> String {
    "127.0.0.1:9090".into()
}
fn default_log_level() -> String {
    "info".into()
}
fn default_grace_period_seconds() -> u64 {
    10
}
fn default_nginx_tls_upstream() -> std::net::SocketAddr {
    "127.0.0.1:443".parse().unwrap()
}
fn default_nginx_http_upstream() -> std::net::SocketAddr {
    "127.0.0.1:80".parse().unwrap()
}
fn default_tunnel_enabled() -> bool {
    true
}
fn default_acme_email() -> String {
    "admin@idr.to".into()
}
fn default_acme_webroot() -> PathBuf {
    PathBuf::from("/var/www/acme")
}
fn default_acme_cert_dir() -> PathBuf {
    PathBuf::from("/etc/idr/certs")
}
fn default_acme_renew_days() -> u64 {
    30
}
fn default_nginx_reload() -> Option<String> {
    Some("nginx -s reload".into())
}

impl Config {
    pub fn load(path: &std::path::Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("read config {}", path.display()))?;
        let mut cfg: Config = toml::from_str(&raw).context("parse config TOML")?;
        cfg.apply_env_overrides();
        cfg.nginx.web = crate::web::WebGateway::from_config(&cfg);
        Ok(cfg)
    }

    /// Resolve entitlement JWT from `IDR_ENTITLEMENT_JWT` or `[auth].entitlement_jwt_path`.
    pub fn resolve_entitlement_jwt(&self) -> anyhow::Result<Option<String>> {
        if let Ok(v) = std::env::var("IDR_ENTITLEMENT_JWT") {
            let t = v.trim();
            if !t.is_empty() {
                return Ok(Some(t.to_string()));
            }
        }
        if let Some(path) = &self.auth.entitlement_jwt_path {
            let raw = std::fs::read_to_string(path)
                .with_context(|| format!("read entitlement JWT from {}", path.display()))?;
            let t = raw.trim();
            if t.is_empty() {
                anyhow::bail!("entitlement JWT file empty: {}", path.display());
            }
            return Ok(Some(t.to_string()));
        }
        Ok(None)
    }

    fn apply_env_overrides(&mut self) {
        if let Ok(v) = std::env::var("IDR_TARGET_FQHN") {
            self.target.fqhn = v;
        }
        if let Ok(v) = std::env::var("IDR_TARGET_IDENTITY_KEY_PATH") {
            self.target.identity_key_path = Some(PathBuf::from(v));
        }
        if let Ok(v) = std::env::var("IDR_PRESENCE_DISCOVERY_URL") {
            self.presence.discovery_url = v;
        }
        if let Ok(v) = std::env::var("IDR_PRESENCE_DISCOVERY_KEY") {
            self.presence.discovery_key = v;
        }
        if let Ok(v) = std::env::var("IDR_SQLITE_PATH") {
            self.sqlite.path = PathBuf::from(v);
        }
        if let Ok(v) = std::env::var("IDR_WORKER_THREADS") {
            self.runtime.worker_threads = v.parse().ok().filter(|n: &usize| *n > 0);
        }
        if let Ok(v) = std::env::var("IDR_METRICS_LISTEN") {
            self.telemetry.metrics_listen = v;
        }
        if let Ok(v) = std::env::var("IDR_LOG_LEVEL") {
            self.telemetry.log_level = v;
        }
        if let Ok(v) = std::env::var("IDR_LOG_JSON") {
            self.telemetry.log_json = matches!(v.as_str(), "1" | "true" | "TRUE" | "yes");
        }
        if let Ok(v) = std::env::var("IDR_RELAY_MAX_ACTIVE") {
            if let Ok(n) = v.parse() {
                self.relay_connections.max_active = n;
            }
        }
        if let Ok(v) = std::env::var("IDR_RELAY_IDLE_TIMEOUT_SECONDS") {
            if let Ok(n) = v.parse() {
                self.relay_connections.idle_timeout_seconds = n;
            }
        }
        if let Ok(v) = std::env::var("IDR_ACME_DOMAINS") {
            self.acme.domains = v
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect();
        }
    }
}

#[cfg(test)]
mod webrtc_policy_tests {
    use super::*;

    /// The key the idr_target SDK writes (`TomlWriter`) for Enterprise Targets.
    #[test]
    fn reads_require_source_policy_from_webrtc_policy() {
        let on: WebRtcPolicyConfig =
            toml::from_str("deny_private_ips = true\nrequire_source_policy = true\n").unwrap();
        assert!(on.require_source_policy);
        let off: WebRtcPolicyConfig = toml::from_str("deny_private_ips = true\n").unwrap();
        assert!(!off.require_source_policy, "off by default");
        assert!(!WebRtcPolicyConfig::default().require_source_policy);
    }

    /// The `[acme]` block the idr_target SDK writes for verified custom domains.
    #[test]
    fn reads_sdk_acme_block() {
        let acme: AcmeConfig = toml::from_str(
            r#"
enabled = true
domains = ["app.customer.com"]
email = "a@acme.test"
staging = true
webroot = "C:\\cfg\\acme\\webroot"
cert_dir = "C:\\cfg\\acme\\certs"
nginx_reload_command = ""
"#,
        )
        .unwrap();
        assert_eq!(acme.domains, vec!["app.customer.com"]);
        assert_eq!(
            acme.cert_dir,
            std::path::PathBuf::from(r"C:\cfg\acme\certs")
        );
        assert_eq!(acme.nginx_reload_command.as_deref(), Some(""));
        crate::acme::AcmeManager::new(acme).expect("SDK block starts the manager");
    }
}

#[cfg(test)]
mod profile_config_tests {
    use super::*;

    #[test]
    fn ipc_name_is_legacy_without_profile() {
        assert_eq!(IpcConfig::default().agent_name().unwrap(), "target-agent");
    }

    #[test]
    fn ipc_name_carries_flavor_and_profile() {
        let c: IpcConfig = toml::from_str("flavor = 'dev'\nprofile_id = '0190f1a2-7b3c'").unwrap();
        assert_eq!(c.agent_name().unwrap(), "target-agent-dev-0190f1a2-7b3c");
    }

    #[test]
    fn ipc_name_rejects_half_or_unsafe_values() {
        let half = IpcConfig {
            flavor: "dev".into(),
            profile_id: String::new(),
        };
        assert!(half.agent_name().is_err());
        let bad = IpcConfig {
            flavor: "dev".into(),
            profile_id: "../x".into(),
        };
        assert!(bad.agent_name().is_err());
        let upper = IpcConfig {
            flavor: "Prod".into(),
            profile_id: "a".into(),
        };
        assert!(upper.agent_name().is_err());
    }

    #[test]
    fn runtime_defaults_to_tokio_defaults() {
        let r: RuntimeConfig = toml::from_str("").unwrap();
        assert!(r.worker_threads.is_none() && r.max_blocking_threads.is_none());
        let r: RuntimeConfig = toml::from_str("worker_threads = 2").unwrap();
        assert_eq!(r.worker_threads, Some(2));
    }
}
