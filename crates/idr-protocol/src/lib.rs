//! Shared IDR protocol types and framing.
//!
//! Canonical copy lives in the agent monorepo (idr-protocol). Keep presence and relay copies in sync until they depend on this crate.
//! Keep all copies in sync; see docs/PROTOCOL.md for the specification.

pub mod billing_party;
pub mod crypto;
pub mod discovery;
pub mod errors;
pub mod fqhn;
pub mod framing;
pub mod peer_bind;
pub mod placement;
pub mod quic_control;
pub mod signaling;
pub mod signaling_json;
pub mod stream_mux;
pub mod transfer;
pub mod tunnel;
pub mod webrtc_ice;
pub mod webrtc_signaling;

pub use billing_party::BillingPartyPair;

/// `TargetRegistration.supported_transports` token: this Target serves browser
/// tunnel bi-streams opened by the node on its Presence QUIC connection.
pub const CAP_RELAY_TUNNEL_V1: &str = "relay_tunnel_v1";
pub const PROTOCOL_VERSION: u32 = 1;
pub const ALPN_IDR_RELAY_V1: &[u8] = b"idr-relay-v1";
pub const ALPN_IDR_PRESENCE_V1: &[u8] = b"idr-presence-v1";
/// Relay→Presence control plane (mTLS, IPv6). Not used by Target agents.
pub const ALPN_IDR_PRESENCE_RELAY_V1: &[u8] = b"idr-presence-relay-v1";
pub const MAX_FRAME_BYTES: usize = 64 * 1024;
pub const MAX_SIGNALING_BYTES: usize = 16 * 1024;
pub const MAX_WEBRTC_SIGNALING_BYTES: usize = 256 * 1024;
pub const MAX_SDP_BYTES: usize = 128 * 1024;
pub const MAX_ICE_CANDIDATE_BYTES: usize = 8 * 1024;
/// QUIC application close code: Presence closed this Target connection because
/// the same host (FQHN, role, identity) registered again on another connection.
/// The Target must not reconnect at once: another agent with this identity runs
/// (ADR-0020). Older agents treat it like any close.
pub const CLOSE_SUPERSEDED: u32 = 0x10;
