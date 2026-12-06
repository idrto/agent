//! Multiplexed stream frames over a single WebRTC DataChannel (`idr-stream-v1`).
//!
//! Wire format: `[u32 BE length][postcard(StreamFrame)]`.
//!
//! # Compatibility
//!
//! Postcard enum discriminants for the original four variants are stable:
//! `Open=0`, `Data=1`, `HalfClose=2`, `Reset=3`. New variants are **appended**
//! so legacy peers can still decode historical frames. New peers must not send
//! extended frames until the remote side is known to support them (see
//! `protocol/idr-stream-v1.md`), or must tolerate legacy mode without `OpenOk`.

use serde::{Deserialize, Serialize};

use super::errors::{ProtocolError, Result};
use super::MAX_FRAME_BYTES;

/// Mux protocol major version carried in `Hello` / documented in the spec.
pub const STREAM_MUX_VERSION: u32 = 1;

/// Default per-stream receive window (bytes).
pub const INITIAL_STREAM_WINDOW: u32 = 256 * 1024;

/// Default connection-wide receive window (bytes).
pub const INITIAL_CONN_WINDOW: u32 = 16 * 1024 * 1024;

/// Feature token advertised in signaling / Hello.
pub const FEATURE_FLOW_CONTROL: &str = "flow_control_v1";
pub const FEATURE_OPEN_ACK: &str = "open_ack";
pub const FEATURE_PING: &str = "ping";
/// Credit flow control enforced in both directions, negotiated with `Hello`/`HelloAck`.
/// Every DATA frame costs [`data_charge`] against the stream and connection windows;
/// `WindowUpdate { stream_id: 0 }` returns connection credit. Peers that do not
/// negotiate it keep the pre-credit behavior.
pub const FEATURE_FLOW_CREDIT: &str = "flow_credit_v1";

/// The peer accepts `Open` from the other side (Target-initiated, even stream ids)
/// for the services it chooses; others get `OpenError`. Negotiated in `Hello`.
pub const FEATURE_PEER_OPEN: &str = "peer_open_v1";

/// Minimum credit one DATA frame costs under [`FEATURE_FLOW_CREDIT`]. Bounds the
/// number of in-flight messages, not just bytes, so tiny frames can't overflow
/// the receiver's DataChannel callback queue.
pub const MIN_DATA_CHARGE: u32 = 8 * 1024;

/// Connection receive window advertised under [`FEATURE_FLOW_CREDIT`].
pub const CREDIT_CONN_WINDOW: u32 = 4 * 1024 * 1024;

/// DataChannel callback queue slots. Sized so a full credit window plus control
/// frames always fits: overflow means the peer broke the protocol.
pub const DC_EVENT_QUEUE_CAPACITY: usize = 1024;
/// Queue slots kept for non-DATA frames (window updates, pings, opens).
pub const DC_CONTROL_HEADROOM: usize = 512;
const _: () = assert!(
    (CREDIT_CONN_WINDOW / MIN_DATA_CHARGE) as usize + DC_CONTROL_HEADROOM
        <= DC_EVENT_QUEUE_CAPACITY
);

/// Largest DATA payload that still encodes within [`MAX_FRAME_BYTES`].
pub const MAX_DATA_PAYLOAD: usize = MAX_FRAME_BYTES - 16;

/// Concurrent streams one peer may have open on a session (both directions count).
pub const MAX_STREAMS_PER_SESSION: usize = 256;

/// `Reset.reason` when a peer sends past the window it was granted.
pub const RESET_FLOW_CONTROL: u16 = 2;

/// `Reset.reason` when the Target withdrew the Source's permission for the stream.
pub const RESET_REVOKED: u16 = 3;

/// Upper bound on send credit a peer may grant; `WindowUpdate`s beyond it are ignored.
pub const MAX_SEND_CREDIT: u32 = 64 * 1024 * 1024;

/// Credit one DATA frame of `len` payload bytes costs under [`FEATURE_FLOW_CREDIT`].
pub fn data_charge(len: usize) -> u32 {
    (len as u32).max(MIN_DATA_CHARGE)
}

/// Who authenticates to the upstream service (Target-configured).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum CredentialMode {
    /// Source supplies credentials on the stream (Target is an opaque byte bridge).
    #[default]
    Source,
    /// Target holds secrets / local trust; Source does not send a DB password.
    Target,
}

/// Transport kind advertised in the live services catalog (not StreamKind).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceTransportKind {
    Http,
    Tcp,
}

/// One named service in the post-connect catalog (metadata for Source auth UX).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ServiceCatalogEntry {
    pub name: String,
    pub kind: ServiceTransportKind,
    #[serde(default)]
    pub credential_mode: CredentialMode,
    /// When true, Source must use TLS inside the mux stream (e.g. Postgres sslmode=require).
    #[serde(default)]
    pub require_upstream_tls: bool,
}

impl ServiceCatalogEntry {
    pub fn name_only(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            kind: ServiceTransportKind::Tcp,
            credential_mode: CredentialMode::Source,
            require_upstream_tls: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StreamKind {
    TlsPassthrough,
    HttpPassthrough,
    TcpConnect,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StreamOpenMeta {
    pub target_fqhn: String,
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub port: Option<u16>,
    /// Named Target service (e.g. `http`, `ollama`). Optional for legacy peers.
    /// Appended for postcard wire compatibility with historical Open frames.
    #[serde(default)]
    pub service_name: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u16)]
pub enum OpenErrorCode {
    Unspecified = 0,
    ServiceNotFound = 1,
    Unauthorized = 2,
    ConnectionRefused = 3,
    ResourceExhausted = 4,
    InvalidArgument = 5,
    FqhnMismatch = 6,
}

/// Multiplexed DataChannel frame.
///
/// **Discriminant order is part of the wire ABI — only append new variants.**
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum StreamFrame {
    Open {
        stream_id: u32,
        kind: StreamKind,
        meta: StreamOpenMeta,
    },
    Data {
        stream_id: u32,
        bytes: Vec<u8>,
    },
    HalfClose {
        stream_id: u32,
    },
    Reset {
        stream_id: u32,
        reason: u16,
    },
    /// Target accepted `Open` (or Source accepted Target-initiated open).
    OpenOk {
        stream_id: u32,
        /// Initial receive window credit granted to the peer for this stream.
        initial_window: u32,
    },
    OpenError {
        stream_id: u32,
        code: u16,
        message: String,
    },
    /// Credit the peer's send window (connection-level when `stream_id == 0`).
    WindowUpdate {
        stream_id: u32,
        credit: u32,
    },
    Ping {
        opaque: u64,
    },
    Pong {
        opaque: u64,
    },
    /// Sender will not accept new streams; `last_stream_id` is the highest id allowed.
    GoAway {
        last_stream_id: u32,
        error_code: u16,
        message: String,
    },
    AuthRefresh {
        token: Vec<u8>,
    },
    /// Connection-level capability / version handshake (optional; prefer signaling).
    Hello {
        version: u32,
        features: Vec<String>,
        /// Proposed connection receive window.
        conn_window: u32,
    },
    HelloAck {
        version: u32,
        features: Vec<String>,
        conn_window: u32,
    },
    /// Source asks Target for the live named-service catalog (post-connect).
    ServicesCatalogRequest,
    /// Target reply (and optional unsolicited push) with `openStream` names.
    ServicesCatalog {
        services: Vec<String>,
    },
    /// Structured catalog (credential mode, TLS policy). Appended for wire ABI.
    /// Target should send this after (or instead of) [`ServicesCatalog`] for new Sources.
    ServicesCatalogDetailed {
        entries: Vec<ServiceCatalogEntry>,
    },
}

impl StreamFrame {
    pub fn encode(&self) -> Result<Vec<u8>> {
        let payload =
            postcard::to_allocvec(self).map_err(|e| ProtocolError::Serialization(e.to_string()))?;
        if payload.len() > MAX_FRAME_BYTES {
            return Err(ProtocolError::FrameTooLarge(payload.len()));
        }
        let mut out = Vec::with_capacity(4 + payload.len());
        out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        out.extend_from_slice(&payload);
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 4 {
            return Err(ProtocolError::InvalidFrame);
        }
        let len = u32::from_be_bytes(bytes[0..4].try_into().unwrap()) as usize;
        if len > MAX_FRAME_BYTES {
            return Err(ProtocolError::FrameTooLarge(len));
        }
        if bytes.len() != 4 + len {
            return Err(ProtocolError::InvalidFrame);
        }
        postcard::from_bytes(&bytes[4..]).map_err(|e| ProtocolError::Serialization(e.to_string()))
    }

    pub fn stream_id(&self) -> Option<u32> {
        match self {
            Self::Open { stream_id, .. }
            | Self::Data { stream_id, .. }
            | Self::HalfClose { stream_id }
            | Self::Reset { stream_id, .. }
            | Self::OpenOk { stream_id, .. }
            | Self::OpenError { stream_id, .. }
            | Self::WindowUpdate { stream_id, .. } => Some(*stream_id),
            Self::Ping { .. }
            | Self::Pong { .. }
            | Self::GoAway { .. }
            | Self::AuthRefresh { .. }
            | Self::Hello { .. }
            | Self::HelloAck { .. }
            | Self::ServicesCatalogRequest
            | Self::ServicesCatalog { .. }
            | Self::ServicesCatalogDetailed { .. } => None,
        }
    }

    /// Frames that legacy (pre–flow-control) peers understand.
    pub fn is_legacy_compatible(&self) -> bool {
        matches!(
            self,
            Self::Open { .. } | Self::Data { .. } | Self::HalfClose { .. } | Self::Reset { .. }
        )
    }
}

/// Which mux feature set is active on a session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MuxProfile {
    /// Only Open/Data/HalfClose/Reset; Open succeeds without OpenOk.
    #[default]
    Legacy,
    /// OpenOk required; window updates enforced.
    FlowControlV1,
}

impl MuxProfile {
    pub fn from_features(features: &[String]) -> Self {
        if features.iter().any(|f| f == FEATURE_FLOW_CONTROL) {
            Self::FlowControlV1
        } else {
            Self::Legacy
        }
    }

    pub fn advertised_features(self) -> Vec<String> {
        match self {
            Self::Legacy => vec![],
            Self::FlowControlV1 => vec![
                FEATURE_FLOW_CONTROL.into(),
                FEATURE_OPEN_ACK.into(),
                FEATURE_PING.into(),
            ],
        }
    }
}

pub fn stream_kind_label(kind: StreamKind) -> &'static str {
    match kind {
        StreamKind::TlsPassthrough => "tls_passthrough",
        StreamKind::HttpPassthrough => "http_passthrough",
        StreamKind::TcpConnect => "tcp_connect",
    }
}

pub fn parse_stream_kind(s: &str) -> Option<StreamKind> {
    match s {
        "tls_passthrough" => Some(StreamKind::TlsPassthrough),
        "http_passthrough" => Some(StreamKind::HttpPassthrough),
        "tcp_connect" => Some(StreamKind::TcpConnect),
        _ => None,
    }
}

/// Source-initiated stream ids are odd; Target-initiated are even (0 reserved).
pub fn is_source_initiated_stream_id(id: u32) -> bool {
    id != 0 && id % 2 == 1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stream_frame_roundtrip() {
        let frame = StreamFrame::Open {
            stream_id: 1,
            kind: StreamKind::TlsPassthrough,
            meta: StreamOpenMeta {
                target_fqhn: "host.idr.to".into(),
                service_name: None,
                host: None,
                port: None,
            },
        };
        let enc = frame.encode().unwrap();
        let dec = StreamFrame::decode(&enc).unwrap();
        assert_eq!(frame, dec);
    }

    #[test]
    fn data_frame_roundtrip() {
        let frame = StreamFrame::Data {
            stream_id: 7,
            bytes: vec![1, 2, 3, 4, 5],
        };
        let enc = frame.encode().unwrap();
        let dec = StreamFrame::decode(&enc).unwrap();
        assert_eq!(frame, dec);
    }

    #[test]
    fn extended_frames_roundtrip() {
        let frames = [
            StreamFrame::OpenOk {
                stream_id: 1,
                initial_window: INITIAL_STREAM_WINDOW,
            },
            StreamFrame::OpenError {
                stream_id: 3,
                code: OpenErrorCode::ServiceNotFound as u16,
                message: "nope".into(),
            },
            StreamFrame::WindowUpdate {
                stream_id: 1,
                credit: 4096,
            },
            StreamFrame::Ping { opaque: 42 },
            StreamFrame::Pong { opaque: 42 },
            StreamFrame::GoAway {
                last_stream_id: 9,
                error_code: 0,
                message: "drain".into(),
            },
            StreamFrame::Hello {
                version: STREAM_MUX_VERSION,
                features: MuxProfile::FlowControlV1.advertised_features(),
                conn_window: INITIAL_CONN_WINDOW,
            },
            StreamFrame::HelloAck {
                version: STREAM_MUX_VERSION,
                features: MuxProfile::FlowControlV1.advertised_features(),
                conn_window: INITIAL_CONN_WINDOW,
            },
            StreamFrame::AuthRefresh {
                token: vec![9, 9, 9],
            },
            StreamFrame::ServicesCatalogRequest,
            StreamFrame::ServicesCatalog {
                services: vec!["ollama".into(), "lmstudio".into()],
            },
            StreamFrame::ServicesCatalogDetailed {
                entries: vec![
                    ServiceCatalogEntry {
                        name: "postgres".into(),
                        kind: ServiceTransportKind::Tcp,
                        credential_mode: CredentialMode::Source,
                        require_upstream_tls: true,
                    },
                    ServiceCatalogEntry {
                        name: "ollama".into(),
                        kind: ServiceTransportKind::Http,
                        credential_mode: CredentialMode::Target,
                        require_upstream_tls: false,
                    },
                ],
            },
        ];
        for frame in frames {
            let enc = frame.encode().unwrap();
            assert_eq!(StreamFrame::decode(&enc).unwrap(), frame);
            assert!(!frame.is_legacy_compatible());
        }
    }

    #[test]
    fn legacy_open_still_discriminant_zero() {
        // Ensure Open remains first variant (postcard index 0) for wire compat.
        let open = StreamFrame::Open {
            stream_id: 1,
            kind: StreamKind::HttpPassthrough,
            meta: StreamOpenMeta {
                target_fqhn: "t.idr.to".into(),
                service_name: None,
                host: None,
                port: None,
            },
        };
        let payload = postcard::to_allocvec(&open).unwrap();
        assert_eq!(payload[0], 0, "Open must stay postcard variant index 0");
    }

    #[test]
    fn max_data_payload_fits_one_frame() {
        let frame = StreamFrame::Data {
            stream_id: u32::MAX,
            bytes: vec![0; MAX_DATA_PAYLOAD],
        };
        frame.encode().unwrap();
    }

    #[test]
    fn odd_even_stream_ids() {
        assert!(is_source_initiated_stream_id(1));
        assert!(!is_source_initiated_stream_id(2));
        assert!(!is_source_initiated_stream_id(0));
    }
}
