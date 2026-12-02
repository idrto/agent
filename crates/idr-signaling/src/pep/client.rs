//! Presence PEP client: QUIC with WSS fallback + optional DP credential presentation.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use idr_core::error::{IdrError, IdrErrorKind, Result};
use idr_dp::{
    encode_credential_frame, materialize_mtls_client, DeviceIdentity, MtlsClientMaterial,
};
use idr_protocol::discovery::PresenceServer;
use idr_protocol::fqhn;
use idr_protocol::placement::{ModuloPlacement, PresencePlacement};
use idr_protocol::webrtc_signaling::{
    WebRtcAnswer, WebRtcIceCandidate, WebRtcSessionRequest, WebRtcSessionResultCode,
};
use serde_json::Value;
use tracing::{debug, info, warn};
use uuid::Uuid;

use crate::ephemeral::{
    EphemeralSignaling, SessionPending, SignalingMessage, WebRtcSignalingClient,
};
use crate::pep::endpoint::{
    build_transport_attempts, transport_label, PresenceNetworkCaps, PresenceTransportChoice,
};
use crate::pep::quic::PepQuicEndpoint;
use crate::pep::session::PepSession;
use crate::pep::wss::connect_wss;

#[derive(Debug, Clone)]
pub struct PepClientConfig {
    pub prefer_quic: bool,
    pub connect_timeout: Duration,
    pub transport_fallback_delay: Duration,
    pub insecure_dev: bool,
    pub bind: SocketAddr,
    pub network: PresenceNetworkCaps,
}

impl Default for PepClientConfig {
    fn default() -> Self {
        Self {
            prefer_quic: true,
            connect_timeout: Duration::from_secs(10),
            // Head start for the preferred transport before the next one races it.
            // A healthy QUIC connect takes ~2 RTT, so this rarely opens a second one.
            transport_fallback_delay: Duration::from_millis(1000),
            insecure_dev: false,
            bind: SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
            network: PresenceNetworkCaps::all(),
        }
    }
}

/// Source-facing Presence PEP connector (QUIC → WSS).
pub struct PepClient {
    servers: Vec<PresenceServer>,
    cfg: PepClientConfig,
    identity: Option<DeviceIdentity>,
    mtls: Option<MtlsClientMaterial>,
    /// Dial-order rotation from [`WebRtcSignalingClient::prefer_next_presence`].
    rotate: usize,
}

impl PepClient {
    pub fn new(servers: Vec<PresenceServer>, cfg: PepClientConfig) -> Self {
        Self {
            servers,
            cfg,
            identity: None,
            mtls: None,
            rotate: 0,
        }
    }

    /// Attach DP DeviceIdentity: materializes mTLS client cert and enables in-band AuthZ.
    pub fn with_identity(mut self, identity: DeviceIdentity) -> Result<Self> {
        let material = materialize_mtls_client(&identity)
            .map_err(|e| IdrError::new(IdrErrorKind::AuthenticationFailed, e.to_string()))?;
        self.mtls = Some(material);
        self.identity = Some(identity);
        Ok(self)
    }

    pub fn identity(&self) -> Option<&DeviceIdentity> {
        self.identity.as_ref()
    }

    pub async fn connect_session(&self) -> Result<PepSession> {
        self.connect_session_ordered(0..self.servers.len()).await
    }

    /// Dial the Target's Presence nodes in placement order as a staggered race:
    /// the Target registers on primary and secondary, so either can carry the
    /// session, and a lossy path to one node no longer stalls the connect.
    async fn connect_session_ordered(
        &self,
        order: impl IntoIterator<Item = usize>,
    ) -> Result<PepSession> {
        let servers: std::collections::VecDeque<&PresenceServer> = order
            .into_iter()
            .filter_map(|i| self.servers.get(i))
            .collect();
        if servers.is_empty() {
            return Err(IdrError::new(
                IdrErrorKind::SignalingFailed,
                "no Presence servers configured",
            ));
        }
        let session = race_staggered(servers, self.cfg.transport_fallback_delay, |server| async move {
            self.connect_server(server).await.map_err(|e| {
                warn!(event = "presence.connect_failed", presence.id = %server.presence_id, error.type = "presence_connect_failed", error.message = %e);
                e
            })
        })
        .await?;
        if let Some(id) = &self.identity {
            let frame = encode_credential_frame(&id.credential)
                .map_err(|e| IdrError::new(IdrErrorKind::ProtocolError, e.to_string()))?;
            session.send_bytes(&frame).await?;
            debug!(event = "presence.credential_presented", device.ski = %id.ski);
        }
        Ok(session)
    }

    /// Dial order: dual-mod primary/secondary for `target_fqhn`, then any remaining nodes.
    fn dial_order_for_fqhn(&self, target_fqhn: &str) -> Vec<usize> {
        let n = self.servers.len();
        if n == 0 {
            return Vec::new();
        }
        let mut ordered = Vec::with_capacity(n);
        let logical = fqhn::canonicalize(target_fqhn).unwrap_or_else(|_| target_fqhn.to_string());
        if let Ok((primary, secondary)) = ModuloPlacement.primary_secondary(&logical, &self.servers)
        {
            ordered.push(primary);
            if let Some(sec) = secondary {
                ordered.push(sec);
            }
        }
        for i in 0..n {
            if !ordered.contains(&i) {
                ordered.push(i);
            }
        }
        if ordered.is_empty() {
            ordered.extend(0..n);
        }
        ordered.rotate_left(self.rotate % n);
        ordered
    }

    async fn connect_server(&self, server: &PresenceServer) -> Result<PepSession> {
        let attempts = build_transport_attempts(server, &self.cfg.network, self.cfg.prefer_quic);
        if attempts.is_empty() {
            return Err(IdrError::new(
                IdrErrorKind::SignalingFailed,
                "no compatible presence transports",
            ));
        }

        let quic = PepQuicEndpoint::new(self.cfg.bind, self.cfg.insecure_dev, self.mtls.as_ref())?;
        // A QUIC address of the other family can never work from this socket
        // ("invalid remote address"); trying it only delayed the usable one.
        let bind_v6 = self.cfg.bind.is_ipv6();
        let pending = attempts
            .into_iter()
            .filter(|c| !matches!(c, PresenceTransportChoice::Quic(a) if a.is_ipv6() != bind_v6))
            .collect::<std::collections::VecDeque<_>>();

        race_staggered(pending, self.cfg.transport_fallback_delay, |choice| {
            self.attempt(&quic, server, choice)
        })
        .await
    }

    async fn attempt(
        &self,
        quic: &PepQuicEndpoint,
        server: &PresenceServer,
        choice: PresenceTransportChoice,
    ) -> Result<PepSession> {
        let label = transport_label(choice);
        debug!(event = "presence.connect_attempt", network.transport = label, presence.id = %server.presence_id);
        let started = std::time::Instant::now();
        let result = match choice {
            PresenceTransportChoice::Quic(addr) => self.connect_quic(quic, server, addr).await,
            PresenceTransportChoice::Wss => {
                connect_wss(
                    server,
                    self.cfg.connect_timeout,
                    self.mtls.as_ref(),
                    self.cfg.insecure_dev,
                )
                .await
            }
        };
        match &result {
            Ok(_) => info!(
                event = "signaling.transport.connected",
                network.transport = label,
                server.address = %server.server_name,
                duration_ms = started.elapsed().as_millis() as u64,
            ),
            Err(e) => {
                warn!(event = "signaling.transport.disconnected", network.transport = label, reason = "transport_failed", error.type = "presence_transport_failed", error.message = %e)
            }
        }
        result
    }

    async fn connect_quic(
        &self,
        quic: &PepQuicEndpoint,
        server: &PresenceServer,
        addr: SocketAddr,
    ) -> Result<PepSession> {
        let connection = quic.connect(server, addr, self.cfg.connect_timeout).await?;
        let (send, recv) = connection
            .open_bi()
            .await
            .map_err(|e| IdrError::new(IdrErrorKind::SignalingFailed, e.to_string()))?;
        Ok(PepSession::Quic {
            connection,
            send: tokio::sync::Mutex::new(send),
            recv: tokio::sync::Mutex::new(recv),
        })
    }
}

#[async_trait]
impl WebRtcSignalingClient for PepClient {
    async fn begin_session(
        &mut self,
        request: WebRtcSessionRequest,
    ) -> Result<Box<dyn EphemeralSignaling>> {
        let order = self.dial_order_for_fqhn(&request.target_fqhn);
        let session = Arc::new(self.connect_session_ordered(order).await?);
        let req_json = serde_json::to_string(&request)
            .map_err(|e| IdrError::new(IdrErrorKind::ProtocolError, e.to_string()))?;
        session.send_json(&req_json).await?;
        Ok(Box::new(PepEphemeral {
            session,
            session_id: request.connection_id,
        }))
    }

    fn prefer_next_presence(&mut self) {
        self.rotate += 1;
    }
}

struct PepEphemeral {
    session: Arc<PepSession>,
    session_id: Uuid,
}

#[async_trait]
impl EphemeralSignaling for PepEphemeral {
    async fn next_message(&mut self) -> Result<SignalingMessage> {
        let raw = self.session.recv_json().await?;
        parse_signaling_message(&raw, self.session_id)
    }

    async fn send_ice(&mut self, candidate: WebRtcIceCandidate) -> Result<()> {
        let json = serde_json::to_string(&candidate)
            .map_err(|e| IdrError::new(IdrErrorKind::ProtocolError, e.to_string()))?;
        self.session.send_json(&json).await
    }

    async fn send_json(&mut self, json: &str) -> Result<()> {
        self.session.send_json(json).await
    }

    async fn close(&mut self) -> Result<()> {
        self.session.close().await
    }
}

fn parse_signaling_message(raw: &str, session_id: Uuid) -> Result<SignalingMessage> {
    let value: Value = serde_json::from_str(raw)
        .map_err(|e| IdrError::new(IdrErrorKind::ProtocolError, e.to_string()))?;
    let msg_type = value
        .get("message_type")
        .and_then(|v| v.as_str())
        .unwrap_or("");

    match msg_type {
        "session_pending" | "webrtc_session_pending" => {
            let pending: SessionPending = serde_json::from_value(value)
                .map_err(|e| IdrError::new(IdrErrorKind::ProtocolError, e.to_string()))?;
            Ok(SignalingMessage::Pending(pending))
        }
        "webrtc_answer" => {
            let answer: WebRtcAnswer = serde_json::from_value(value)
                .map_err(|e| IdrError::new(IdrErrorKind::ProtocolError, e.to_string()))?;
            Ok(SignalingMessage::Answer(answer))
        }
        "webrtc_ice_candidate" => {
            let cand: WebRtcIceCandidate = serde_json::from_value(value)
                .map_err(|e| IdrError::new(IdrErrorKind::ProtocolError, e.to_string()))?;
            Ok(SignalingMessage::IceCandidate(cand))
        }
        "webrtc_ice_complete" => Ok(SignalingMessage::IceComplete { session_id }),
        "webrtc_session_ack" | "webrtc_session_offer_ack" => {
            let result = value
                .get("result")
                .cloned()
                .and_then(|v| serde_json::from_value::<WebRtcSessionResultCode>(v).ok())
                .unwrap_or(WebRtcSessionResultCode::Failed);
            let detail = value
                .get("detail")
                .and_then(|v| v.as_str())
                .map(str::to_string);
            let sid = value
                .get("session_id")
                .and_then(|v| serde_json::from_value::<Uuid>(v.clone()).ok())
                .unwrap_or(session_id);
            Ok(SignalingMessage::SessionAck {
                session_id: sid,
                result,
                detail,
            })
        }
        "presence_error" | "error" => {
            let code = value.get("code").and_then(|v| v.as_str()).unwrap_or("");
            let detail = value
                .get("message")
                .and_then(|v| v.as_str())
                .unwrap_or("presence error");
            let message = if code.is_empty() {
                detail.to_string()
            } else {
                format!("{code}: {detail}")
            };
            Ok(SignalingMessage::Error { message })
        }
        other => Ok(SignalingMessage::Error {
            message: format!("unhandled presence message_type: {other}"),
        }),
    }
}

/// Staggered race (Happy Eyeballs): start the first attempt; if it has not finished
/// after `head_start`, start the next one alongside it (a lost QUIC handshake
/// retries for many seconds). A failure starts the next attempt at once. The first
/// success wins and the slower attempts are dropped; all failing returns the last error.
async fn race_staggered<C, S, F, Fut>(
    mut pending: std::collections::VecDeque<C>,
    head_start: Duration,
    mut start: F,
) -> Result<S>
where
    F: FnMut(C) -> Fut,
    Fut: std::future::Future<Output = Result<S>>,
{
    use futures::StreamExt;
    let mut running = futures::stream::FuturesUnordered::new();
    let mut last_err = None;
    loop {
        if running.is_empty() {
            let Some(next) = pending.pop_front() else {
                break;
            };
            running.push(start(next));
        }
        tokio::select! {
            done = running.next() => match done {
                Some(Ok(s)) => return Ok(s),
                Some(Err(e)) => {
                    last_err = Some(e);
                    if let Some(next) = pending.pop_front() {
                        running.push(start(next));
                    }
                }
                None => {}
            },
            _ = tokio::time::sleep(head_start), if !pending.is_empty() => {
                if let Some(next) = pending.pop_front() {
                    running.push(start(next));
                }
            }
        }
    }
    Err(last_err.unwrap_or_else(|| {
        IdrError::new(IdrErrorKind::SignalingFailed, "all PEP transports failed")
    }))
}

#[cfg(test)]
mod race_tests {
    use super::*;
    use std::collections::VecDeque;
    use std::time::Instant;

    fn err() -> IdrError {
        IdrError::new(IdrErrorKind::SignalingFailed, "fail")
    }

    #[tokio::test]
    async fn stalled_first_attempt_is_overtaken_after_head_start() {
        let t = Instant::now();
        let won = race_staggered(
            VecDeque::from([1u32, 2]),
            Duration::from_millis(50),
            |i| async move {
                if i == 1 {
                    tokio::time::sleep(Duration::from_secs(10)).await; // a lost QUIC handshake
                }
                Ok(i)
            },
        )
        .await
        .unwrap();
        assert_eq!(won, 2);
        assert!(
            t.elapsed() < Duration::from_secs(2),
            "waited {:?}",
            t.elapsed()
        );
    }

    #[tokio::test]
    async fn failure_starts_the_next_attempt_without_waiting() {
        let t = Instant::now();
        let won = race_staggered(
            VecDeque::from([1u32, 2]),
            Duration::from_secs(10),
            |i| async move {
                if i == 1 {
                    Err(err())
                } else {
                    Ok(i)
                }
            },
        )
        .await
        .unwrap();
        assert_eq!(won, 2);
        assert!(
            t.elapsed() < Duration::from_secs(2),
            "waited {:?}",
            t.elapsed()
        );
    }

    #[test]
    fn prefer_next_presence_dials_the_other_node_first() {
        let server = |id: &str| PresenceServer {
            presence_id: id.into(),
            wss_url: format!("wss://{id}.example/ws"),
            ipv4: Some("192.0.2.1".into()),
            ipv6: None,
            server_name: format!("{id}.example"),
            region: "eu".into(),
            public_key: String::new(),
            quic_port: Some(4433),
            transports: vec!["quic".into()],
        };
        let mut c = PepClient::new(vec![server("a"), server("b")], PepClientConfig::default());
        let first = c.dial_order_for_fqhn("laptop.example.idr.to");
        c.prefer_next_presence();
        let second = c.dial_order_for_fqhn("laptop.example.idr.to");
        assert_eq!(first.len(), 2);
        assert_eq!(second, vec![first[1], first[0]]);
    }

    #[tokio::test]
    async fn all_failing_returns_an_error() {
        let r = race_staggered(
            VecDeque::from([1u32, 2, 3]),
            Duration::from_millis(10),
            |_| async { Err::<u32, _>(err()) },
        )
        .await;
        assert!(r.is_err());
    }
}
