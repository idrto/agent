//! Native WebRTC peer session (libdatachannel). Built with `--features webrtc`.
//!
//! Callbacks never await or lock app state — they `try_send` onto a bounded
//! event queue (libdatachannel callback safety model).

use std::sync::{
    atomic::{AtomicBool, AtomicU64, Ordering},
    Arc,
};

use datachannel::{
    DataChannelHandler, DataChannelInfo, PeerConnectionHandler, RtcConfig, RtcDataChannel,
    RtcPeerConnection, TransportPolicy,
};
use tokio::sync::mpsc;
use tracing::warn;

use crate::webrtc::ice::ice_servers_to_urls;
use idr_protocol::webrtc_ice::{
    IceServer, IceTransportPolicy, WEBRTC_DC_LABEL, WEBRTC_DC_PROTOCOL,
};
use idr_protocol::{MAX_FRAME_BYTES, MAX_ICE_CANDIDATE_BYTES, MAX_SDP_BYTES};

type NativeChannel = Box<RtcDataChannel<ChannelHandler>>;

#[derive(Debug)]
pub struct LocalCandidate {
    pub candidate: String,
    pub mid: String,
}

#[derive(Debug)]
pub struct LocalDescription {
    pub sdp_type: String,
    pub sdp: String,
}

#[derive(Debug)]
pub enum PeerEvent {
    LocalDescription(LocalDescription),
    LocalCandidate(LocalCandidate),
    GatheringComplete,
    DataChannelOpen,
    DataChannelClosed,
    BinaryMessage(Vec<u8>),
    /// The send buffer drained below its low-water mark; bulk sends may resume.
    BufferedAmountLow,
    ConnectionFailed(String),
    Error(String),
}

enum CallbackEvent {
    Public(PeerEvent),
    IncomingChannel(NativeChannel),
}

#[derive(Clone)]
struct EventSink {
    sender: mpsc::Sender<CallbackEvent>,
    dropped: Arc<AtomicU64>,
}

impl EventSink {
    fn push(&self, event: CallbackEvent) {
        match self.sender.try_send(event) {
            Ok(()) | Err(mpsc::error::TrySendError::Closed(_)) => {}
            Err(mpsc::error::TrySendError::Full(_)) => {
                self.dropped.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    fn public(&self, event: PeerEvent) {
        self.push(CallbackEvent::Public(event));
    }
}

struct ChannelHandler {
    sink: EventSink,
    open: Arc<AtomicBool>,
    max_message_bytes: usize,
}

impl DataChannelHandler for ChannelHandler {
    fn on_open(&mut self) {
        self.open.store(true, Ordering::Release);
        self.sink.public(PeerEvent::DataChannelOpen);
    }

    fn on_closed(&mut self) {
        self.open.store(false, Ordering::Release);
        self.sink.public(PeerEvent::DataChannelClosed);
    }

    fn on_error(&mut self, error: &str) {
        self.sink
            .public(PeerEvent::Error(truncate(error, self.max_message_bytes)));
    }

    fn on_message(&mut self, message: &[u8]) {
        if message.len() > self.max_message_bytes {
            self.sink
                .public(PeerEvent::Error("received message exceeds limit".into()));
        } else {
            self.sink.public(PeerEvent::BinaryMessage(message.to_vec()));
        }
    }

    fn on_buffered_amount_low(&mut self) {
        self.sink.public(PeerEvent::BufferedAmountLow);
    }
}

struct ConnectionHandler {
    sink: EventSink,
    open: Arc<AtomicBool>,
    max_sdp_bytes: usize,
    max_candidate_bytes: usize,
    max_message_bytes: usize,
    accept_next_channel: bool,
}

impl PeerConnectionHandler for ConnectionHandler {
    type DCH = ChannelHandler;

    fn data_channel_handler(&mut self, info: DataChannelInfo) -> Self::DCH {
        let reliability = &info.reliability;
        self.accept_next_channel = info.label == WEBRTC_DC_LABEL
            && info.protocol.as_deref() == Some(WEBRTC_DC_PROTOCOL)
            && !reliability.unordered
            && !reliability.unreliable
            && reliability.max_packet_life_time == 0
            && reliability.max_retransmits == 0;
        if !self.accept_next_channel {
            self.sink.public(PeerEvent::Error(
                "rejected data channel with unexpected label/protocol/reliability".into(),
            ));
        }
        ChannelHandler {
            sink: self.sink.clone(),
            open: Arc::clone(&self.open),
            max_message_bytes: self.max_message_bytes,
        }
    }

    fn on_description(&mut self, description: datachannel::SessionDescription) {
        let sdp_type = match description.sdp_type {
            datachannel::SdpType::Offer => "offer",
            datachannel::SdpType::Answer => "answer",
            _ => {
                self.sink
                    .public(PeerEvent::Error("unsupported local SDP type".into()));
                return;
            }
        };
        let sdp = description.sdp.to_string();
        if sdp.len() > self.max_sdp_bytes {
            self.sink
                .public(PeerEvent::Error("local SDP exceeds limit".into()));
            return;
        }
        self.sink
            .public(PeerEvent::LocalDescription(LocalDescription {
                sdp_type: sdp_type.into(),
                sdp,
            }));
    }

    fn on_description_raw(&mut self, sdp: String, sdp_type: datachannel::SdpType) {
        let sdp_type = match sdp_type {
            datachannel::SdpType::Offer => "offer",
            datachannel::SdpType::Answer => "answer",
            _ => "answer",
        };
        if sdp.len() > self.max_sdp_bytes {
            self.sink
                .public(PeerEvent::Error("local SDP exceeds limit".into()));
            return;
        }
        tracing::warn!(
            event = "webrtc.using_raw_local_sdp_webrtc_sdp",
            sdp_type = sdp_type,
            sdp_len = sdp.len()
        );
        self.sink
            .public(PeerEvent::LocalDescription(LocalDescription {
                sdp_type: sdp_type.into(),
                sdp,
            }));
    }

    fn on_candidate(&mut self, candidate: datachannel::IceCandidate) {
        if candidate.candidate.len() > self.max_candidate_bytes
            || candidate.mid.len() > self.max_candidate_bytes
        {
            self.sink
                .public(PeerEvent::Error("local ICE candidate exceeds limit".into()));
            return;
        }
        self.sink.public(PeerEvent::LocalCandidate(LocalCandidate {
            candidate: candidate.candidate,
            mid: candidate.mid,
        }));
    }

    fn on_connection_state_change(&mut self, state: datachannel::ConnectionState) {
        if matches!(
            state,
            datachannel::ConnectionState::Failed | datachannel::ConnectionState::Closed
        ) {
            self.sink
                .public(PeerEvent::ConnectionFailed(format!("{state:?}")));
        }
    }

    fn on_gathering_state_change(&mut self, state: datachannel::GatheringState) {
        if state == datachannel::GatheringState::Complete {
            self.sink.public(PeerEvent::GatheringComplete);
        }
    }

    fn on_ice_state_change(&mut self, state: datachannel::IceState) {
        if matches!(
            state,
            datachannel::IceState::Failed | datachannel::IceState::Closed
        ) {
            self.sink
                .public(PeerEvent::ConnectionFailed(format!("ice:{state:?}")));
        }
    }

    fn on_data_channel(&mut self, channel: NativeChannel) {
        if self.accept_next_channel {
            self.accept_next_channel = false;
            self.sink.push(CallbackEvent::IncomingChannel(channel));
        }
    }
}

pub struct PeerConfig {
    pub ice_servers: Vec<IceServer>,
    pub ice_transport_policy: IceTransportPolicy,
    pub event_queue_capacity: usize,
    pub max_sdp_bytes: usize,
    pub max_candidate_bytes: usize,
    pub max_message_bytes: usize,
    pub buffered_amount_low_threshold: usize,
}

impl Default for PeerConfig {
    fn default() -> Self {
        Self {
            ice_servers: Vec::new(),
            ice_transport_policy: IceTransportPolicy::All,
            event_queue_capacity: idr_protocol::stream_mux::DC_EVENT_QUEUE_CAPACITY,
            max_sdp_bytes: MAX_SDP_BYTES,
            max_candidate_bytes: MAX_ICE_CANDIDATE_BYTES,
            max_message_bytes: MAX_FRAME_BYTES,
            buffered_amount_low_threshold: idr_core::BULK_LOW_WATER,
        }
    }
}

/// Responder PeerConnection for Target-Agent WebRTC sessions.
pub struct NativePeerSession {
    peer: Option<Box<RtcPeerConnection<ConnectionHandler>>>,
    channel: Option<NativeChannel>,
    receiver: mpsc::Receiver<CallbackEvent>,
    dropped: Arc<AtomicU64>,
    channel_open: Arc<AtomicBool>,
    max_message_bytes: usize,
    buffered_amount_low_threshold: usize,
}

impl NativePeerSession {
    pub fn new(config: PeerConfig) -> anyhow::Result<Self> {
        let urls = ice_servers_to_urls(&config.ice_servers);
        let (sender, receiver) = mpsc::channel(config.event_queue_capacity.max(16));
        let dropped = Arc::new(AtomicU64::new(0));
        let channel_open = Arc::new(AtomicBool::new(false));
        let sink = EventSink {
            sender,
            dropped: Arc::clone(&dropped),
        };

        tracing::debug!(event = "webrtc.webrtc_peer_ice_urls", urls = ?urls);

        let mut rtc_config = RtcConfig::new(&urls);
        rtc_config.ice_transport_policy = match config.ice_transport_policy {
            IceTransportPolicy::All => TransportPolicy::All,
            IceTransportPolicy::Relay => TransportPolicy::Relay,
        };
        rtc_config.max_message_size = config.max_message_bytes as i32;
        // Explicit create_answer() owns the answer; avoid sync auto-answer during set_remote.
        rtc_config.disable_auto_negotiation = true;

        let handler = ConnectionHandler {
            sink,
            open: Arc::clone(&channel_open),
            max_sdp_bytes: config.max_sdp_bytes,
            max_candidate_bytes: config.max_candidate_bytes,
            max_message_bytes: config.max_message_bytes,
            accept_next_channel: false,
        };
        let peer = RtcPeerConnection::new(&rtc_config, handler)
            .map_err(|e| anyhow::anyhow!("RtcPeerConnection::new: {e}"))?;

        Ok(Self {
            peer: Some(peer),
            channel: None,
            receiver,
            dropped,
            channel_open,
            max_message_bytes: config.max_message_bytes,
            buffered_amount_low_threshold: config.buffered_amount_low_threshold,
        })
    }

    pub fn set_remote_offer(&mut self, sdp: &str) -> anyhow::Result<()> {
        if sdp.len() > MAX_SDP_BYTES {
            anyhow::bail!("remote SDP too large");
        }
        // Apply raw SDP: Source may forward libdatachannel SDP that webrtc-sdp
        // cannot parse; requiring parse first silently killed the session.
        if let Err(e) = datachannel::sdp::parse_sdp(sdp, false) {
            tracing::warn!(event = "webrtc.remote_offer_webrtc_sdp_parse_failed", error.message = %e, sdp_len = sdp.len());
        }
        self.peer_mut()?
            .set_remote_description_raw(sdp, datachannel::SdpType::Offer)
            .map_err(|e| anyhow::anyhow!("set_remote_description: {e}"))?;
        Ok(())
    }

    pub fn create_answer(&mut self) -> anyhow::Result<()> {
        self.peer_mut()?
            .set_local_description(datachannel::SdpType::Answer)
            .map_err(|e| anyhow::anyhow!("create_answer: {e}"))?;
        Ok(())
    }

    pub fn add_remote_candidate(&mut self, candidate: &str, mid: &str) -> anyhow::Result<()> {
        if candidate.len() > MAX_ICE_CANDIDATE_BYTES || mid.len() > MAX_ICE_CANDIDATE_BYTES {
            anyhow::bail!("remote ICE candidate too large");
        }
        let cand = datachannel::IceCandidate {
            candidate: candidate.to_string(),
            mid: mid.to_string(),
        };
        self.peer_mut()?
            .add_remote_candidate(&cand)
            .map_err(|e| anyhow::anyhow!("add_remote_candidate: {e}"))
    }

    /// Bytes queued in the DataChannel but not yet sent.
    pub fn buffered_amount(&self) -> usize {
        self.channel.as_ref().map_or(0, |c| c.buffered_amount())
    }

    pub fn send_binary(&mut self, message: &[u8]) -> anyhow::Result<()> {
        if message.len() > self.max_message_bytes {
            anyhow::bail!("outbound message too large");
        }
        if !self.channel_open.load(Ordering::Acquire) {
            anyhow::bail!("data channel not open");
        }
        self.channel
            .as_deref_mut()
            .ok_or_else(|| anyhow::anyhow!("data channel missing"))?
            .send(message)
            .map_err(|e| anyhow::anyhow!("dc send: {e}"))
    }

    pub async fn next_event(&mut self) -> anyhow::Result<PeerEvent> {
        loop {
            let dropped = self.dropped.swap(0, Ordering::AcqRel);
            if dropped != 0 {
                // A dropped message is lost stream data: end the session. With
                // flow_credit_v1 a compliant peer can't get here (queue sizing).
                warn!(
                    event = "webrtc.webrtc_callback_queue_overflow",
                    dropped = dropped
                );
                return Ok(PeerEvent::ConnectionFailed(format!(
                    "callback queue overflow dropped={dropped}"
                )));
            }
            match self.receiver.recv().await {
                Some(CallbackEvent::Public(event)) => return Ok(event),
                Some(CallbackEvent::IncomingChannel(mut channel)) => {
                    if self.channel.is_some() {
                        return Ok(PeerEvent::Error("rejected duplicate data channel".into()));
                    }
                    channel
                        .set_buffered_amount_low_threshold(self.buffered_amount_low_threshold)
                        .map_err(|e| anyhow::anyhow!("set buffered threshold: {e}"))?;
                    self.channel = Some(channel);
                }
                None => anyhow::bail!("peer event channel closed"),
            }
        }
    }

    pub fn selected_ice_summary(&self) -> Option<(String, String, String)> {
        use idr_protocol::webrtc_ice::{ice_candidate_type, IcePath};
        let pair = self.peer.as_deref()?.selected_candidate_pair()?;
        let path = IcePath::of_pair(&pair.local, &pair.remote).map_or("unknown", IcePath::as_str);
        Some((
            path.to_string(),
            ice_candidate_type(&pair.local).to_string(),
            ice_candidate_type(&pair.remote).to_string(),
        ))
    }

    /// Direct (host / stun) or relayed (turn), from the selected ICE pair.
    pub fn ice_path(&self) -> Option<idr_protocol::webrtc_ice::IcePath> {
        let pair = self.peer.as_deref()?.selected_candidate_pair()?;
        idr_protocol::webrtc_ice::IcePath::of_pair(&pair.local, &pair.remote)
    }

    pub fn close(&mut self) {
        self.channel = None;
        self.peer = None;
        self.channel_open.store(false, Ordering::Release);
    }

    fn peer_mut(&mut self) -> anyhow::Result<&mut RtcPeerConnection<ConnectionHandler>> {
        self.peer
            .as_deref_mut()
            .ok_or_else(|| anyhow::anyhow!("peer closed"))
    }
}

fn truncate(value: &str, max_bytes: usize) -> String {
    if value.len() <= max_bytes {
        return value.to_owned();
    }
    let mut end = max_bytes;
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    value[..end].to_owned()
}

#[cfg(test)]
mod tests {
    use idr_protocol::stream_mux::{CREDIT_CONN_WINDOW, DC_CONTROL_HEADROOM, MIN_DATA_CHARGE};

    use super::*;

    /// B3: a full credit window of DATA plus control frames must fit the callback queue.
    #[test]
    fn default_queue_holds_a_full_credit_window() {
        let needed = (CREDIT_CONN_WINDOW / MIN_DATA_CHARGE) as usize + DC_CONTROL_HEADROOM;
        assert!(PeerConfig::default().event_queue_capacity >= needed);
    }

    /// Presence's TURN username (expiry:session:source:billing tag) is ~300 chars and its
    /// nodes have IPv6 URLs; libdatachannel's URL parser must accept both (MSVC regex).
    #[test]
    fn prod_shaped_turn_urls_create_a_peer() {
        let server = IceServer {
            urls: vec![
                "turn:169.58.110.93:3478".into(),
                "turn:[2a02:c207:2348:439::1]:3478".into(),
            ],
            username: Some(format!(
                "1764520000:ae092a72-c81f-45fe-80c4-1ac2963a00b7:{}",
                "t".repeat(260)
            )),
            credential: Some("Zm9vYmFy+/=".into()),
        };
        NativePeerSession::new(PeerConfig {
            ice_servers: vec![server],
            ..PeerConfig::default()
        })
        .expect("libdatachannel rejected a prod-shaped TURN server");
    }

    /// B3: a dropped callback event must end the session, never be skipped silently.
    #[tokio::test]
    async fn queue_overflow_is_fatal() {
        let mut peer = NativePeerSession::new(PeerConfig::default()).unwrap();
        peer.dropped.store(1, Ordering::Release);
        let ev = peer.next_event().await.unwrap();
        assert!(matches!(ev, PeerEvent::ConnectionFailed(_)), "got {ev:?}");
    }
}
