//! UDP transport layer for direct peer-to-peer communication with agents.
//!
//! MCP server initiates UDP connections to agents for faster data transfer.
//! Falls back to WebSocket if UDP hole-punching fails.

use anyhow::{Context, Result};
use remote_agents_shared::{
    candidate_addrs_multi, local_candidate_ips, reflexive_endpoint, Cipher, ChannelState,
    Endpoint, TransferVia, UdpAnswer, UdpChannel, UdpChannelResult, UdpConfig, UdpOffer,
};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::{mpsc, RwLock};
use tracing::{debug, info, warn};

/// Manages multiple UDP channels to different agents.
pub struct UdpTransport {
    /// Cipher for E2E encryption
    cipher: Cipher,
    /// Active channels by agent session ID
    channels: RwLock<HashMap<String, Arc<UdpChannel>>>,
    /// Our public endpoint (discovered via relay)
    public_endpoint: RwLock<Option<Endpoint>>,
    /// Our session ID
    session_id: RwLock<Option<String>>,
    /// Configuration
    config: UdpConfig,
    /// Channel for outgoing signaling messages
    signal_tx: mpsc::Sender<SignalMessage>,
    /// Inbound application data received over any UDP channel, tagged with the
    /// peer session it came from. The controller drains this to resolve replies
    /// and execute commands that arrived over UDP — without it the controller is
    /// send-only and any reply/command over UDP is silently dropped.
    inbound_tx: mpsc::Sender<(String, Vec<u8>)>,
}

/// Signaling messages to send via WS relay.
#[derive(Debug)]
pub enum SignalMessage {
    Offer(UdpOffer),
    Answer(UdpAnswer),
    Result(UdpChannelResult),
}

impl UdpTransport {
    /// Create a new UDP transport manager. `inbound_tx` receives `(peer_session,
    /// bytes)` for application data arriving over any channel.
    pub fn new(
        cipher: Cipher,
        signal_tx: mpsc::Sender<SignalMessage>,
        inbound_tx: mpsc::Sender<(String, Vec<u8>)>,
    ) -> Self {
        Self {
            cipher,
            channels: RwLock::new(HashMap::new()),
            public_endpoint: RwLock::new(None),
            session_id: RwLock::new(None),
            config: UdpConfig::default(),
            signal_tx,
            inbound_tx,
        }
    }

    /// Forward a channel's received application data into the shared inbound
    /// queue, tagged with the peer session, until the channel closes.
    fn spawn_inbound_forwarder(&self, peer_session: String, mut recv_rx: mpsc::Receiver<Vec<u8>>) {
        let inbound_tx = self.inbound_tx.clone();
        tokio::spawn(async move {
            while let Some(data) = recv_rx.recv().await {
                if inbound_tx.send((peer_session.clone(), data)).await.is_err() {
                    break;
                }
            }
        });
    }

    /// Set our session ID (after authentication).
    pub async fn set_session_id(&self, session_id: String) {
        *self.session_id.write().await = Some(session_id);
    }

    /// Set our public endpoint (discovered from relay's YourEndpoint message).
    pub async fn set_public_endpoint(&self, endpoint: Endpoint) {
        info!("UDP public endpoint: {}", endpoint);
        *self.public_endpoint.write().await = Some(endpoint);
    }

    /// Get our public endpoint if known.
    pub async fn public_endpoint(&self) -> Option<Endpoint> {
        *self.public_endpoint.read().await
    }

    /// Initiate a UDP channel to an agent.
    pub async fn offer_channel(&self, agent_session: String) -> Result<String> {
        let session_id = self
            .session_id
            .read()
            .await
            .clone()
            .ok_or_else(|| anyhow::anyhow!("Session ID not set"))?;

        // Never dial ourselves: a self-channel would route own-id commands (the
        // `send_file`-with-no-agent_id loopback) into our own recv path instead of
        // the WS handler that knows how to source a transfer.
        if agent_session == session_id {
            anyhow::bail!("refusing to open a UDP channel to self");
        }

        // Reuse only a channel that can actually carry data. A dead entry
        // (QUIC stream ended → `Disconnected`, punch exhausted → `Fallback`,
        // closed → `Closed`) previously poisoned the map forever: every later
        // offer "reused" it, so after ONE channel death all bulk silently fell
        // back to the slow relay until the process restarted. Drop the dead
        // entry and re-offer instead. A channel still punching (`Probing`) is
        // left alone — clobbering it would race its own handshake. (Callers
        // that re-offer on roster refresh guard with `has_channel`, so this
        // mainly serves explicit dials from transfer starts.)
        // (Clone the entry out: the map's read guard must not be held across
        // the `is_ready`/`state` awaits below.)
        let existing = self.channels.read().await.get(&agent_session).cloned();
        if let Some(ch) = existing {
            if ch.is_ready().await {
                return Ok(ch.channel_id.clone());
            }
            let st = ch.state().await;
            if !matches!(
                st,
                ChannelState::Closed | ChannelState::Disconnected | ChannelState::Fallback
            ) {
                return Ok(ch.channel_id.clone());
            }
            // Dead: take out exactly the channel we judged dead (a concurrent
            // dial may have swapped in a live one meanwhile), and shut it
            // down so its parked loops and socket don't outlive the entry.
            let dead = {
                let mut channels = self.channels.write().await;
                match channels.get(&agent_session) {
                    Some(cur) if Arc::ptr_eq(cur, &ch) => channels.remove(&agent_session),
                    _ => None,
                }
            };
            if let Some(dead) = dead {
                let _ = dead.shutdown().await;
            }
        }

        let channel_id = uuid::Uuid::new_v4().to_string();

        let (channel, recv_rx) = UdpChannel::new(
            channel_id.clone(),
            self.cipher.clone(),
            self.config.clone(),
        )
        .await
        .context("Failed to create UDP channel")?;
        self.spawn_inbound_forwarder(agent_session.clone(), recv_rx);

        let local_endpoint = channel.advertised_endpoint()?;
        
        // Try STUN discovery first, fall back to relay-provided endpoint
        let public_endpoint = match channel.discover_public_endpoint().await {
            Some(ep) => {
                info!("STUN discovered public endpoint: {}", ep);
                Some(ep)
            }
            None => {
                debug!("STUN discovery failed, using relay endpoint");
                reflexive_endpoint(*self.public_endpoint.read().await, local_endpoint)
            }
        };

        let local_candidates: Vec<Endpoint> = local_candidate_ips()
            .into_iter()
            .map(|ip| Endpoint::new(ip, local_endpoint.port))
            .collect();
        let offer = UdpOffer {
            channel_id: channel_id.clone(),
            from_session: session_id,
            to_session: agent_session.clone(),
            local_endpoint,
            local_candidates,
            public_endpoint,
            nonce: channel.local_nonce(),
        };

        // Store channel — but lose the race gracefully: if a concurrent dial for
        // the same session already inserted one (both passed the read-check above
        // before either inserted), keep theirs and drop ours rather than clobber.
        {
            let mut channels = self.channels.write().await;
            if let Some(ch) = channels.get(&agent_session) {
                return Ok(ch.channel_id.clone());
            }
            channels.insert(agent_session.clone(), Arc::new(channel));
        }

        // Send offer via signaling
        self.signal_tx
            .send(SignalMessage::Offer(offer))
            .await
            .context("Failed to send UDP offer")?;

        info!(
            "Sent UDP offer to {} (channel {})",
            agent_session, channel_id
        );
        Ok(channel_id)
    }

    /// Handle incoming UDP offer from an agent.
    pub async fn handle_offer(&self, offer: UdpOffer) -> Result<()> {
        let session_id = self
            .session_id
            .read()
            .await
            .clone()
            .ok_or_else(|| anyhow::anyhow!("Session ID not set"))?;

        info!(
            "Received UDP offer from {} (channel {})",
            offer.from_session, offer.channel_id
        );

        let (channel, recv_rx) = UdpChannel::new(
            offer.channel_id.clone(),
            self.cipher.clone(),
            self.config.clone(),
        )
        .await
        .context("Failed to create UDP channel for answer")?;
        self.spawn_inbound_forwarder(offer.from_session.clone(), recv_rx);

        let local_endpoint = channel.advertised_endpoint()?;
        
        // Try STUN discovery first, fall back to relay-provided endpoint
        let public_endpoint = match channel.discover_public_endpoint().await {
            Some(ep) => {
                info!("STUN discovered public endpoint: {}", ep);
                Some(ep)
            }
            None => {
                debug!("STUN discovery failed, using relay endpoint");
                reflexive_endpoint(*self.public_endpoint.read().await, local_endpoint)
            }
        };

        // Probe every candidate the offerer advertised (all interfaces + public);
        // punch_hole locks onto the reachable one — local for same-host/LAN,
        // public across NATs.
        channel
            .set_peer_candidates(
                candidate_addrs_multi(offer.local_endpoint, &offer.local_candidates, offer.public_endpoint),
                offer.nonce,
            )
            .await;

        let local_candidates: Vec<Endpoint> = local_candidate_ips()
            .into_iter()
            .map(|ip| Endpoint::new(ip, local_endpoint.port))
            .collect();
        let answer = UdpAnswer {
            channel_id: offer.channel_id.clone(),
            from_session: session_id,
            local_endpoint,
            local_candidates,
            public_endpoint,
            nonce: channel.local_nonce(),
            accepted: true,
        };

        let channel = Arc::new(channel);

        // Store channel. A simultaneous cross-offer (both sides dialled at
        // once) lands here with an entry already present: take the previous
        // one out AND shut it down, so its parked loops and socket don't
        // outlive the clobber.
        let previous = {
            let mut channels = self.channels.write().await;
            channels.insert(offer.from_session.clone(), channel.clone())
        };
        if let Some(previous) = previous {
            let _ = previous.shutdown().await;
        }

        // Send answer
        self.signal_tx
            .send(SignalMessage::Answer(answer))
            .await
            .context("Failed to send UDP answer")?;

        // Hole-punch, then start recv/retransmit only on success (so they don't
        // race punch_hole for probe packets on the shared socket).
        spawn_punch_then_loops(channel, offer.channel_id.clone(), self.signal_tx.clone(), true);

        Ok(())
    }

    /// Handle incoming UDP answer from an agent.
    pub async fn handle_answer(&self, answer: UdpAnswer) -> Result<()> {
        info!(
            "Received UDP answer from {} (channel {})",
            answer.from_session, answer.channel_id
        );

        if !answer.accepted {
            warn!("Agent rejected UDP channel {}", answer.channel_id);
            return Ok(());
        }

        // Clone the channel out — the map's read guard must not be held
        // across the awaits below.
        let channel = self
            .channels
            .read()
            .await
            .get(&answer.from_session)
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("No channel for agent {}", answer.from_session))?;

        channel
            .set_peer_candidates(
                candidate_addrs_multi(answer.local_endpoint, &answer.local_candidates, answer.public_endpoint),
                answer.nonce,
            )
            .await;

        // Hole-punch, then start recv/retransmit only on success (see
        // handle_offer — avoids racing punch_hole for probe packets).
        spawn_punch_then_loops(channel.clone(), answer.channel_id.clone(), self.signal_tx.clone(), false);

        Ok(())
    }

    /// Check if we have an active UDP channel to an agent.
    pub async fn has_udp_channel(&self, agent_session: &str) -> bool {
        // Clone the channel out: the map's read guard must not be held across
        // the `is_ready` await.
        match self.channels.read().await.get(agent_session).cloned() {
            Some(channel) => channel.is_ready().await,
            None => false,
        }
    }

    /// Which transport a transfer to `agent_session` would use right now:
    /// `Some(Quic)`/`Some(Arq)` when a ready direct channel exists (recorded
    /// in `TransferStatus::via`), `None` when it would ride the relay.
    pub async fn channel_via(&self, agent_session: &str) -> Option<TransferVia> {
        let ch = self.channels.read().await.get(agent_session).cloned()?;
        if !ch.is_ready().await {
            return None;
        }
        Some(if ch.is_quic() { TransferVia::Quic } else { TransferVia::Arq })
    }

    /// Whether a channel entry already exists for this session, in ANY state
    /// (connected or mid-handshake). Used to avoid re-offering — and thereby
    /// clobbering an in-flight handshake — when the agent list is refreshed.
    pub async fn has_channel(&self, agent_session: &str) -> bool {
        self.channels.read().await.contains_key(agent_session)
    }

    /// Send data to an agent via UDP (if available).
    /// Returns true if sent via UDP, false if should use WS fallback.
    pub async fn send_via_udp(&self, agent_session: &str, data: &[u8]) -> Result<bool> {
        // Clone the channel out and DROP the map's read guard before the
        // flow-controlled send: it legitimately takes as long as the path needs
        // (seconds per slice on a slow link), and holding the guard that long
        // starves every writer (offer/close) — and while a writer is queued,
        // tokio's write-preferring RwLock parks new readers too, so two
        // transfers to different agents would head-of-line block each other.
        let channel = self.channels.read().await.get(agent_session).cloned();
        match channel {
            Some(channel) if channel.is_ready().await => {
                channel.send_reliable(data).await?;
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    /// Send unreliable data via UDP.
    pub async fn send_unreliable(&self, agent_session: &str, data: &[u8]) -> Result<bool> {
        // Same clone-out rule as `send_via_udp`.
        let channel = self.channels.read().await.get(agent_session).cloned();
        match channel {
            Some(channel) if channel.is_ready().await => {
                channel.send_unreliable(data).await?;
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    /// Close a specific channel and stop the tasks parked on it.
    pub async fn close_channel(&self, agent_session: &str) -> Result<()> {
        let channel = self.channels.write().await.remove(agent_session);
        if let Some(channel) = channel {
            channel.shutdown().await?;
        }
        Ok(())
    }

    /// Close all UDP channels and stop every task parked on them.
    pub async fn close_all(&self) -> Result<()> {
        // Drain the map under a short write guard; shut the channels down
        // outside it (each `shutdown` awaits).
        let channels = std::mem::take(&mut *self.channels.write().await);
        for (agent, channel) in channels {
            if let Err(e) = channel.shutdown().await {
                debug!("UDP channel to {} shutdown: {}", agent, e);
            }
        }
        Ok(())
    }
}

/// Hole-punch a channel, then start its recv + retransmit loops only after the
/// punch succeeds (so `recv_loop` doesn't steal probe packets from `punch_hole`
/// on the shared UDP socket), reporting the outcome via signaling.
fn spawn_punch_then_loops(
    channel: Arc<UdpChannel>,
    channel_id: String,
    signal_tx: mpsc::Sender<SignalMessage>,
    is_server: bool,
) {
    tokio::spawn(async move {
        match channel.punch_hole().await {
            Ok(()) => {
                info!("UDP channel {} established", channel_id);
                // Prefer QUIC (quinn over the punched socket); fall back to the
                // userspace ARQ loops if the QUIC handshake fails.
                match channel.start_quic(is_server).await {
                    Ok(()) => info!("UDP channel {} using QUIC", channel_id),
                    Err(e) => {
                        warn!("QUIC setup failed for {} ({}); using ARQ", channel_id, e);
                        let recv_ch = channel.clone();
                        tokio::spawn(async move {
                            if let Err(e) = recv_ch.recv_loop().await {
                                debug!("UDP recv loop ended: {}", e);
                            }
                        });
                        let retrans_ch = channel.clone();
                        tokio::spawn(async move {
                            if let Err(e) = retrans_ch.retransmit_loop().await {
                                debug!("UDP retransmit loop ended: {}", e);
                            }
                        });
                    }
                }
                let _ = signal_tx
                    .send(SignalMessage::Result(UdpChannelResult {
                        channel_id,
                        success: true,
                        error: None,
                    }))
                    .await;
            }
            Err(e) => {
                warn!("UDP hole-punch failed for {}: {}", channel_id, e);
                let _ = signal_tx
                    .send(SignalMessage::Result(UdpChannelResult {
                        channel_id,
                        success: false,
                        error: Some(e.to_string()),
                    }))
                    .await;
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    fn transport() -> (UdpTransport, mpsc::Receiver<SignalMessage>) {
        let cipher = Cipher::from_passphrase("test-key");
        let (tx, rx) = mpsc::channel(16);
        (UdpTransport::new(cipher, tx, mpsc::channel(8).0), rx)
    }

    fn endpoint(port: u16) -> Endpoint {
        Endpoint::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)
    }

    #[tokio::test]
    async fn test_transport_creation() {
        let (transport, _rx) = transport();
        assert!(transport.public_endpoint().await.is_none());
    }

    #[tokio::test]
    async fn set_and_get_public_endpoint() {
        let (transport, _rx) = transport();
        assert!(transport.public_endpoint().await.is_none());
        transport.set_public_endpoint(endpoint(4500)).await;
        assert_eq!(transport.public_endpoint().await, Some(endpoint(4500)));
    }

    #[tokio::test]
    async fn offer_channel_requires_session_id() {
        let (transport, _rx) = transport();
        let err = transport
            .offer_channel("agent-x".to_string())
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("Session ID not set"), "got: {err}");
    }

    #[tokio::test]
    async fn handle_offer_requires_session_id() {
        let (transport, _rx) = transport();
        let offer = UdpOffer {
            channel_id: "c1".to_string(),
            from_session: "peer".to_string(),
            to_session: "me".to_string(),
            local_endpoint: endpoint(1111),
            local_candidates: Vec::new(),
            public_endpoint: None,
            nonce: [0u8; 16],
        };
        let err = transport.handle_offer(offer).await.unwrap_err().to_string();
        assert!(err.contains("Session ID not set"), "got: {err}");
    }

    #[tokio::test]
    async fn handle_answer_rejected_is_noop() {
        let (transport, _rx) = transport();
        let answer = UdpAnswer {
            channel_id: "c1".to_string(),
            from_session: "peer".to_string(),
            local_endpoint: endpoint(1111),
            local_candidates: Vec::new(),
            public_endpoint: None,
            nonce: [0u8; 16],
            accepted: false,
        };
        // A rejected answer is accepted gracefully and creates no channel.
        transport.handle_answer(answer).await.unwrap();
        assert!(!transport.has_channel("peer").await);
    }

    #[tokio::test]
    async fn handle_answer_unknown_channel_errors() {
        let (transport, _rx) = transport();
        let answer = UdpAnswer {
            channel_id: "c1".to_string(),
            from_session: "ghost".to_string(),
            local_endpoint: endpoint(1111),
            local_candidates: Vec::new(),
            public_endpoint: None,
            nonce: [0u8; 16],
            accepted: true,
        };
        let err = transport.handle_answer(answer).await.unwrap_err().to_string();
        assert!(err.contains("No channel for agent"), "got: {err}");
    }

    #[tokio::test]
    async fn missing_channel_falls_back_to_ws() {
        let (transport, _rx) = transport();
        assert!(!transport.has_udp_channel("nobody").await);
        assert!(!transport.has_channel("nobody").await);
        // No channel → send returns false so the caller uses the WS fallback.
        assert!(!transport.send_via_udp("nobody", b"data").await.unwrap());
        assert!(!transport.send_unreliable("nobody", b"data").await.unwrap());
    }

    /// `send_via_udp` must not hold the channel map's read guard through the
    /// flow-controlled send: with the old code a send parked on a full cwnd
    /// window pinned the map, so a concurrent `close_channel` (a write lock)
    /// never returned — and, tokio's RwLock being write-preferring, neither
    /// did any later reader.
    #[tokio::test]
    async fn a_parked_send_does_not_pin_the_channel_map() {
        let (transport, _rx) = transport();
        let transport = Arc::new(transport);
        let (channel, _recv) = UdpChannel::new(
            "c-parked".into(),
            transport.cipher.clone(),
            UdpConfig::default(),
        )
        .await
        .unwrap();
        // A "peer" that never ACKs: a closed loopback port.
        channel
            .force_connected_to("127.0.0.1:9".parse().unwrap())
            .await;
        transport
            .channels
            .write()
            .await
            .insert("agent".into(), Arc::new(channel));

        // Fill the flow-control window (32 unacked packets) and keep pushing:
        // everything past the window parks in the cwnd wait.
        let senders: Vec<_> = (0u8..64)
            .map(|i| {
                let transport = transport.clone();
                tokio::spawn(async move { transport.send_via_udp("agent", &[i]).await })
            })
            .collect();
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;

        // The map must stay writable while those sends are parked.
        tokio::time::timeout(std::time::Duration::from_secs(2), transport.close_channel("agent"))
            .await
            .expect("close_channel must not block behind a parked send")
            .unwrap();
        assert!(!transport.has_channel("agent").await);

        for s in senders {
            s.abort();
        }
    }

    #[tokio::test]
    async fn offer_channel_emits_offer_and_registers_channel() {
        let (transport, mut rx) = transport();
        transport.set_session_id("me".to_string()).await;

        let channel_id = transport.offer_channel("agent-x".to_string()).await.unwrap();

        // The offer is queued for the relay with the expected routing fields.
        match rx.recv().await.expect("offer signaled") {
            SignalMessage::Offer(o) => {
                assert_eq!(o.channel_id, channel_id);
                assert_eq!(o.from_session, "me");
                assert_eq!(o.to_session, "agent-x");
            }
            other => panic!("expected Offer, got {other:?}"),
        }
        // A channel entry now exists (mid-handshake) so we don't re-offer.
        assert!(transport.has_channel("agent-x").await);
        // ...but it isn't Connected yet (no hole-punch in a unit test).
        assert!(!transport.has_udp_channel("agent-x").await);
    }

    // Regression: a channel that can't carry data (here: freshly offered and
    // still `Disconnected`, the same state a dead QUIC/ARQ channel ends in)
    // must not be reused forever. The old "reuse any existing entry" rule
    // pinned one dead channel in the map, and after its death every transfer
    // silently crawled through the relay until the process restarted.
    #[tokio::test]
    async fn offer_channel_replaces_a_not_ready_channel() {
        let (transport, mut rx) = transport();
        transport.set_session_id("me".to_string()).await;

        let first = transport.offer_channel("agent-x".to_string()).await.unwrap();
        let second = transport.offer_channel("agent-x".to_string()).await.unwrap();
        assert_ne!(first, second, "a not-ready channel must be re-offered, not reused");
        assert!(transport.has_channel("agent-x").await);

        // Both offers were signaled to the relay.
        let mut offers = 0;
        while rx.try_recv().is_ok() {
            offers += 1;
        }
        assert_eq!(offers, 2, "each offer should be queued for signaling");
    }
}
