//! UDP transport layer for direct peer-to-peer communication.
//!
//! Uses WebSocket relay for signaling, then establishes direct UDP connections
//! between peers via hole-punching. Falls back to WS if UDP is not possible.

use anyhow::{Context, Result};
use remote_agents_shared::{
    candidate_addrs_multi, local_candidate_ips, reflexive_endpoint, Cipher, ChannelState,
    Endpoint, TransferVia, UdpAnswer, UdpChannel, UdpChannelResult, UdpConfig, UdpOffer,
};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::{mpsc, RwLock};
use tracing::{debug, info, warn};

/// Manages multiple UDP channels to different peers.
pub struct UdpTransport {
    /// Cipher for E2E encryption
    cipher: Cipher,
    /// Active channels by peer session ID
    channels: RwLock<HashMap<String, Arc<UdpChannel>>>,
    /// Our public endpoint (discovered via relay)
    public_endpoint: RwLock<Option<Endpoint>>,
    /// Our session ID
    session_id: String,
    /// Configuration
    config: UdpConfig,
    /// Channel for outgoing signaling messages
    signal_tx: mpsc::Sender<SignalMessage>,
    /// Inbound application data received over any UDP channel, tagged with the
    /// peer session it came from. Drained by the connection loop and processed
    /// as a [`remote_agents_shared::UdpFrame`]. Without this, received UDP data
    /// would be dropped (the channel's recv side was previously discarded).
    inbound_tx: mpsc::Sender<(String, Vec<u8>)>,
}

/// Signaling messages to send via WS relay.
#[derive(Debug)]
pub enum SignalMessage {
    Offer(UdpOffer),
    Answer(UdpAnswer),
    Result(UdpChannelResult),
}

/// Transport mode for sending data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportMode {
    /// Use UDP if available, fallback to WS
    PreferUdp,
    /// Always use WS
    ForceWs,
    /// Always use UDP (fail if not available)
    ForceUdp,
}

impl UdpTransport {
    /// Create a new UDP transport manager.
    pub fn new(
        cipher: Cipher,
        session_id: String,
        signal_tx: mpsc::Sender<SignalMessage>,
        inbound_tx: mpsc::Sender<(String, Vec<u8>)>,
    ) -> Self {
        Self {
            cipher,
            channels: RwLock::new(HashMap::new()),
            public_endpoint: RwLock::new(None),
            session_id,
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

    /// Set our public endpoint (discovered from relay's YourEndpoint message).
    pub async fn set_public_endpoint(&self, endpoint: Endpoint) {
        info!("UDP public endpoint: {}", endpoint);
        *self.public_endpoint.write().await = Some(endpoint);
    }

    /// Get our public endpoint if known.
    pub async fn public_endpoint(&self) -> Option<Endpoint> {
        *self.public_endpoint.read().await
    }

    /// Initiate a UDP channel to a peer.
    pub async fn offer_channel(&self, peer_session: String) -> Result<String> {
        // Reuse a live channel; REPLACE a dead one (QUIC stream ended →
        // `Disconnected`, punch exhausted → `Fallback`, closed → `Closed`).
        // Without this a dead entry pinned itself in the map forever and all
        // bulk silently fell back to the slow relay until restart. A channel
        // still punching (`Probing`) is left alone so we don't race its own
        // handshake.
        // (Clone the entry out: the map's read guard must not be held across
        // the `is_ready`/`state` awaits below.)
        let existing = self.channels.read().await.get(&peer_session).cloned();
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
            // offer may have swapped in a live one meanwhile), and shut it
            // down so its parked loops and socket don't outlive the entry.
            let dead = {
                let mut channels = self.channels.write().await;
                match channels.get(&peer_session) {
                    Some(cur) if Arc::ptr_eq(cur, &ch) => channels.remove(&peer_session),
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
        self.spawn_inbound_forwarder(peer_session.clone(), recv_rx);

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
            from_session: self.session_id.clone(),
            to_session: peer_session.clone(),
            local_endpoint,
            local_candidates,
            public_endpoint,
            nonce: channel.local_nonce(),
        };

        // Store channel — but lose the race gracefully: if a concurrent offer
        // for the same peer already inserted one (both passed the check above
        // before either inserted), keep theirs and drop ours rather than
        // clobber it — a clobber orphaned the loser's forwarder and socket
        // and left its offers/answers mismatched. Same as the controller-side
        // twin (relay_udp.rs). Ours is simply dropped: its receiver goes with
        // it, so the forwarder we spawned for it exits on its own.
        {
            let mut channels = self.channels.write().await;
            if let Some(ch) = channels.get(&peer_session) {
                return Ok(ch.channel_id.clone());
            }
            channels.insert(peer_session.clone(), Arc::new(channel));
        }

        // Send offer via signaling
        self.signal_tx
            .send(SignalMessage::Offer(offer))
            .await
            .context("Failed to send UDP offer")?;

        info!("Sent UDP offer to {} (channel {})", peer_session, channel_id);
        Ok(channel_id)
    }

    /// Handle incoming UDP offer.
    pub async fn handle_offer(&self, offer: UdpOffer) -> Result<()> {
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

        // Probe every candidate the offerer advertised (all its interfaces +
        // public); punch_hole locks onto the reachable one — local for
        // same-host/LAN, public across NATs.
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
            from_session: self.session_id.clone(),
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

        // Hole-punch, then start the recv/retransmit loops — but only AFTER the
        // punch succeeds, so they don't race punch_hole for probe packets on the
        // shared socket (recv_loop would otherwise swallow ProbeAcks).
        spawn_punch_then_loops(channel, offer.channel_id.clone(), self.signal_tx.clone(), true);

        Ok(())
    }

    /// Handle incoming UDP answer.
    pub async fn handle_answer(&self, answer: UdpAnswer) -> Result<()> {
        info!(
            "Received UDP answer from {} (channel {})",
            answer.from_session, answer.channel_id
        );

        if !answer.accepted {
            warn!("Peer rejected UDP channel {}", answer.channel_id);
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
            .ok_or_else(|| anyhow::anyhow!("No channel for peer {}", answer.from_session))?;

        // Set peer endpoint
        channel
            .set_peer_candidates(
                candidate_addrs_multi(answer.local_endpoint, &answer.local_candidates, answer.public_endpoint),
                answer.nonce,
            )
            .await;

        // Hole-punch, then start recv/retransmit loops only on success (see
        // handle_offer — avoids racing punch_hole for probe packets).
        spawn_punch_then_loops(channel.clone(), answer.channel_id.clone(), self.signal_tx.clone(), false);

        Ok(())
    }

    /// Check if we have an active UDP channel to a peer.
    pub async fn has_udp_channel(&self, peer_session: &str) -> bool {
        // Clone the channel out: the map's read guard must not be held across
        // the `is_ready` await.
        match self.channels.read().await.get(peer_session).cloned() {
            Some(channel) => channel.is_ready().await,
            None => false,
        }
    }

    /// Which transport a transfer to `peer_session` would use right now:
    /// `Some(Quic)`/`Some(Arq)` when a ready direct channel exists (recorded
    /// in `TransferStatus::via`), `None` when it would ride the relay.
    pub async fn channel_via(&self, peer_session: &str) -> Option<TransferVia> {
        let ch = self.channels.read().await.get(peer_session).cloned()?;
        if !ch.is_ready().await {
            return None;
        }
        Some(if ch.is_quic() { TransferVia::Quic } else { TransferVia::Arq })
    }

    /// Send data to a peer via UDP (if available).
    /// Returns true if sent via UDP, false if should use WS fallback.
    /// `send_reliable` is flow-controlled (cwnd pacing), so it legitimately takes
    /// as long as the path needs — do NOT cap it with a short timeout (that would
    /// spuriously fall back to the relay for any large/paced slice).
    pub async fn send_via_udp(&self, peer_session: &str, data: &[u8]) -> Result<bool> {
        // Clone the channel out and DROP the map's read guard before the
        // flow-controlled send: it legitimately takes as long as the path needs
        // (seconds per slice on a slow link), and holding the guard that long
        // starves every writer (offer/close) — and while a writer is queued,
        // tokio's write-preferring RwLock parks new readers too, so two
        // transfers to different peers would head-of-line block each other.
        let channel = self.channels.read().await.get(peer_session).cloned();
        match channel {
            Some(channel) if channel.is_ready().await => {
                channel.send_reliable(data).await?;
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    /// Send unreliable data via UDP.
    pub async fn send_unreliable(&self, peer_session: &str, data: &[u8]) -> Result<bool> {
        // Same clone-out rule as `send_via_udp`.
        let channel = self.channels.read().await.get(peer_session).cloned();
        match channel {
            Some(channel) if channel.is_ready().await => {
                channel.send_unreliable(data).await?;
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    /// Close all UDP channels and stop every task parked on them. Called when
    /// the relay session ends: each reconnect builds a fresh transport, so
    /// without this the old channels' sockets and ARQ/QUIC tasks would leak
    /// for the life of the process.
    pub async fn close_all(&self) -> Result<()> {
        // Drain the map under a short write guard; shut the channels down
        // outside it (each `shutdown` awaits).
        let channels = std::mem::take(&mut *self.channels.write().await);
        for (peer, channel) in channels {
            if let Err(e) = channel.shutdown().await {
                debug!("UDP channel to {} shutdown: {}", peer, e);
            }
        }
        Ok(())
    }

    /// Close a specific channel and stop the tasks parked on it.
    pub async fn close_channel(&self, peer_session: &str) -> Result<()> {
        let channel = self.channels.write().await.remove(peer_session);
        if let Some(channel) = channel {
            channel.shutdown().await?;
        }
        Ok(())
    }
}

/// Hole-punch a channel in the background; start its recv + retransmit loops
/// only after the punch succeeds, then report the result via signaling. Gating
/// the loops on punch success prevents `recv_loop` from stealing probe packets
/// from `punch_hole` on the shared UDP socket.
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
    use std::time::Duration;

    type Rxs = (
        mpsc::Receiver<SignalMessage>,
        mpsc::Receiver<(String, Vec<u8>)>,
    );

    fn transport(session: &str) -> (UdpTransport, Rxs) {
        let cipher = Cipher::from_passphrase("test-key");
        let (sig_tx, sig_rx) = mpsc::channel(16);
        let (in_tx, in_rx) = mpsc::channel(16);
        (
            UdpTransport::new(cipher, session.to_string(), sig_tx, in_tx),
            (sig_rx, in_rx),
        )
    }

    fn endpoint(port: u16) -> Endpoint {
        Endpoint::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)
    }

    #[tokio::test]
    async fn test_transport_creation() {
        let (transport, _rx) = transport("test-session");
        assert!(transport.public_endpoint().await.is_none());
    }

    #[tokio::test]
    async fn set_and_get_public_endpoint() {
        let (transport, _rx) = transport("s");
        assert!(transport.public_endpoint().await.is_none());
        transport.set_public_endpoint(endpoint(4500)).await;
        assert_eq!(transport.public_endpoint().await, Some(endpoint(4500)));
    }

    #[tokio::test]
    async fn handle_answer_rejected_is_noop() {
        let (transport, _rx) = transport("me");
        let answer = UdpAnswer {
            channel_id: "c1".into(),
            from_session: "peer".into(),
            local_endpoint: endpoint(1111),
            local_candidates: Vec::new(),
            public_endpoint: None,
            nonce: [0u8; 16],
            accepted: false,
        };
        // A rejected answer is handled gracefully and creates no channel.
        transport.handle_answer(answer).await.unwrap();
        assert!(!transport.has_udp_channel("peer").await);
    }

    #[tokio::test]
    async fn handle_answer_unknown_channel_errors() {
        let (transport, _rx) = transport("me");
        let answer = UdpAnswer {
            channel_id: "c1".into(),
            from_session: "ghost".into(),
            local_endpoint: endpoint(1111),
            local_candidates: Vec::new(),
            public_endpoint: None,
            nonce: [0u8; 16],
            accepted: true,
        };
        let err = transport.handle_answer(answer).await.unwrap_err().to_string();
        assert!(err.contains("No channel for peer"), "got: {err}");
    }

    #[tokio::test]
    async fn missing_channel_falls_back_to_ws() {
        let (transport, _rx) = transport("me");
        assert!(!transport.has_udp_channel("nobody").await);
        // No channel → send returns false so the caller uses the WS fallback.
        assert!(!transport.send_via_udp("nobody", b"data").await.unwrap());
        assert!(!transport.send_unreliable("nobody", b"data").await.unwrap());
    }

    #[tokio::test]
    async fn close_missing_channel_is_noop() {
        let (transport, _rx) = transport("me");
        // Closing an unknown channel and an empty transport both succeed.
        transport.close_channel("nobody").await.unwrap();
        transport.close_all().await.unwrap();
    }

    /// `send_via_udp` must not hold the channel map's read guard through the
    /// flow-controlled send: with the old code a send parked on a full cwnd
    /// window pinned the map, so a concurrent `close_channel` (a write lock)
    /// never returned — and, tokio's RwLock being write-preferring, neither
    /// did any later reader.
    #[tokio::test]
    async fn a_parked_send_does_not_pin_the_channel_map() {
        let (transport, _rx) = transport("me");
        let transport = Arc::new(transport);
        let (channel, _recv) = UdpChannel::new(
            "c-parked".into(),
            transport.cipher.clone(),
            UdpConfig::default(),
        )
        .await
        .unwrap();
        // A "peer" that never ACKs: a closed loopback port. The packets leave
        // fine, nothing ever comes back, so the window never opens again.
        channel
            .force_connected_to("127.0.0.1:9".parse().unwrap())
            .await;
        transport
            .channels
            .write()
            .await
            .insert("peer".into(), Arc::new(channel));

        // Fill the flow-control window (32 unacked packets) and keep pushing:
        // everything past the window parks in the cwnd wait.
        let senders: Vec<_> = (0u8..64)
            .map(|i| {
                let transport = transport.clone();
                tokio::spawn(async move { transport.send_via_udp("peer", &[i]).await })
            })
            .collect();
        tokio::time::sleep(Duration::from_millis(300)).await;

        // The map must stay writable while those sends are parked.
        tokio::time::timeout(Duration::from_secs(2), transport.close_channel("peer"))
            .await
            .expect("close_channel must not block behind a parked send")
            .unwrap();
        assert!(!transport.has_udp_channel("peer").await);

        for s in senders {
            s.abort();
        }
    }

    /// Full transport flow over real loopback sockets: offer → answer →
    /// hole-punch → send → inbound forwarder. Exercises `reflexive_endpoint`
    /// (iter42) and the inbound recv wiring (iter39) end-to-end. Loopback is
    /// made reachable by simulating YourEndpoint reflecting 127.0.0.1.
    #[tokio::test]
    async fn two_transports_exchange_data_over_udp() {
        // Hermetic: skip live STUN so both ends advertise loopback-reachable
        // endpoints. With live STUN a public IP would be advertised that can't
        // be reached over loopback (hairpinning), and the punch would never land.
        std::env::set_var("REMOTE_AGENTS_NO_STUN", "1");
        let cipher = Cipher::from_passphrase("udp-integ-key");
        let (a_sig, mut a_sig_rx) = mpsc::channel(16);
        let (a_in, _a_in_rx) = mpsc::channel(16);
        let a = UdpTransport::new(cipher.clone(), "A".into(), a_sig, a_in);
        let (b_sig, mut b_sig_rx) = mpsc::channel(16);
        let (b_in, mut b_in_rx) = mpsc::channel(16);
        let b = UdpTransport::new(cipher, "B".into(), b_sig, b_in);

        // Simulate YourEndpoint reflecting loopback so offers carry a reachable
        // address (reflexive_endpoint pairs this IP with each channel's UDP port).
        let lo = Endpoint::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
        a.set_public_endpoint(lo).await;
        b.set_public_endpoint(lo).await;

        // Signaling handshake (normally shuttled through the relay).
        a.offer_channel("B".into()).await.unwrap();
        let offer = match a_sig_rx.recv().await.unwrap() {
            SignalMessage::Offer(o) => o,
            other => panic!("expected Offer, got {other:?}"),
        };
        b.handle_offer(offer).await.unwrap();
        let answer = loop {
            match b_sig_rx.recv().await.unwrap() {
                SignalMessage::Answer(a) => break a,
                _ => continue, // skip any Result frames
            }
        };
        a.handle_answer(answer).await.unwrap();

        // Wait for hole-punch to connect both ends.
        let mut connected = false;
        for _ in 0..120 {
            if a.has_udp_channel("B").await && b.has_udp_channel("A").await {
                connected = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(connected, "UDP channels did not connect over loopback");

        // A sends application data → B's inbound queue receives it (tagged "A").
        assert!(a.send_via_udp("B", b"hello-udp").await.unwrap());
        let (peer, data) = tokio::time::timeout(Duration::from_secs(3), b_in_rx.recv())
            .await
            .expect("inbound timed out")
            .expect("inbound channel closed");
        assert_eq!(peer, "A");
        assert_eq!(data, b"hello-udp");
    }
}
