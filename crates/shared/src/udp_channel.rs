//! UDP channel implementation with hole-punching and reliable transport.
//!
//! This module is only available with the `udp` feature.

#[cfg(feature = "udp")]
mod channel_impl {
    use crate::crypto::Cipher;
    use crate::udp::*;
    use std::collections::HashMap;
    use std::net::SocketAddr;
    use std::sync::Arc;
    use std::time::{Duration, Instant};
    use tokio::net::UdpSocket;
    use tokio::sync::{mpsc, Mutex, Notify, RwLock};

    // Congestion control / pacing bounds. The in-flight (unacked) packet count is
    // held to `cwnd`, which grows additively per ack and halves on loss (AIMD) —
    // so the sender never bursts more than the path + (small, non-root) receive
    // buffer can absorb, which is the main throughput limiter without big buffers.
    const MIN_CWND: usize = 4;
    const INIT_CWND: usize = 32;
    // Sender-side cap on in-flight packets. 4096 * ~1.2 KB ≈ 5 MB, which fits the
    // 8 MiB SO_RCVBUF the receiver requests (honored when root/CAP_NET_ADMIN or on
    // Windows). On a high-BDP WAN (e.g. 70 MB/s × 85 ms ≈ 6 MB) the old 256 cap
    // (~307 KB) throttled to ~3.6 MB/s regardless of link speed; AIMD still halves
    // on loss, so a non-root receiver with a small buffer self-limits below this.
    const MAX_CWND: usize = 4096;
    /// Acks this far past an unacked packet imply it was lost → fast-retransmit.
    const DUPACK_THRESHOLD: u32 = 3;
    const RTO_FLOOR_MS: f64 = 50.0;
    const RTO_CEIL_MS: f64 = 4000.0;

    /// Error type for UDP channel operations.
    #[derive(Debug, thiserror::Error)]
    pub enum UdpChannelError {
        #[error("IO error: {0}")]
        Io(#[from] std::io::Error),
        #[error("Channel closed")]
        Closed,
        #[error("Hole-punching failed: {0}")]
        HolePunchFailed(String),
        #[error("Send timeout")]
        SendTimeout,
        #[error("Encryption error")]
        Crypto,
        #[error("Invalid packet")]
        InvalidPacket,
        #[error("Message too large to fragment")]
        MessageTooLarge,
    }

    /// A pending reliable packet awaiting acknowledgment.
    #[allow(dead_code)]
    struct PendingPacket {
        data: Vec<u8>,
        sequence: u32,
        sent_at: Instant,
        retries: u32,
        /// Set once we fast-retransmit this packet, so a burst of acks for later
        /// packets doesn't trigger repeated fast-retransmits of the same one.
        fast_rtx: bool,
    }

    /// A bidirectional UDP channel to a remote peer.
    pub struct UdpChannel {
        /// Unique channel ID
        pub channel_id: String,
        /// Local UDP socket
        socket: Arc<UdpSocket>,
        /// Remote peer's CONFIRMED endpoint (the candidate that answered the
        /// punch). `None` until hole-punching locks onto a working candidate.
        peer_endpoint: RwLock<Option<SocketAddr>>,
        /// Candidate peer endpoints to probe during hole-punching (local + public,
        /// ICE-style). Same-host/LAN peers connect via the local candidate; peers
        /// behind different NATs via the public one.
        peer_candidates: RwLock<Vec<SocketAddr>>,
        /// Channel state
        state: RwLock<ChannelState>,
        /// E2E encryption cipher
        cipher: Cipher,
        /// Outbound sequence number
        send_seq: Mutex<u32>,
        /// Pending reliable packets (seq -> packet)
        pending: Mutex<HashMap<u32, PendingPacket>>,
        /// Received data queue
        recv_tx: mpsc::Sender<Vec<u8>>,
        /// Configuration
        config: UdpConfig,
        /// Nonces for this channel (local, remote)
        local_nonce: [u8; 16],
        remote_nonce: RwLock<Option<[u8; 16]>>,
        /// Monotonic id assigned to each fragmented message.
        frag_msg_id: Mutex<u32>,
        /// Reassembly buffer for inbound `DataFragment` packets.
        reassembler: Mutex<FragmentReassembler>,
        /// Congestion window: max unacked reliable packets in flight (AIMD).
        cwnd: Mutex<usize>,
        /// Woken whenever a DataAck frees window space, so a paced sender resumes.
        acked: Notify,
        /// Smoothed RTT / its variation (ms), for an adaptive RTO (RFC 6298).
        srtt_ms: Mutex<Option<f64>>,
        rttvar_ms: Mutex<f64>,
        /// QUIC data path (quinn over the punched socket). When `quic_active`,
        /// `send_reliable`/`send_unreliable` hand encrypted frames to the
        /// [`quic_writer`] task through one of two mpsc lanes — control
        /// (everything) and bulk (`UdpFrame::FileData`, demultiplexed by
        /// [`crate::udp::is_bulk_frame`]) — replacing the hand-rolled ARQ. The
        /// writer task owns the stream, so no lock is held across a
        /// flow-control-blockable `write_all`, and control frames are always
        /// drained ahead of bulk data (an ack/command can't queue behind a
        /// wall of file bytes). Set the moment we commit to QUIC so the ARQ
        /// path is never used for this channel (the peer is on QUIC too).
        /// `quic_conn` is held only to keep the connection + endpoint alive.
        quic_active: std::sync::atomic::AtomicBool,
        quic_ctl: Mutex<Option<mpsc::Sender<Vec<u8>>>>,
        quic_bulk: Mutex<Option<mpsc::Sender<Vec<u8>>>>,
        quic_conn: Mutex<Option<crate::quic::QuicConn>>,
    }

    impl UdpChannel {
        /// Create a new UDP channel.
        pub async fn new(
            channel_id: String,
            cipher: Cipher,
            config: UdpConfig,
        ) -> Result<(Self, mpsc::Receiver<Vec<u8>>), UdpChannelError> {
            // Bind to any available port, with large socket buffers so a burst of
            // reliable fragments (a 256 KiB slice is ~220 packets, and pipelined
            // slices burst several at once) isn't dropped by an undersized kernel
            // queue — the main cause of retransmit stalls. The kernel clamps to
            // net.core.{r,w}mem_max; we request generously and ignore failures.
            let socket = {
                use socket2::{Domain, Socket, Type};
                let s = Socket::new(Domain::IPV4, Type::DGRAM, None)?;
                let _ = s.set_recv_buffer_size(8 * 1024 * 1024);
                let _ = s.set_send_buffer_size(8 * 1024 * 1024);
                // Windows honors the request above directly (no global cap); macOS
                // clamps to kern.ipc.maxsockbuf. Linux clamps SO_RCVBUF to
                // net.core.rmem_max (~208 KiB default) — SO_*BUFFORCE bypasses that
                // cap when we have CAP_NET_ADMIN (e.g. running as root via systemd),
                // so we get the large buffer without requiring a sysctl change.
                // Best-effort: silently ignored (EPERM) when unprivileged.
                #[cfg(target_os = "linux")]
                {
                    use std::os::unix::io::AsRawFd;
                    let fd = s.as_raw_fd();
                    let sz: libc::c_int = 8 * 1024 * 1024;
                    let p = &sz as *const libc::c_int as *const libc::c_void;
                    let len = std::mem::size_of_val(&sz) as libc::socklen_t;
                    unsafe {
                        libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_RCVBUFFORCE, p, len);
                        libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_SNDBUFFORCE, p, len);
                    }
                }
                // Windows-only: by default Winsock reports the ICMP
                // "port unreachable" answer to a send as WSAECONNRESET (10054)
                // on the NEXT recv/send of the same socket. During hole-punching
                // we deliberately probe addresses that may be closed — the peer's
                // NAT answer kills the socket and every punch after it fails
                // with "connection forcibly reset". Disable the reporting
                // (same ioctl libp2p/WebRTC/quinn use); best-effort.
                #[cfg(target_os = "windows")]
                {
                    use std::os::windows::io::AsRawSocket;
                    use windows_sys::Win32::Networking::WinSock::{SIO_UDP_CONNRESET, WSAIoctl};
                    let sock = s.as_raw_socket() as usize;
                    let mut disable: u32 = 0; // FALSE: stop surfacing resets
                    let mut returned: u32 = 0;
                    let rc = unsafe {
                        WSAIoctl(
                            sock,
                            SIO_UDP_CONNRESET,
                            &mut disable as *mut u32 as *const core::ffi::c_void,
                            std::mem::size_of::<u32>() as u32,
                            core::ptr::null_mut(),
                            0,
                            &mut returned,
                            core::ptr::null_mut(),
                            None,
                        )
                    };
                    debug_assert!(rc == 0, "SIO_UDP_CONNRESET failed: {rc}");
                }
                s.set_nonblocking(true)?;
                s.bind(&"0.0.0.0:0".parse::<SocketAddr>().unwrap().into())?;
                UdpSocket::from_std(s.into())?
            };
            let socket = Arc::new(socket);

            let (recv_tx, recv_rx) = mpsc::channel(64);

            // Generate random nonce
            let mut local_nonce = [0u8; 16];
            rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut local_nonce);

            let channel = Self {
                channel_id,
                socket,
                peer_endpoint: RwLock::new(None),
                peer_candidates: RwLock::new(Vec::new()),
                state: RwLock::new(ChannelState::Disconnected),
                cipher,
                send_seq: Mutex::new(0),
                pending: Mutex::new(HashMap::new()),
                recv_tx,
                config,
                local_nonce,
                remote_nonce: RwLock::new(None),
                frag_msg_id: Mutex::new(0),
                reassembler: Mutex::new(FragmentReassembler::new()),
                cwnd: Mutex::new(INIT_CWND),
                acked: Notify::new(),
                srtt_ms: Mutex::new(None),
                rttvar_ms: Mutex::new(0.0),
                quic_active: std::sync::atomic::AtomicBool::new(false),
                quic_ctl: Mutex::new(None),
                quic_bulk: Mutex::new(None),
                quic_conn: Mutex::new(None),
            };

            Ok((channel, recv_rx))
        }

        /// Get the local endpoint (the raw bound address — `0.0.0.0:port` for a
        /// wildcard bind).
        pub fn local_endpoint(&self) -> Result<Endpoint, UdpChannelError> {
            Ok(self.socket.local_addr()?.into())
        }

        /// Local endpoint to ADVERTISE in an offer/answer for hole-punching. The
        /// socket binds `0.0.0.0`, so substitute the host's real egress IP when
        /// available — otherwise the peer gets `0.0.0.0` as a candidate and can't
        /// reach us on the LAN. Keeps the bound port.
        pub fn advertised_endpoint(&self) -> Result<Endpoint, UdpChannelError> {
            let ep = self.local_endpoint()?;
            if ep.addr.is_unspecified() {
                if let Some(ip) = crate::udp::local_egress_ip() {
                    return Ok(Endpoint::new(ip, ep.port));
                }
            }
            Ok(ep)
        }

        /// Discover our public endpoint via STUN.
        ///
        /// This should be called before sending an offer to determine our
        /// public IP and port for NAT traversal.
        pub async fn discover_public_endpoint(&self) -> Option<Endpoint> {
            crate::udp::stun_discover(
                &self.socket,
                crate::udp::STUN_SERVERS,
                Duration::from_secs(2),
            )
            .await
        }

        /// Get the local nonce for this channel.
        pub fn local_nonce(&self) -> [u8; 16] {
            self.local_nonce
        }

        /// Get current channel state.
        pub async fn state(&self) -> ChannelState {
            *self.state.read().await
        }

        /// Set a single known remote endpoint and nonce (from signaling). The
        /// endpoint is both the confirmed peer and the sole punch candidate.
        pub async fn set_peer(&self, endpoint: SocketAddr, nonce: [u8; 16]) {
            *self.peer_endpoint.write().await = Some(endpoint);
            *self.peer_candidates.write().await = vec![endpoint];
            *self.remote_nonce.write().await = Some(nonce);
        }

        /// Set multiple candidate endpoints (local + public) and the peer nonce.
        /// `peer_endpoint` stays `None` until `punch_hole` confirms which
        /// candidate is reachable. Empty/duplicate candidates are ignored.
        pub async fn set_peer_candidates(&self, candidates: Vec<SocketAddr>, nonce: [u8; 16]) {
            let mut deduped: Vec<SocketAddr> = Vec::with_capacity(candidates.len());
            for c in candidates {
                if !deduped.contains(&c) {
                    deduped.push(c);
                }
            }
            *self.peer_candidates.write().await = deduped;
            *self.remote_nonce.write().await = Some(nonce);
        }

        /// Adopt `from` as the confirmed peer endpoint when a payload authenticated
        /// it (successful E2E decrypt) and it differs from the current one. Lets the
        /// channel follow the peer's real source address across asymmetric
        /// multi-candidate punches and NAT/bridge rebinds.
        async fn adopt_peer(&self, from: SocketAddr) {
            if *self.peer_endpoint.read().await != Some(from) {
                *self.peer_endpoint.write().await = Some(from);
            }
        }

        /// Start hole-punching to establish connectivity. Probes EVERY candidate
        /// endpoint (local + public) each round and locks onto the first one that
        /// answers with a nonce-matching ProbeAck — so same-host/LAN peers connect
        /// via their local address and cross-NAT peers via the public one, with no
        /// a-priori guess about which is reachable.
        pub async fn punch_hole(&self) -> Result<(), UdpChannelError> {
            let candidates: Vec<SocketAddr> = {
                let cands = self.peer_candidates.read().await.clone();
                if !cands.is_empty() {
                    cands
                } else {
                    // Back-compat: fall back to a single confirmed endpoint.
                    match *self.peer_endpoint.read().await {
                        Some(p) => vec![p],
                        None => {
                            return Err(UdpChannelError::HolePunchFailed(
                                "peer endpoint not set".to_string(),
                            ))
                        }
                    }
                }
            };

            *self.state.write().await = ChannelState::Probing;

            let start = Instant::now();
            let timeout = Duration::from_millis(self.config.probe_timeout_ms);
            let interval = Duration::from_millis(self.config.probe_interval_ms);

            let mut attempts = 0u32;
            let mut probe_buf = [0u8; UDP_HEADER_SIZE + 16]; // header + nonce

            loop {
                if start.elapsed() > timeout {
                    *self.state.write().await = ChannelState::Fallback;
                    return Err(UdpChannelError::HolePunchFailed("timeout".to_string()));
                }

                if attempts >= self.config.max_probe_attempts {
                    *self.state.write().await = ChannelState::Fallback;
                    return Err(UdpChannelError::HolePunchFailed(
                        "max attempts exceeded".to_string(),
                    ));
                }

                // Send a probe to every candidate this round.
                let header = UdpPacketHeader {
                    packet_type: UdpPacketType::Probe,
                    sequence: attempts,
                    payload_len: 16,
                };
                header.write(&mut probe_buf);
                probe_buf[UDP_HEADER_SIZE..].copy_from_slice(&self.local_nonce);
                for cand in &candidates {
                    let _ = self.socket.send_to(&probe_buf, *cand).await;
                }
                attempts += 1;

                // Try to receive a probe / probe-ack. We accept packets from any
                // known candidate, AND from any source whose embedded nonce
                // authenticates it as our peer (peer-reflexive candidate) — this
                // is how we learn the peer's real source address when it differs
                // from what was signaled (NAT/bridge translation).
                let mut recv_buf = [0u8; UDP_MAX_PACKET];
                match tokio::time::timeout(interval, self.socket.recv_from(&mut recv_buf)).await {
                    Ok(Ok((len, from))) => {
                        if len >= UDP_HEADER_SIZE {
                            if let Some(h) = UdpPacketHeader::parse(&recv_buf[..len]) {
                                let expected = *self.remote_nonce.read().await;
                                // The nonce a Probe/ProbeAck carries, if present.
                                let carried: Option<[u8; 16]> = if len >= UDP_HEADER_SIZE + 16 {
                                    Some(
                                        recv_buf[UDP_HEADER_SIZE..UDP_HEADER_SIZE + 16]
                                            .try_into()
                                            .unwrap(),
                                    )
                                } else {
                                    None
                                };
                                let nonce_ok = carried.is_some() && carried == expected;
                                let known = candidates.contains(&from);
                                match h.packet_type {
                                    UdpPacketType::Probe if known || nonce_ok => {
                                        // Ack whoever probed us (on its source addr).
                                        let ack_header = UdpPacketHeader {
                                            packet_type: UdpPacketType::ProbeAck,
                                            sequence: h.sequence,
                                            payload_len: 16,
                                        };
                                        let mut ack_buf = [0u8; UDP_HEADER_SIZE + 16];
                                        ack_header.write(&mut ack_buf);
                                        ack_buf[UDP_HEADER_SIZE..].copy_from_slice(&self.local_nonce);
                                        let _ = self.socket.send_to(&ack_buf, from).await;
                                        // An authenticated probe means `from` is a
                                        // working return path — lock onto it.
                                        if nonce_ok {
                                            *self.peer_endpoint.write().await = Some(from);
                                            *self.state.write().await = ChannelState::Connected;
                                            return Ok(());
                                        }
                                    }
                                    UdpPacketType::ProbeAck if nonce_ok => {
                                        // Connected once the peer echoes our expected
                                        // nonce — lock onto the address that answered.
                                        *self.peer_endpoint.write().await = Some(from);
                                        *self.state.write().await = ChannelState::Connected;
                                        return Ok(());
                                    }
                                    _ => {}
                                }
                            }
                        }
                    }
                    Ok(Err(e)) if e.kind() == std::io::ErrorKind::ConnectionReset => {
                        // Windows surfaces a probe sent to a closed port as
                        // WSAECONNRESET on the next recv — spurious for UDP.
                        // (SIO_UDP_CONNRESET disables it at bind time; this is
                        // the belt-and-braces path.) Keep probing.
                        continue;
                    }
                    Ok(Err(e)) => return Err(e.into()),
                    Err(_) => {} // Timeout, continue probing
                }
            }
        }

        /// Establish QUIC (quinn) over the already-hole-punched socket and route
        /// data through it instead of the userspace ARQ. `is_server` accepts the
        /// connection; otherwise connects to the confirmed peer. On success
        /// `is_ready()` becomes true; on error the channel is left free to fall
        /// back to the ARQ loops. Call after `punch_hole`, before any reader is
        /// spawned (so quinn has the socket to itself).
        pub async fn start_quic(self: &Arc<Self>, is_server: bool) -> Result<(), UdpChannelError> {
            use std::sync::atomic::Ordering;
            let peer = (*self.peer_endpoint.read().await)
                .ok_or_else(|| UdpChannelError::HolePunchFailed("no peer for QUIC".into()))?;

            // Dup the punched socket's fd so quinn owns a handle on the SAME port
            // / NAT mapping (cross-platform via socket2). No ARQ reader is running
            // yet, so there's no concurrent reader to steal quinn's packets.
            let std_sock: std::net::UdpSocket = socket2::SockRef::from(&*self.socket)
                .try_clone()
                .map_err(UdpChannelError::Io)?
                .into();
            std_sock.set_nonblocking(true).map_err(UdpChannelError::Io)?;

            // Commit to QUIC: from here the ARQ path is never used for this channel.
            self.quic_active.store(true, Ordering::SeqCst);
            let unwind = |me: &Arc<Self>| me.quic_active.store(false, Ordering::SeqCst);

            // Bounded so a peer still on the old ARQ build (which never speaks
            // QUIC) makes us fall back quickly instead of waiting out the idle
            // timeout. One bidi stream carries length-delimited (encrypted) frames
            // both ways; the client opens it, the server accepts. A bidi stream is
            // only observed after the first write, so the client primes it.
            let setup = async {
                let conn = if is_server {
                    crate::quic::QuicConn::accept(std_sock).await
                } else {
                    crate::quic::QuicConn::connect(std_sock, peer).await
                }?;
                let (send, recv) = if is_server {
                    conn.conn.accept_bi().await
                } else {
                    conn.conn.open_bi().await
                }
                .map_err(crate::quic::QuicError::Connection)?;
                Ok::<_, crate::quic::QuicError>((conn, send, recv))
            };
            let (conn, mut send, recv) = match tokio::time::timeout(
                std::time::Duration::from_secs(5),
                setup,
            )
            .await
            {
                Ok(Ok(x)) => x,
                Ok(Err(e)) => {
                    unwind(self);
                    return Err(UdpChannelError::HolePunchFailed(format!("quic: {e}")));
                }
                Err(_) => {
                    unwind(self);
                    return Err(UdpChannelError::HolePunchFailed("quic handshake timeout".into()));
                }
            };
            if !is_server {
                let _ = crate::quic::write_msg(&mut send, &[]).await; // prime the stream
            }

            // Two lanes into one writer task: control (everything) and bulk
            // (FileData). The writer owns the stream, so `send_reliable` never
            // holds a lock across a write that may block on flow control, and
            // control frames are written ahead of queued bulk data. Both lanes
            // carry the same length-delimited frames on the SAME bidi stream,
            // so the wire format is unchanged for existing peers.
            let (ctl_tx, ctl_rx) = mpsc::channel::<Vec<u8>>(256);
            let (bulk_tx, bulk_rx) = mpsc::channel::<Vec<u8>>(32);
            {
                let me = self.clone();
                tokio::spawn(async move {
                    quic_writer(send, ctl_rx, bulk_rx, &me.state).await;
                });
            }
            *self.quic_ctl.lock().await = Some(ctl_tx);
            *self.quic_bulk.lock().await = Some(bulk_tx);
            *self.quic_conn.lock().await = Some(conn);
            *self.state.write().await = ChannelState::Connected;

            // Reader: decode framed messages, decrypt, deliver to recv_tx — the
            // same delivery the ARQ recv_loop did. Empty/undecryptable frames
            // (e.g. the priming frame) are skipped.
            let me = self.clone();
            tokio::spawn(async move {
                let mut recv = recv;
                // Ends on clean stream finish (Ok(None)) or a connection error.
                while let Ok(Some(buf)) = crate::quic::read_msg(&mut recv).await {
                    if let Ok(pt) = me.cipher.decrypt_bytes(&buf) {
                        if me.recv_tx.send(pt).await.is_err() {
                            break;
                        }
                    }
                }
                *me.state.write().await = ChannelState::Disconnected;
            });
            Ok(())
        }

        /// Whether the channel is ready to carry data: a live QUIC writer when in
        /// QUIC mode, otherwise the ARQ `Connected` state. Used to gate
        /// `send_via_udp` so a half-open QUIC handshake doesn't drop into the ARQ.
        pub async fn is_ready(&self) -> bool {
            use std::sync::atomic::Ordering;
            if self.quic_active.load(Ordering::SeqCst) {
                *self.state.read().await == ChannelState::Connected
                    && self.quic_ctl.lock().await.is_some()
            } else {
                *self.state.read().await == ChannelState::Connected
            }
        }

        /// Whether this channel carries data over QUIC (vs the userspace ARQ).
        /// Used to report the transfer's `via` transport.
        pub fn is_quic(&self) -> bool {
            use std::sync::atomic::Ordering;
            self.quic_active.load(Ordering::SeqCst)
        }

        /// Send reliable data (QUIC stream when active; else the ARQ — retransmit
        /// until ACKed).
        pub async fn send_reliable(&self, data: &[u8]) -> Result<(), UdpChannelError> {
            use std::sync::atomic::Ordering;
            if self.quic_active.load(Ordering::SeqCst) {
                let enc = self.cipher.encrypt_bytes(data).map_err(|_| UdpChannelError::Crypto)?;
                // Bulk FileData rides its own lane so control frames are never
                // queued behind file bytes (see `quic_writer`). Bounded queues
                // give backpressure: a full bulk lane parks the sending slice
                // instead of ballooning memory.
                let sender = if crate::udp::is_bulk_frame(data) {
                    let bulk = self.quic_bulk.lock().await.clone();
                    match bulk {
                        Some(s) => Some(s),
                        None => self.quic_ctl.lock().await.clone(),
                    }
                } else {
                    self.quic_ctl.lock().await.clone()
                };
                let sender = sender.ok_or(UdpChannelError::Closed)?;
                sender.send(enc).await.map_err(|_| UdpChannelError::Closed)?;
                return Ok(());
            }
            if *self.state.read().await != ChannelState::Connected {
                return Err(UdpChannelError::Closed);
            }

            let peer = self
                .peer_endpoint
                .read()
                .await
                .ok_or(UdpChannelError::Closed)?;

            // Encrypt payload as raw bytes — no base64 on the wire (saves ~33%
            // inflation + the per-packet base64 alloc/CPU on the data hot path).
            let encrypted = self
                .cipher
                .encrypt_bytes(data)
                .map_err(|_| UdpChannelError::Crypto)?;
            let encrypted_bytes = encrypted.as_slice();

            // Small payloads go as a single Data packet (the common case).
            if encrypted_bytes.len() <= UDP_MAX_PAYLOAD {
                self.send_reliable_packet(UdpPacketType::Data, encrypted_bytes, peer)
                    .await?;
                return Ok(());
            }

            // Larger payloads are split into DataFragment packets, each
            // independently ACKed/retransmitted. The receiver reassembles by
            // the shared message id before decrypting.
            let msg_id = {
                let mut id = self.frag_msg_id.lock().await;
                let v = *id;
                *id = id.wrapping_add(1);
                v
            };
            let fragments = split_into_fragments(encrypted_bytes, msg_id)
                .ok_or(UdpChannelError::MessageTooLarge)?;
            for fragment in fragments {
                self.send_reliable_packet(UdpPacketType::DataFragment, &fragment, peer)
                    .await?;
            }
            Ok(())
        }

        /// Build a reliable packet of `packet_type`, register it for
        /// retransmission, and send it. Caller supplies the full UDP payload.
        /// Fold a fresh RTT sample into SRTT/RTTVAR (RFC 6298).
        async fn update_rtt(&self, sample: std::time::Duration) {
            let r = sample.as_secs_f64() * 1000.0;
            let mut srtt = self.srtt_ms.lock().await;
            let mut var = self.rttvar_ms.lock().await;
            match *srtt {
                None => {
                    *srtt = Some(r);
                    *var = r / 2.0;
                }
                Some(s) => {
                    *var = 0.75 * *var + 0.25 * (s - r).abs();
                    *srtt = Some(0.875 * s + 0.125 * r);
                }
            }
        }

        /// Current retransmission timeout from the RTT estimate, clamped. Falls
        /// back to the static config value until we have a first sample.
        async fn current_rto(&self) -> Duration {
            match *self.srtt_ms.lock().await {
                Some(s) => {
                    let v = *self.rttvar_ms.lock().await;
                    Duration::from_millis((s + 4.0 * v).clamp(RTO_FLOOR_MS, RTO_CEIL_MS) as u64)
                }
                None => Duration::from_millis(self.config.rto_ms),
            }
        }

        async fn send_reliable_packet(
            &self,
            packet_type: UdpPacketType,
            payload: &[u8],
            peer: SocketAddr,
        ) -> Result<(), UdpChannelError> {
            // Flow control: don't put more than `cwnd` packets in flight. Wait for
            // a DataAck to free a slot (or a short timer, in case acks were lost).
            loop {
                let inflight = self.pending.lock().await.len();
                let cwnd = *self.cwnd.lock().await;
                if inflight < cwnd {
                    break;
                }
                if *self.state.read().await == ChannelState::Closed {
                    return Err(UdpChannelError::Closed);
                }
                tokio::select! {
                    _ = self.acked.notified() => {}
                    _ = tokio::time::sleep(Duration::from_millis(50)) => {}
                }
            }

            let seq = {
                let mut s = self.send_seq.lock().await;
                let seq = *s;
                *s = s.wrapping_add(1);
                seq
            };

            let mut packet = vec![0u8; UDP_HEADER_SIZE + payload.len()];
            let header = UdpPacketHeader {
                packet_type,
                sequence: seq,
                payload_len: payload.len() as u16,
            };
            header.write(&mut packet);
            packet[UDP_HEADER_SIZE..].copy_from_slice(payload);

            {
                let mut pending = self.pending.lock().await;
                pending.insert(
                    seq,
                    PendingPacket {
                        data: packet.clone(),
                        sequence: seq,
                        sent_at: Instant::now(),
                        retries: 0,
                        fast_rtx: false,
                    },
                );
            }

            self.socket.send_to(&packet, peer).await?;
            Ok(())
        }

        /// Send unreliable data (fire and forget). Over QUIC there's no separate
        /// unreliable path — it rides the reliable stream (still fast, ordered).
        pub async fn send_unreliable(&self, data: &[u8]) -> Result<(), UdpChannelError> {
            if self.quic_active.load(std::sync::atomic::Ordering::SeqCst) {
                return self.send_reliable(data).await;
            }
            if *self.state.read().await != ChannelState::Connected {
                return Err(UdpChannelError::Closed);
            }

            let peer = self
                .peer_endpoint
                .read()
                .await
                .ok_or(UdpChannelError::Closed)?;

            // Encrypt payload as raw bytes — no base64 on the wire (saves ~33%
            // inflation + the per-packet base64 alloc/CPU on the data hot path).
            let encrypted = self
                .cipher
                .encrypt_bytes(data)
                .map_err(|_| UdpChannelError::Crypto)?;
            let encrypted_bytes = encrypted.as_slice();

            if encrypted_bytes.len() > UDP_MAX_PAYLOAD {
                return Err(UdpChannelError::InvalidPacket);
            }

            // Build packet (sequence not meaningful for unreliable)
            let mut packet = vec![0u8; UDP_HEADER_SIZE + encrypted_bytes.len()];
            let header = UdpPacketHeader {
                packet_type: UdpPacketType::DataUnreliable,
                sequence: 0,
                payload_len: encrypted_bytes.len() as u16,
            };
            header.write(&mut packet);
            packet[UDP_HEADER_SIZE..].copy_from_slice(encrypted_bytes);

            self.socket.send_to(&packet, peer).await?;
            Ok(())
        }

        /// Process incoming packets. Call this in a loop.
        pub async fn recv_loop(&self) -> Result<(), UdpChannelError> {
            let mut buf = [0u8; UDP_MAX_PACKET];

            loop {
                let state = *self.state.read().await;
                if state == ChannelState::Closed {
                    return Ok(());
                }

                let (len, from) = match self.socket.recv_from(&mut buf).await {
                    Ok(v) => v,
                    // Windows: WSAECONNRESET on a UDP socket is an ICMP
                    // "port unreachable" from some earlier send — not a
                    // disconnection. Drop it and keep the loop alive
                    // (otherwise one stray ICMP kills the forwarder task).
                    Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => continue,
                    Err(e) => return Err(e.into()),
                };

                // We deliberately do NOT drop packets whose source differs from
                // the confirmed peer endpoint. With multi-candidate punching the
                // two ends can lock onto asymmetric addresses, and NAT/bridge
                // rebinding can move the source mid-stream. Application payloads
                // are E2E-encrypted (AES-GCM), so a successful decrypt — not the
                // source address — authenticates the peer; on a valid decrypt we
                // ADOPT `from` as the peer endpoint (below) so our sends follow
                // the peer's real address. Control frames are answered to `from`.
                if len < UDP_HEADER_SIZE {
                    continue;
                }

                let header = match UdpPacketHeader::parse(&buf[..len]) {
                    Some(h) => h,
                    None => continue,
                };

                match header.packet_type {
                    UdpPacketType::Data => {
                        // Send ACK
                        let ack = UdpPacketHeader {
                            packet_type: UdpPacketType::DataAck,
                            sequence: header.sequence,
                            payload_len: 0,
                        };
                        let mut ack_buf = [0u8; UDP_HEADER_SIZE];
                        ack.write(&mut ack_buf);
                        let _ = self.socket.send_to(&ack_buf, from).await;

                        // Decrypt and deliver (raw bytes; no base64).
                        if len > UDP_HEADER_SIZE {
                            if let Ok(decrypted) =
                                self.cipher.decrypt_bytes(&buf[UDP_HEADER_SIZE..len])
                            {
                                self.adopt_peer(from).await;
                                let _ = self.recv_tx.send(decrypted).await;
                            }
                        }
                    }

                    UdpPacketType::DataFragment => {
                        // ACK each fragment individually (same as Data).
                        let ack = UdpPacketHeader {
                            packet_type: UdpPacketType::DataAck,
                            sequence: header.sequence,
                            payload_len: 0,
                        };
                        let mut ack_buf = [0u8; UDP_HEADER_SIZE];
                        ack.write(&mut ack_buf);
                        let _ = self.socket.send_to(&ack_buf, from).await;

                        // Buffer; once the whole message is present, decrypt it.
                        if len > UDP_HEADER_SIZE {
                            let completed = {
                                let mut r = self.reassembler.lock().await;
                                r.insert(&buf[UDP_HEADER_SIZE..len])
                            };
                            if let Some(body) = completed {
                                if let Ok(decrypted) = self.cipher.decrypt_bytes(&body) {
                                    self.adopt_peer(from).await;
                                    let _ = self.recv_tx.send(decrypted).await;
                                }
                            }
                        }
                    }

                    UdpPacketType::DataUnreliable => {
                        // Decrypt and deliver (raw bytes; no base64).
                        if len > UDP_HEADER_SIZE {
                            if let Ok(decrypted) =
                                self.cipher.decrypt_bytes(&buf[UDP_HEADER_SIZE..len])
                            {
                                self.adopt_peer(from).await;
                                let _ = self.recv_tx.send(decrypted).await;
                            }
                        }
                    }

                    UdpPacketType::DataAck => {
                        let acked_seq = header.sequence;
                        let mut rtt_sample = None;
                        let mut fast: Vec<Vec<u8>> = Vec::new();
                        {
                            let mut pending = self.pending.lock().await;
                            if let Some(pkt) = pending.remove(&acked_seq) {
                                // Karn's algorithm: only sample RTT from packets we
                                // never retransmitted (else the ack is ambiguous).
                                if pkt.retries == 0 {
                                    rtt_sample = Some(pkt.sent_at.elapsed());
                                }
                            }
                            // Fast-retransmit: any still-pending packet whose seq is
                            // well behind the one just acked has almost certainly
                            // been lost — resend it now instead of waiting an RTO.
                            for pkt in pending.values_mut() {
                                if !pkt.fast_rtx
                                    && pkt.sequence < acked_seq
                                    && acked_seq - pkt.sequence > DUPACK_THRESHOLD
                                {
                                    pkt.fast_rtx = true;
                                    pkt.retries += 1;
                                    pkt.sent_at = Instant::now();
                                    fast.push(pkt.data.clone());
                                }
                            }
                        }
                        if let Some(s) = rtt_sample {
                            self.update_rtt(s).await;
                        }
                        // Additive increase on a good ack.
                        {
                            let mut c = self.cwnd.lock().await;
                            *c = (*c + 1).min(MAX_CWND);
                        }
                        if !fast.is_empty() {
                            for data in &fast {
                                let _ = self.socket.send_to(data, from).await;
                            }
                            // Loss signal → multiplicative decrease (once).
                            let mut c = self.cwnd.lock().await;
                            *c = (*c / 2).max(MIN_CWND);
                        }
                        self.acked.notify_waiters();
                    }

                    UdpPacketType::Ping => {
                        let pong = UdpPacketHeader {
                            packet_type: UdpPacketType::Pong,
                            sequence: header.sequence,
                            payload_len: 0,
                        };
                        let mut pong_buf = [0u8; UDP_HEADER_SIZE];
                        pong.write(&mut pong_buf);
                        let _ = self.socket.send_to(&pong_buf, from).await;
                    }

                    UdpPacketType::Close => {
                        *self.state.write().await = ChannelState::Closed;
                        return Ok(());
                    }

                    _ => {}
                }
            }
        }

        /// Retransmission loop for reliable packets.
        pub async fn retransmit_loop(&self) -> Result<(), UdpChannelError> {
            loop {
                // Fine-grained tick; each packet is judged against the current
                // adaptive RTO rather than one fixed interval.
                tokio::time::sleep(Duration::from_millis(25)).await;

                let state = *self.state.read().await;
                if state == ChannelState::Closed {
                    return Ok(());
                }

                let peer = match *self.peer_endpoint.read().await {
                    Some(p) => p,
                    None => continue,
                };

                let rto = self.current_rto().await;
                // Decide under the lock, send after it: `send_to` can wait for
                // socket writability, and holding `pending` through that wait
                // freezes the ACK handler and the sender's window check — both
                // need the same map.
                let (to_send, had_loss) = {
                    let mut pending = self.pending.lock().await;
                    let mut to_send = Vec::new();
                    let mut to_remove = Vec::new();
                    let mut had_loss = false;
                    for (seq, pkt) in pending.iter_mut() {
                        if pkt.sent_at.elapsed() > rto {
                            if pkt.retries >= self.config.max_retransmissions {
                                to_remove.push(*seq);
                            } else {
                                pkt.retries += 1;
                                pkt.sent_at = Instant::now();
                                pkt.fast_rtx = false;
                                to_send.push(pkt.data.clone());
                                had_loss = true;
                            }
                        }
                    }
                    for seq in to_remove {
                        pending.remove(&seq);
                    }
                    (to_send, had_loss)
                };
                for data in &to_send {
                    let _ = self.socket.send_to(data, peer).await;
                }
                if had_loss {
                    // Timeout is a strong congestion signal: back off (once/tick).
                    let mut c = self.cwnd.lock().await;
                    *c = (*c / 2).max(MIN_CWND);
                }
                // A retransmit may have abandoned packets (freeing window) — wake
                // any paced sender so it re-evaluates.
                self.acked.notify_waiters();
            }
        }

        /// Close the channel.
        pub async fn close(&self) -> Result<(), UdpChannelError> {
            if let Some(peer) = *self.peer_endpoint.read().await {
                let header = UdpPacketHeader {
                    packet_type: UdpPacketType::Close,
                    sequence: 0,
                    payload_len: 0,
                };
                let mut buf = [0u8; UDP_HEADER_SIZE];
                header.write(&mut buf);
                let _ = self.socket.send_to(&buf, peer).await;
            }
            *self.state.write().await = ChannelState::Closed;
            Ok(())
        }

        /// Test-only: force the channel straight to `Connected` with `peer`,
        /// bypassing the hole-punching handshake. Lets unit tests (here and in
        /// dependents via the `test-util` feature) exercise the data path over
        /// loopback without real NAT traversal.
        #[cfg(any(test, feature = "test-util"))]
        pub async fn force_connected_to(&self, peer: SocketAddr) {
            *self.peer_endpoint.write().await = Some(peer);
            *self.state.write().await = ChannelState::Connected;
        }

        /// Tear the channel down and wake every task parked on it.
        ///
        /// [`close`](Self::close) only tells the PEER to stop. This side's
        /// `recv_loop` would otherwise stay parked in `recv_from` forever —
        /// nothing ever sends to a dead channel again — pinning its socket,
        /// its task and the `Arc<UdpChannel>` itself (so removing the channel
        /// from a transport's map freed nothing). Call this instead of `close`
        /// whenever a channel is being discarded.
        ///
        /// 1. `close()` — mark `Closed` (every loop exits at its next state
        ///    check) and tell the peer;
        /// 2. wake our own reader with a self-addressed datagram (the socket
        ///    is bound on `0.0.0.0`, so loopback reaches it);
        /// 3. drop the QUIC connection and its lane senders: quinn closes the
        ///    connection, the stream reader/writer error out, and the endpoint
        ///    (with the dup'd socket) is released.
        pub async fn shutdown(&self) -> Result<(), UdpChannelError> {
            self.close().await?;

            let header = UdpPacketHeader {
                packet_type: UdpPacketType::Close,
                sequence: 0,
                payload_len: 0,
            };
            let mut buf = [0u8; UDP_HEADER_SIZE];
            header.write(&mut buf);
            if let Ok(local) = self.socket.local_addr() {
                let wake = std::net::SocketAddr::new(
                    std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
                    local.port(),
                );
                let _ = self.socket.send_to(&buf, wake).await;
            }

            *self.quic_conn.lock().await = None;
            *self.quic_ctl.lock().await = None;
            *self.quic_bulk.lock().await = None;
            Ok(())
        }
    }

    /// The QUIC writer: the ONE task that owns the channel's bidi
    /// `SendStream`, so no lock is ever held across a `write_all` that can
    /// block on stream flow control. Frames arrive on two lanes:
    ///
    /// - control (acks, commands, results, errors) — always drained FIRST
    ///   (`biased` + lane order), so a burst of bulk bytes can't strand an
    ///   ack or a command behind it;
    /// - bulk (`UdpFrame::FileData`) — large frames, bounded queue, pure
    ///   backpressure when full.
    ///
    /// Order between the lanes is irrelevant (frames are independent
    /// request/response pairs correlated by id; slice writes are
    /// offset-addressed), and per-lane order is preserved, which is all any
    /// consumer depends on. The wire format is unchanged — both lanes
    /// interleave onto the same length-delimited stream, so peers of any
    /// version read it identically.
    ///
    /// Exits on the first write error (connection dead) — marking the channel
    /// `Disconnected` so `is_ready()` turns false and callers fall back to the
    /// relay — or when both lanes close (channel dropped), finishing the
    /// stream cleanly.
    async fn quic_writer(
        mut send: quinn::SendStream,
        mut ctl_rx: mpsc::Receiver<Vec<u8>>,
        mut bulk_rx: mpsc::Receiver<Vec<u8>>,
        state: &RwLock<ChannelState>,
    ) {
        let mut ctl_open = true;
        let mut bulk_open = true;
        while ctl_open || bulk_open {
            // `biased` makes the poll order deterministic: a ready control
            // frame always wins over a ready bulk frame.
            let frame = tokio::select! {
                f = ctl_rx.recv(), if ctl_open => match f {
                    Some(f) => f,
                    None => { ctl_open = false; continue; }
                },
                f = bulk_rx.recv(), if bulk_open => match f {
                    Some(f) => f,
                    None => { bulk_open = false; continue; }
                },
            };
            if crate::quic::write_msg(&mut send, &frame).await.is_err() {
                *state.write().await = ChannelState::Disconnected;
                return;
            }
        }
        // Both lanes closed → the channel is being dropped; end the stream.
        let _ = send.finish();
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::net::{IpAddr, Ipv4Addr};

        /// Build the loopback peer address from a channel's bound port.
        fn loopback_peer(ch: &UdpChannel) -> SocketAddr {
            let port = ch.local_endpoint().unwrap().port;
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)
        }

        /// Wire two channels to each other over loopback, both Connected, with
        /// their recv/retransmit loops running. Shared cipher so each can
        /// decrypt the other's payloads.
        async fn connected_pair() -> (Arc<UdpChannel>, Arc<UdpChannel>, mpsc::Receiver<Vec<u8>>) {
            let cipher = Cipher::from_passphrase("udp-test-key");
            let (a, _a_rx) = UdpChannel::new("ch".into(), cipher.clone(), UdpConfig::default())
                .await
                .unwrap();
            let (b, b_rx) = UdpChannel::new("ch".into(), cipher, UdpConfig::default())
                .await
                .unwrap();
            let (a, b) = (Arc::new(a), Arc::new(b));

            let (a_peer, b_peer) = (loopback_peer(&a), loopback_peer(&b));
            a.force_connected_to(b_peer).await;
            b.force_connected_to(a_peer).await;

            for ch in [a.clone(), b.clone()] {
                let recv = ch.clone();
                tokio::spawn(async move { recv.recv_loop().await });
                tokio::spawn(async move { ch.retransmit_loop().await });
            }
            (a, b, b_rx)
        }

        #[tokio::test]
        async fn small_payload_delivered_over_loopback() {
            let (a, _b, mut b_rx) = connected_pair().await;
            a.send_reliable(b"hello world").await.unwrap();
            let got = tokio::time::timeout(Duration::from_secs(3), b_rx.recv())
                .await
                .expect("delivery timed out")
                .expect("channel closed");
            assert_eq!(got, b"hello world");
        }

        /// A channel being discarded must not leave its loops parked forever:
        /// `recv_loop` blocks in `recv_from` until something arrives, and a
        /// dead channel never receives anything again — so that task (holding
        /// the socket AND the `Arc<UdpChannel>`) outlived every map removal.
        #[tokio::test]
        async fn shutdown_wakes_the_parked_loops() {
            let cipher = Cipher::from_passphrase("udp-test-key");
            let (a, _a_rx) = UdpChannel::new("ch".into(), cipher, UdpConfig::default())
                .await
                .unwrap();
            let a = Arc::new(a);
            // A "peer" that never answers anything.
            a.force_connected_to("127.0.0.1:9".parse().unwrap()).await;

            let reader = {
                let a = a.clone();
                tokio::spawn(async move { a.recv_loop().await })
            };
            let retrans = {
                let a = a.clone();
                tokio::spawn(async move { a.retransmit_loop().await })
            };
            // Let the reader run its first state check and park in recv_from.
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert!(!reader.is_finished(), "reader must be parked, not exited");

            a.shutdown().await.unwrap();

            for (name, handle) in [("reader", reader), ("retransmit", retrans)] {
                tokio::time::timeout(Duration::from_secs(2), handle)
                    .await
                    .unwrap_or_else(|_| panic!("{name} loop must exit after shutdown"))
                    .expect("loop task must not panic")
                    .expect("loop must end cleanly");
            }
            assert!(matches!(a.state().await, ChannelState::Closed));
        }

        #[tokio::test]
        async fn large_payload_is_fragmented_and_reassembled() {
            let (a, _b, mut b_rx) = connected_pair().await;
            // 16 KiB — far exceeds UDP_MAX_PAYLOAD even after base64 expansion,
            // so this MUST traverse the DataFragment path and be reassembled.
            let payload: Vec<u8> = (0..16_384).map(|i| (i % 256) as u8).collect();
            a.send_reliable(&payload).await.unwrap();
            let got = tokio::time::timeout(Duration::from_secs(5), b_rx.recv())
                .await
                .expect("delivery timed out")
                .expect("channel closed");
            assert_eq!(got.len(), payload.len());
            assert_eq!(got, payload);
        }

        #[tokio::test]
        async fn punch_hole_handshake_connects_both_peers() {
            // Two fresh channels that know each other's loopback endpoint and
            // nonce (as they would after exchanging Offer/Answer via the relay).
            let cipher = Cipher::from_passphrase("punch-test-key");
            let (a, _arx) = UdpChannel::new("ch".into(), cipher.clone(), UdpConfig::default())
                .await
                .unwrap();
            let (b, _brx) = UdpChannel::new("ch".into(), cipher, UdpConfig::default())
                .await
                .unwrap();
            let (a, b) = (Arc::new(a), Arc::new(b));

            let (a_peer, b_peer) = (loopback_peer(&a), loopback_peer(&b));
            a.set_peer(b_peer, b.local_nonce()).await;
            b.set_peer(a_peer, a.local_nonce()).await;

            // Both run the probe/ack exchange concurrently; each answers the
            // other's probes and confirms on a nonce-matching ProbeAck.
            let (ra, rb) = (a.clone(), b.clone());
            let handshake = async move {
                let ha = tokio::spawn(async move { ra.punch_hole().await });
                let hb = tokio::spawn(async move { rb.punch_hole().await });
                let (resa, resb) = tokio::join!(ha, hb);
                resa.unwrap().expect("A hole-punch failed");
                resb.unwrap().expect("B hole-punch failed");
            };
            tokio::time::timeout(Duration::from_secs(10), handshake)
                .await
                .expect("hole-punching did not converge");

            assert_eq!(a.state().await, ChannelState::Connected);
            assert_eq!(b.state().await, ChannelState::Connected);
        }

        /// Local-candidate punching: when the FIRST candidate is unreachable (a
        /// dead address, e.g. a public IP that hairpins) the punch must still
        /// connect via a later reachable candidate (the loopback/LAN one) and
        /// lock `peer_endpoint` onto it.
        #[tokio::test]
        async fn punch_connects_via_non_first_candidate() {
            let cipher = Cipher::from_passphrase("multi-cand-key");
            let (a, _arx) = UdpChannel::new("ch".into(), cipher.clone(), UdpConfig::default())
                .await
                .unwrap();
            let (b, _brx) = UdpChannel::new("ch".into(), cipher, UdpConfig::default())
                .await
                .unwrap();
            let (a, b) = (Arc::new(a), Arc::new(b));

            let (a_peer, b_peer) = (loopback_peer(&a), loopback_peer(&b));
            // A dead candidate (TEST-NET-1, never answers) placed FIRST, the real
            // loopback peer SECOND — mirrors "public unreachable, local works".
            let dead = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 9);
            a.set_peer_candidates(vec![dead, b_peer], b.local_nonce()).await;
            b.set_peer_candidates(vec![dead, a_peer], a.local_nonce()).await;

            let (ra, rb) = (a.clone(), b.clone());
            let handshake = async move {
                let ha = tokio::spawn(async move { ra.punch_hole().await });
                let hb = tokio::spawn(async move { rb.punch_hole().await });
                let (resa, resb) = tokio::join!(ha, hb);
                resa.unwrap().expect("A hole-punch failed");
                resb.unwrap().expect("B hole-punch failed");
            };
            tokio::time::timeout(Duration::from_secs(10), handshake)
                .await
                .expect("hole-punching did not converge via fallback candidate");

            assert_eq!(a.state().await, ChannelState::Connected);
            assert_eq!(b.state().await, ChannelState::Connected);
            // Each side locked onto the reachable loopback candidate, not the dead one.
            assert_eq!(*a.peer_endpoint.read().await, Some(b_peer));
            assert_eq!(*b.peer_endpoint.read().await, Some(a_peer));
        }

        /// QUIC over loopback: the control and bulk lanes both deliver frames
        /// (in any order — they're independent), and the channel reports
        /// `is_quic`. Mirrors `spawn_punch_then_loops`: the answerer accepts,
        /// the offerer connects.
        #[tokio::test]
        async fn quic_lanes_deliver_bulk_and_control() {
            let cipher = Cipher::from_passphrase("quic-lanes");
            let (a, _a_rx) =
                UdpChannel::new("ch".into(), cipher.clone(), UdpConfig::default()).await.unwrap();
            let (b, mut b_rx) =
                UdpChannel::new("ch".into(), cipher, UdpConfig::default()).await.unwrap();
            let (a, b) = (Arc::new(a), Arc::new(b));
            let (a_peer, b_peer) = (loopback_peer(&a), loopback_peer(&b));
            a.force_connected_to(b_peer).await;
            b.force_connected_to(a_peer).await;

            // Server (answerer) accepts, client (offerer) connects.
            let bs = b.clone();
            let server = tokio::spawn(async move { bs.start_quic(true).await });
            a.start_quic(false).await.expect("client QUIC handshake");
            server.await.expect("server task alive").expect("server QUIC accept");

            assert!(a.is_ready().await, "client channel ready");
            assert!(b.is_ready().await, "server channel ready");
            assert!(a.is_quic());
            assert!(b.is_quic());

            let ctl = UdpFrame::Command {
                request_id: "ctl".into(),
                from_session: "s".into(),
                payload: vec![1, 2, 3],
            };
            let bulk = UdpFrame::FileData {
                request_id: "blk".into(),
                transfer_id: "t".into(),
                dest_path: "/tmp/x".into(),
                offset: 0,
                eof: false,
                sha256: None,
                data: vec![0xAB; 300_000],
            };
            a.send_reliable(&ctl.to_bytes()).await.unwrap();
            a.send_reliable(&bulk.to_bytes()).await.unwrap();

            // Both frames must arrive (lane order is unspecified).
            let mut got = Vec::new();
            for _ in 0..2 {
                let frame = tokio::time::timeout(Duration::from_secs(5), b_rx.recv())
                    .await
                    .expect("frame delivered over QUIC")
                    .expect("channel open");
                got.push(frame);
            }
            assert!(got.contains(&ctl.to_bytes()), "control frame delivered");
            assert!(got.contains(&bulk.to_bytes()), "bulk frame delivered");
        }
    }
}

#[cfg(feature = "udp")]
pub use channel_impl::*;
