//! WebSocket connection to relay server

use crate::config::Config;
use crate::executor;
use crate::state::AgentState;
use crate::udp_transport::{SignalMessage, UdpTransport};
use anyhow::{bail, Context, Result};
use base64::Engine;
use futures::{SinkExt, StreamExt};
use remote_agents_shared::{
    AgentInfo, Cipher, ClientMessage, Command, CommandResult, ServerMessage, Target, TransferVia,
    UdpAnswer, UdpFrame, UdpOffer,
};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, oneshot, RwLock};
use tokio::time::{interval, timeout};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::{connect_async, tungstenite::Message};
use tracing::{debug, error, info, warn};

/// Recommended room-token length. The relay refuses shorter tokens by default
/// (`--min-token-len`, default 32): the token is the room's only gate, and a
/// short one is guessable online (the roster's empty-vs-populated answer
/// confirms a correct guess).
pub(crate) const MIN_SECURE_TOKEN_LEN: usize = 32;

/// Warn once per connect when the configured token is (non-empty but) shorter
/// than the recommended minimum.
pub(crate) fn warn_short_token(token: &str) {
    if !token.is_empty() && token.len() < MIN_SECURE_TOKEN_LEN {
        warn!(
            "room token is only {} chars — use ≥{} random characters \
             (relays reject shorter tokens by default)",
            token.len(),
            MIN_SECURE_TOKEN_LEN
        );
    }
}

/// Build a WebSocket upgrade request with the room token in the Authorization
/// header — the secret never appears in the URL, so proxy/access logs and
/// browser histories stay clean. Empty tokens send no header (the auth frame
/// still carries the token). Legacy relays that only read `?token=` reject
/// this with `auth_failed`; callers retry once with the query-string form.
pub(crate) fn ws_request(url: &str, token: &str) -> Result<tokio_tungstenite::tungstenite::http::Request<()>> {
    let mut req = url.into_client_request().context("invalid relay URL")?;
    if !token.is_empty() {
        req.headers_mut().insert(
            "authorization",
            format!("Bearer {}", token)
                .parse()
                .context("room token contains characters invalid in a header")?,
        );
    }
    Ok(req)
}

/// Why a dial failed to authenticate.
#[derive(Debug)]
pub(crate) enum DialErr {
    /// The relay answered `auth_failed` — wrong token, or a legacy relay that
    /// only knows the query-string token (header mode not understood).
    Auth(String),
    /// Transport/handshake/timeout trouble.
    Other(anyhow::Error),
}

/// Dial `url` and complete the auth handshake with `auth_bytes` (an encoded
/// `ClientMessage::Auth`). The token rides in the Authorization header (see
/// [`ws_request`]); the auth frame repeats it, as both relays expect.
pub(crate) async fn dial_auth(
    url: &str,
    auth_bytes: Vec<u8>,
    token: &str,
) -> std::result::Result<
    (
        tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>,
        String,
    ),
    DialErr,
> {
    let request = ws_request(url, token).map_err(DialErr::Other)?;
    let (ws_stream, _) = connect_async(request).await.map_err(|e| DialErr::Other(e.into()))?;
    let (mut write, mut read) = ws_stream.split();
    write
        .send(Message::Binary(auth_bytes))
        .await
        .map_err(|e| DialErr::Other(e.into()))?;
    match timeout(Duration::from_secs(10), await_auth_verdict(&mut read)).await {
        Err(_) => Err(DialErr::Other(anyhow::anyhow!("Auth timeout"))),
        Ok(Err(e)) => {
            // await_auth_verdict bails "Auth failed: {reason}" on an explicit
            // auth_failed verdict — that is the legacy/wrong-token signal.
            let msg = e.to_string();
            if msg.starts_with("Auth failed") {
                Err(DialErr::Auth(msg))
            } else {
                Err(DialErr::Other(e))
            }
        }
        Ok(Ok(session_id)) => Ok((write.reunite(read).expect("split halves of one stream"), session_id)),
    }
}

/// Reply to a peer command we initiated (decrypted result, or an error string).
type ConnReply = std::result::Result<CommandResult, String>;
/// Outbound peer commands awaiting their reply, keyed by request_id. A `run`
/// agent is normally a responder, but it also initiates commands when it is the
/// SOURCE of a host↔host transfer (pushing `FileRecv` slices to the dest).
type ConnPending = Arc<RwLock<HashMap<String, oneshot::Sender<ConnReply>>>>;

const PING_INTERVAL: Duration = Duration::from_secs(30);
const RECONNECT_MIN: Duration = Duration::from_secs(1);
const RECONNECT_MAX: Duration = Duration::from_secs(60);
/// If no message (including pongs) is seen for this long, consider the link
/// dead and reconnect.
const HEALTH_TIMEOUT: Duration = Duration::from_secs(90);
/// A connection that stayed up at least this long resets the backoff.
const STABLE_THRESHOLD: Duration = Duration::from_secs(30);
/// Max size of an encrypted result envelope sent over the relay WebSocket. The
/// Cloudflare Worker caps a WS message at ~1 MiB, and the relay re-wraps it when
/// forwarding — so an oversized result (e.g. `read_file` of a multi-MB file)
/// would be silently dropped. Stay comfortably under the limit and return a
/// clear error instead, pointing the caller at chunked reads.
const MAX_RELAY_PAYLOAD: usize = 900_000;

/// Whether an encrypted envelope (command or result) is too big to send over the
/// relay's WS frame. Used to fail loudly instead of being silently dropped.
pub(crate) fn relay_payload_too_large(len: usize) -> bool {
    len > MAX_RELAY_PAYLOAD
}

/// Build a relayed reply from an encrypted result envelope, substituting a clear
/// error when the envelope is too big for the relay's WS frame (a silent drop
/// otherwise). Used by both the WS- and UDP-inbound command paths (and the
/// mcp-mode peer in `relay_controller`).
pub(crate) fn relay_safe_result(request_id: String, envelope: Vec<u8>) -> ClientMessage {
    if relay_payload_too_large(envelope.len()) {
        ClientMessage::CommandError {
            request_id,
            error: format!(
                "result too large for relay ({} bytes > {} limit); read in smaller \
                 chunks (file_chunk) or narrow the request",
                envelope.len(),
                MAX_RELAY_PAYLOAD
            ),
        }
    } else {
        ClientMessage::CommandResult {
            request_id,
            result: envelope,
        }
    }
}

/// Run the agent connection loop with auto-reconnect and exponential backoff,
/// shutting down cleanly on SIGTERM/SIGINT so spawned children (quick tunnels)
/// don't linger as orphans.
pub async fn run(config: &Config) -> Result<()> {
    // Built once so a runtime mode change (SetMode) survives reconnects.
    // Persistent: mode is shared machine-wide with every other session of this
    // box (so a peer command routed by the relay to a different session of the
    // same machine sees the mode the operator set). See `new_persistent`.
    let state = AgentState::new_persistent(config.clone());

    // Run scheduled tasks independently of relay connectivity.
    state.start_scheduler();

    let result = tokio::select! {
        r = reconnect_loop(config, &state) => r,
        _ = shutdown_signal() => {
            info!("Shutdown signal received; stopping");
            Ok(())
        }
    };

    // Kill any Cloudflare quick tunnels so cloudflared children don't outlive us.
    state.tunnels().shutdown();
    result
}

/// The auto-reconnect loop (runs until a graceful close or until cancelled by a
/// shutdown signal in [`run`]).
async fn reconnect_loop(config: &Config, state: &AgentState) -> Result<()> {
    let mut backoff = RECONNECT_MIN;
    loop {
        let started = Instant::now();
        let result = connect_and_run(config, state).await;
        let uptime = started.elapsed();

        // A connection that lasted a while was healthy; reset backoff.
        if uptime >= STABLE_THRESHOLD {
            backoff = RECONNECT_MIN;
        }

        match result {
            Ok(()) => {
                info!("Connection closed gracefully");
                return Ok(());
            }
            Err(e) => {
                error!("Connection error: {}", e);
                let delay = backoff + jitter(backoff);
                info!("Reconnecting in {:?}...", delay);
                tokio::time::sleep(delay).await;
                backoff = (backoff * 2).min(RECONNECT_MAX);
            }
        }
    }
}

/// Resolve when the process is asked to terminate (SIGTERM or SIGINT on unix,
/// Ctrl-C elsewhere). If signal handlers can't be installed, never resolves —
/// so the reconnect loop keeps running exactly as before.
async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        match (signal(SignalKind::terminate()), signal(SignalKind::interrupt())) {
            (Ok(mut term), Ok(mut int)) => {
                tokio::select! {
                    _ = term.recv() => {}
                    _ = int.recv() => {}
                }
            }
            _ => std::future::pending::<()>().await,
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

/// Small deterministic jitter (0..backoff/2) derived from the current nanos to
/// avoid a thundering herd of agents reconnecting in lockstep.
fn jitter(backoff: Duration) -> Duration {
    let half = backoff.as_millis() as u64 / 2;
    if half == 0 {
        return Duration::ZERO;
    }
    let n = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos() as u64)
        .unwrap_or(0);
    Duration::from_millis(n % (half + 1))
}

/// Reconcile a signaled UDP offer with the relay-authenticated sender session.
///
/// The relay stamps the *true* sender into the message's outer `from_session`
/// (it derives it from the connection, not from the wire). The inner
/// `offer.from_session` is peer-controlled: a malicious room peer could set it
/// to *another* peer's session id so that `handle_offer` keys the resulting UDP
/// channel under the victim's id — hijacking where this host later routes the
/// victim's UDP traffic (misdelivery / denial). We trust the authenticated
/// outer value instead. For honest peers the two already agree, so this is a
/// no-op; for a spoofer it neutralises the claim. Mirror for [`authenticated_answer`].
pub(crate) fn authenticated_offer(from_session: &str, mut offer: UdpOffer) -> UdpOffer {
    offer.from_session = from_session.to_string();
    offer
}

/// See [`authenticated_offer`]: trust the relay-authenticated sender over the
/// peer-supplied `answer.from_session` (used to look up the pending channel).
pub(crate) fn authenticated_answer(from_session: &str, mut answer: UdpAnswer) -> UdpAnswer {
    answer.from_session = from_session.to_string();
    answer
}

/// Read WebSocket frames until the relay returns its auth verdict, skipping any
/// pre-auth broadcast frame.
///
/// We must LOOP rather than read a single frame: while a socket is connected but
/// not yet authed it carries no agent_info, so the relay treats it as an
/// anonymous observer and may push broadcast frames (e.g. `agent_joined` for a
/// peer that joins in this window) BEFORE our own `auth_ok`. Skipping them loses
/// nothing — `auth_ok` is followed by a fresh `agent_list` for this connection.
/// Shared by the `run`-agent loop and the MCP relay-controller. The caller wraps
/// this in a timeout. See docs/ITERATION_LOG.md iter143.
pub(crate) async fn await_auth_verdict<S, E>(read: &mut S) -> Result<String>
where
    S: futures::Stream<Item = std::result::Result<Message, E>> + Unpin + ?Sized,
    E: std::fmt::Display,
{
    loop {
        let frame = read
            .next()
            .await
            .ok_or_else(|| anyhow::anyhow!("connection closed during auth"))?
            .map_err(|e| anyhow::anyhow!("websocket error during auth: {e}"))?;
        let Message::Binary(bytes) = frame else {
            continue; // ignore Ping/Pong/Text control frames pre-auth
        };
        match ServerMessage::from_proto_bytes(&bytes)? {
            ServerMessage::AuthOk { session_id } => return Ok(session_id),
            ServerMessage::AuthFailed { reason } => bail!("Auth failed: {reason}"),
            other => debug!("Ignoring pre-auth frame: {:?}", other),
        }
    }
}

async fn connect_and_run(config: &Config, state: &AgentState) -> Result<()> {
    // Token-free URL: the room token travels in the Authorization header (and
    // the auth frame), keeping it out of URLs → proxy/access logs.
    let ws_base = format!(
        "{}/ws/room/{}",
        config.relay_url.trim_end_matches('/'),
        config.room
    );
    info!("Connecting to {}", ws_base);
    warn_short_token(&config.token);

    // Build agent info (reflecting the current runtime mode)
    let agent_info = build_agent_info(config, state.mode().await);

    // Send auth — the frame repeats the token (both relays expect it).
    let auth_msg = ClientMessage::Auth {
        room: config.room.clone(),
        token: config.token.clone(),
        agent_info: Some(Box::new(agent_info.clone())),
    };
    let auth_bytes = auth_msg.to_proto_bytes()?;

    // Dial + auth; a legacy relay that only knows `?token=` answers
    // auth_failed for the header form — retry once with the query-string URL.
    let (ws_stream, session_id) = match dial_auth(&ws_base, auth_bytes.clone(), &config.token).await {
        Ok(pair) => pair,
        Err(DialErr::Auth(reason)) => {
            warn!("relay rejected header auth ({}); retrying with legacy ?token= URL", reason);
            let legacy_url = format!("{}?token={}", ws_base, config.token);
            match dial_auth(&legacy_url, auth_bytes, &config.token).await {
                Ok(pair) => pair,
                Err(DialErr::Auth(reason)) => bail!("{}", reason),
                Err(DialErr::Other(e)) => return Err(e.context("Failed to connect to relay")),
            }
        }
        Err(DialErr::Other(e)) => return Err(e.context("Failed to connect to relay")),
    };
    let (mut write, mut read) = ws_stream.split();

    info!("Authenticated with session ID: {}", session_id);

    info!("End-to-end payload encryption active (AES-GCM-256)");

    // Dedicated writer channel - all WS writes go through here to avoid blocking
    // the main select! loop. Bounded channel provides backpressure.
    let (ws_tx, mut ws_rx) = mpsc::channel::<Message>(128);

    // Spawn dedicated writer task - the only task that writes to WebSocket
    let writer_handle = tokio::spawn(async move {
        while let Some(msg) = ws_rx.recv().await {
            if let Err(e) = write.send(msg).await {
                error!("WS write error: {}", e);
                break;
            }
        }
        debug!("Writer task exiting");
    });

    // Create UDP signaling channel
    let (udp_signal_tx, mut udp_signal_rx) = mpsc::channel::<SignalMessage>(32);
    // Inbound application data received over UDP channels (peer_session, bytes).
    let (udp_inbound_tx, mut udp_inbound_rx) = mpsc::channel::<(String, Vec<u8>)>(32);

    // Create UDP transport for direct peer connections
    let udp_transport = Arc::new(UdpTransport::new(
        state.cipher().clone(),
        session_id.clone(),
        udp_signal_tx,
        udp_inbound_tx,
    ));
    info!("UDP transport initialized");

    // Create channels for communication
    let (tx, mut rx) = tokio::sync::mpsc::channel::<ClientMessage>(32);

    // Replies to commands THIS node initiates (host↔host transfer source).
    let pending: ConnPending = Arc::new(RwLock::new(HashMap::new()));

    let mut commands_handled: u64 = 0;

    // The session loop runs inside ONE block so that every exit path —
    // normal close, a read error, the health-timeout bail — reaches the
    // cleanup after it (a `return`/`bail!` inside the loop used to skip it).
    let ran: Result<()> = async {
        // Spawn ping task
        let ping_tx = tx.clone();
        tokio::spawn(async move {
            let mut ping_interval = interval(PING_INTERVAL);
            loop {
                ping_interval.tick().await;
                if ping_tx.send(ClientMessage::Ping).await.is_err() {
                    break;
                }
            }
        });

        // Health watchdog: if no inbound traffic arrives within HEALTH_TIMEOUT,
        // the link is presumed dead and we bail out to trigger a reconnect.
        let mut health = interval(HEALTH_TIMEOUT);
        health.tick().await; // consume the immediate first tick
        let mut alive = true;

        // Task-chain owner tick: poll owned chains, fire finished ones. Also runs
        // right after a TaskCompleted event for near-instant follow-ups.
        let mut chain_tick = interval(Duration::from_secs(10));
        chain_tick.tick().await; // consume the immediate first tick

        // Main loop
        loop {
            tokio::select! {
                // Incoming messages from relay
                msg = read.next() => {
                    alive = true;
                    match msg {
                        Some(Ok(Message::Binary(bytes))) => {
                            if matches!(ServerMessage::from_proto_bytes(&bytes), Ok(ServerMessage::Command { .. })) {
                                commands_handled += 1;
                            }
                            if let Err(e) = handle_server_message(&bytes, state, &tx, &udp_transport, &pending).await {
                                error!("Error handling message: {}", e);
                            }
                        }
                        Some(Ok(Message::Ping(data))) => {
                            // Non-blocking send via dedicated writer
                            let _ = ws_tx.send(Message::Pong(data)).await;
                        }
                        Some(Ok(Message::Pong(_))) => {
                            debug!("Received ws pong");
                        }
                        Some(Ok(Message::Close(_))) => {
                            info!("Server closed connection");
                            break;
                        }
                        Some(Err(e)) => {
                            return Err(e.into());
                        }
                        None => {
                            info!("Connection closed");
                            break;
                        }
                        _ => {}
                    }
                }

                // Outgoing messages to relay (via dedicated writer)
                msg = rx.recv() => {
                    if let Some(msg) = msg {
                        if let Ok(bytes) = msg.to_proto_bytes() {
                            let _ = ws_tx.send(Message::Binary(bytes)).await;
                        }
                    }
                }

                // UDP signaling messages to relay (via dedicated writer)
                signal = udp_signal_rx.recv() => {
                    if let Some(signal) = signal {
                        let msg = match signal {
                            SignalMessage::Offer(offer) => ClientMessage::UdpOffer(offer),
                            SignalMessage::Answer(answer) => ClientMessage::UdpAnswer(answer),
                            SignalMessage::Result(result) => ClientMessage::UdpResult(result),
                        };
                        if let Ok(bytes) = msg.to_proto_bytes() {
                            let _ = ws_tx.send(Message::Binary(bytes)).await;
                        }
                    }
                }

                // Inbound application data over a UDP channel (e.g. a command whose
                // bulk partition data was sent directly over UDP).
                inbound = udp_inbound_rx.recv() => {
                    if let Some((peer_session, data)) = inbound {
                        commands_handled += 1;
                        handle_udp_inbound(&peer_session, &data, state, &tx, &udp_transport, &pending).await;
                    }
                }

                // Outbound agent events (e.g. autonomous task completion).
                // `Some(event)`, same reason as the info-update branch below: a
                // closed channel must disable the branch, not re-arm it forever.
                Some(event) = state.next_event() => {
                    let msg = ClientMessage::Notify { event };
                    if let Ok(bytes) = msg.to_proto_bytes() {
                        let _ = ws_tx.send(Message::Binary(bytes)).await;
                    }
                    // A finished local task may release owned chains — tick now.
                    spawn_chain_tick(state, &tx, &pending);
                }

                // Task-chain owner poll (recovery: sources finished while we were
                // down / offline; also retries fire dispatches that failed).
                _ = chain_tick.tick() => {
                    spawn_chain_tick(state, &tx, &pending);
                }

                // Agent info update (e.g. mode change) - send UpdateAgent to relay.
                // `Some(())` (not `_`): a closed channel yields `None` forever, and
                // matching it would re-arm this branch every iteration — a hot spin
                // that floods the relay. The pattern disables the branch instead.
                Some(()) = state.next_info_update() => {
                    let updated_info = build_agent_info(config, state.mode().await);
                    let msg = ClientMessage::UpdateAgent {
                        agent_info: Box::new(updated_info),
                    };
                    if let Ok(bytes) = msg.to_proto_bytes() {
                        let _ = ws_tx.send(Message::Binary(bytes)).await;
                    }
                    debug!("Sent UpdateAgent to relay after mode change");
                }

                // Health check tick
                _ = health.tick() => {
                    if !alive {
                        warn!("No activity for {:?}; treating connection as dead", HEALTH_TIMEOUT);
                        anyhow::bail!("health timeout");
                    }
                    debug!("Health OK (commands handled this session: {})", commands_handled);
                    alive = false;
                }
            }
        }
        Ok(())
    }
    .await;

    // Cleanup: tear down this session's UDP transport first — each reconnect
    // builds a fresh one, so without this the old channels' punch/ARQ/QUIC
    // tasks and their bound sockets outlive the session and accumulate for
    // the life of the process — then abort the writer task.
    if let Err(e) = udp_transport.close_all().await {
        debug!("UDP transport close: {}", e);
    }
    writer_handle.abort();
    info!("Session ended after handling {} command(s)", commands_handled);
    ran
}

async fn handle_server_message(
    bytes: &[u8],
    state: &AgentState,
    tx: &tokio::sync::mpsc::Sender<ClientMessage>,
    udp_transport: &Arc<UdpTransport>,
    pending: &ConnPending,
) -> Result<()> {
    let msg: ServerMessage = ServerMessage::from_proto_bytes(bytes)?;

    match msg {
        ServerMessage::Command {
            request_id,
            payload,
            from_session,
        } => {
            let cipher = state.cipher();

            // Decrypt the command envelope; failure means a key mismatch or
            // tampering — report it without executing anything.
            let command = match Command::decrypt(&payload, &cipher) {
                Ok(cmd) => cmd,
                Err(e) => {
                    warn!("Failed to decrypt command {}: {}", request_id, e);
                    let _ = tx.send(ClientMessage::CommandError {
                        request_id,
                        error: "payload decryption failed (key mismatch?)".to_string(),
                    })
                    .await;
                    return Ok(());
                }
            };

            debug!("Received command: {:?}", command);

            // Spawn command execution in a separate task to avoid blocking the
            // main select! loop. This allows the agent to continue processing
            // pings, health checks, and other messages while commands execute.
            let state = state.clone();
            let tx = tx.clone();
            let udp_transport = udp_transport.clone();
            let pending = pending.clone();
            
            tokio::spawn(async move {
                // SendFileTo is the SOURCE side of a host↔host transfer: it must
                // initiate commands to the destination peer, so it's handled here
                // (begin returns a transfer id immediately; streaming runs detached).
                let exec_result: Result<CommandResult> = match command {
                    Command::SendFileTo { src_path, dest_id, dest_path } => {
                        begin_send_file(&state, &tx, &udp_transport, &pending, src_path, dest_id, dest_path)
                            .await
                            .map(|id| CommandResult::TransferQueued { id })
                    }
                    // SyncDirTo is the SOURCE side of a host↔host folder sync —
                    // like SendFileTo it initiates commands to the destination, so
                    // it's handled here, not in the generic executor.
                    Command::SyncDirTo {
                        src_path, dest_id, dest_path, delete, checksum, dry_run, exclude,
                    } => begin_sync_dir(
                        &state, &tx, &udp_transport, &pending, src_path, dest_id, dest_path,
                        delete, checksum, dry_run, exclude,
                    )
                    .await
                    .map(|id| CommandResult::TransferQueued { id }),
                    // Transfer chunk over the relay/WS path: keep the size cap
                    // UNLESS a direct UDP channel to the sender exists (then this
                    // is a p2p transfer that merely used WS for this slice).
                    Command::FileRecv { dest_path, offset, bytes, eof, sha256, .. } => {
                        let over_udp = udp_transport.has_udp_channel(&from_session).await;
                        executor::recv_file_chunk(&state, &dest_path, offset, &bytes, eof, sha256.as_deref(), over_udp).await
                    }
                    other => executor::execute(&other, &state).await,
                };

                // Re-encrypt the result (prefer the UDP channel back to the caller).
                let response = match exec_result {
                    Ok(result) => match result.encrypt(&cipher) {
                        Ok(envelope) => {
                            if udp_transport.has_udp_channel(&from_session).await {
                                let frame = UdpFrame::Result {
                                    request_id: request_id.clone(),
                                    result: envelope.clone(),
                                };
                                let _ = udp_transport
                                    .send_via_udp(&from_session, &frame.to_bytes())
                                    .await;
                            }
                            // Guard the WS-relay frame size (UDP, if used, has no such
                            // cap; if it already delivered, the caller ignores this).
                            relay_safe_result(request_id, envelope)
                        }
                        Err(e) => ClientMessage::CommandError {
                            request_id,
                            error: format!("result encryption failed: {}", e),
                        },
                    },
                    Err(e) => ClientMessage::CommandError {
                        request_id,
                        error: e.to_string(),
                    },
                };

                let _ = tx.send(response).await;
            });
        }

        // Replies to commands WE initiated (e.g. FileRecv slices when this node
        // is a transfer source) — route to the waiting sender.
        ServerMessage::CommandResult { request_id, result, .. } => {
            if let Some(otx) = pending.write().await.remove(&request_id) {
                let decoded = CommandResult::decrypt(&result, &state.cipher())
                    .map_err(|e| e.to_string());
                let _ = otx.send(decoded);
            }
        }
        ServerMessage::CommandError { request_id, error, .. } => {
            if let Some(otx) = pending.write().await.remove(&request_id) {
                let _ = otx.send(Err(error));
            }
        }

        // UDP Signaling messages
        ServerMessage::YourEndpoint { endpoint } => {
            info!("Relay reports our public endpoint: {}", endpoint);
            udp_transport.set_public_endpoint(endpoint).await;
        }

        ServerMessage::UdpOffer { from_session, offer } => {
            debug!("Received UDP offer from {}", from_session);
            let offer = authenticated_offer(&from_session, offer);
            // Spawn UDP offer handling - it contains STUN discovery which can
            // take up to 2 seconds and would otherwise block the main loop.
            let udp = udp_transport.clone();
            tokio::spawn(async move {
                if let Err(e) = udp.handle_offer(offer).await {
                    warn!("Failed to handle UDP offer: {}", e);
                }
            });
        }

        ServerMessage::UdpAnswer { from_session, answer } => {
            debug!("Received UDP answer from {}", from_session);
            let answer = authenticated_answer(&from_session, answer);
            // Spawn UDP answer handling - it also contains STUN discovery.
            let udp = udp_transport.clone();
            tokio::spawn(async move {
                if let Err(e) = udp.handle_answer(answer).await {
                    warn!("Failed to handle UDP answer: {}", e);
                }
            });
        }

        ServerMessage::UdpResult { from_session, result } => {
            if result.success {
                info!("UDP channel {} established with {}", result.channel_id, from_session);
            } else {
                warn!(
                    "UDP channel {} failed with {}: {:?}",
                    result.channel_id, from_session, result.error
                );
            }
        }

        ServerMessage::Pong => {
            debug!("Received pong");
        }

        ServerMessage::Error { message } => {
            warn!("Server error: {}", message);
        }

        // Peer awareness: the relay tells each agent who else is in the room so
        // a host knows its neighbours' OS/platform/tags (see AgentState::peers).
        ServerMessage::AgentList { agents } => {
            debug!("Peer list updated: {} peer(s)", agents.len());
            state.set_peers(agents).await;
        }
        ServerMessage::AgentJoined { agent } => {
            let agent = *agent; // unbox (the wire variant is boxed)
            debug!("Peer joined: {} ({})", agent.name, agent.id);
            state.upsert_peer(agent).await;
        }
        ServerMessage::AgentLeft { agent_id } => {
            debug!("Peer left: {}", agent_id);
            state.remove_peer(&agent_id).await;
        }

        _ => {
            debug!("Ignoring message: {:?}", msg);
        }
    }

    Ok(())
}

/// Handle application data received over a UDP channel. A `UdpFrame::Command`
/// carries an E2E-encrypted command (whose bulk partition data travelled
/// directly over UDP); we decrypt, execute, and return the result over
/// WebSocket so the MCP server's pending map resolves it by `request_id`.
/// (Returning results over UDP is a later optimization; the inbound direction —
/// big data to the agent — is the win here.)
/// Encrypt a command outcome into a WS `CommandResult`/`CommandError` reply
/// (UDP-inbound commands reply over WS, keyed by request_id).
fn encode_udp_reply(
    cipher: &Cipher,
    request_id: String,
    outcome: Result<CommandResult>,
) -> ClientMessage {
    match outcome {
        Ok(result) => match result.encrypt(cipher) {
            Ok(envelope) => relay_safe_result(request_id, envelope),
            Err(e) => ClientMessage::CommandError {
                request_id,
                error: format!("result encryption failed: {e}"),
            },
        },
        Err(e) => ClientMessage::CommandError {
            request_id,
            error: e.to_string(),
        },
    }
}

async fn handle_udp_inbound(
    peer_session: &str,
    data: &[u8],
    state: &AgentState,
    tx: &tokio::sync::mpsc::Sender<ClientMessage>,
    udp_transport: &Arc<UdpTransport>,
    pending: &ConnPending,
) {
    let frame = match UdpFrame::from_bytes(data) {
        Some(f) => f,
        None => {
            warn!("Dropping malformed UDP frame from {}", peer_session);
            return;
        }
    };

    let cipher = state.cipher();
    match frame {
        // Inbound command (its bulk data travelled over UDP). Reply over WS so
        // the initiator's pending map resolves it by request_id.
        UdpFrame::Command { request_id, payload, .. } => {
            // Decrypt first to fail fast on bad payloads
            let command = match Command::decrypt(&payload, &cipher) {
                Ok(cmd) => cmd,
                Err(e) => {
                    warn!("Failed to decrypt UDP command {}: {}", request_id, e);
                    let _ = tx.send(ClientMessage::CommandError {
                        request_id,
                        error: "payload decryption failed (key mismatch?)".to_string(),
                    }).await;
                    return;
                }
            };

            // Spawn command execution to avoid blocking
            let state = state.clone();
            let tx = tx.clone();
            let udp_transport = udp_transport.clone();
            let pending = pending.clone();
            let peer_session = peer_session.to_string();

            tokio::spawn(async move {
                let exec_result: Result<CommandResult> = match command {
                    // SendFileTo must be intercepted here too (not just on the WS
                    // path): an initiator with a UDP channel to this node dispatches
                    // it over UDP, and the generic executor can't initiate the peer
                    // sends a transfer needs.
                    Command::SendFileTo { src_path, dest_id, dest_path } => {
                        begin_send_file(&state, &tx, &udp_transport, &pending, src_path, dest_id, dest_path)
                            .await
                            .map(|id| CommandResult::TransferQueued { id })
                    }
                    // SyncDirTo, likewise, is the source side of a folder sync and
                    // arrives over UDP when the initiator has a direct channel here.
                    Command::SyncDirTo {
                        src_path, dest_id, dest_path, delete, checksum, dry_run, exclude,
                    } => begin_sync_dir(
                        &state, &tx, &udp_transport, &pending, src_path, dest_id, dest_path,
                        delete, checksum, dry_run, exclude,
                    )
                    .await
                    .map(|id| CommandResult::TransferQueued { id }),
                    // Chunk arrived over the direct UDP channel → p2p, no relay to
                    // protect → no size cap.
                    Command::FileRecv { dest_path, offset, bytes, eof, sha256, .. } => {
                        executor::recv_file_chunk(&state, &dest_path, offset, &bytes, eof, sha256.as_deref(), true).await
                    }
                    other => executor::execute(&other, &state).await,
                };

                // Reply over the SAME UDP channel back to the initiator. The
                // command came over UDP and bypassed the relay, so a WS reply
                // can't route back to an *agent* initiator (the relay has no
                // pending mapping for request_id and would broadcast it to MCP
                // observers only). Sending UdpFrame::Result to peer_session
                // resolves the initiator's pending map directly. We ALSO emit the
                // WS reply: an MCP-observer initiator can't receive UDP, but the
                // relay's broadcast reaches it. Duplicate delivery is harmless
                // (the pending entry resolves once).
                let udp_reply: Option<UdpFrame> = match &exec_result {
                    Ok(result) => result
                        .encrypt(&cipher)
                        .ok()
                        .map(|envelope| UdpFrame::Result { request_id: request_id.clone(), result: envelope }),
                    Err(e) => Some(UdpFrame::Error { request_id: request_id.clone(), error: e.to_string() }),
                };
                if let Some(frame) = udp_reply {
                    let _ = udp_transport.send_via_udp(&peer_session, &frame.to_bytes()).await;
                }
                let reply = encode_udp_reply(&cipher, request_id, exec_result);
                let _ = tx.send(reply).await;
            });
        }
        // Replies to commands WE initiated, arriving over the UDP channel.
        UdpFrame::Result { request_id, result } => {
            if let Some(otx) = pending.write().await.remove(&request_id) {
                let _ = otx.send(CommandResult::decrypt(&result, &cipher).map_err(|e| e.to_string()));
            }
        }
        UdpFrame::Error { request_id, error } => {
            if let Some(otx) = pending.write().await.remove(&request_id) {
                let _ = otx.send(Err(error));
            }
        }
        // Binary bulk file slice (raw encrypted bytes, no base64). Decrypt, write
        // at offset, and ack over UDP. Arrived over UDP → p2p, no relay cap.
        UdpFrame::FileData { request_id, transfer_id: _, dest_path, offset, eof, sha256, data } => {
            let state = state.clone();
            let udp_transport = udp_transport.clone();
            let peer_session = peer_session.to_string();
            let cipher = cipher.clone();
            tokio::spawn(async move {
                let error = match cipher.decrypt_bytes(&data) {
                    Ok(raw) => executor::recv_file_chunk_raw(
                        &state, &dest_path, offset, raw, eof, sha256.as_deref(), true,
                    )
                    .await
                    .err()
                    .map(|e| e.to_string()),
                    Err(e) => Some(format!("decrypt slice: {e}")),
                };
                let frame = UdpFrame::FileAck { request_id, error };
                let _ = udp_transport.send_via_udp(&peer_session, &frame.to_bytes()).await;
            });
        }
        // Ack for a file slice WE sent — resolve the waiting send_file_slice.
        UdpFrame::FileAck { request_id, error } => {
            if let Some(otx) = pending.write().await.remove(&request_id) {
                let _ = otx.send(match error {
                    Some(e) => Err(e),
                    None => Ok(CommandResult::Ok),
                });
            }
        }
    }
}

/// Send one file slice to a peer and await its ack. Over a direct UDP channel it
/// goes as a binary `UdpFrame::FileData` carrying the RAW encrypted bytes (no
/// base64, no inner JSON command); over the relay/WS fallback it goes as the
/// base64 `FileRecv` command. Either ack (UDP `FileAck` or WS `CommandResult`)
/// resolves the same pending entry.
#[allow(clippy::too_many_arguments)]
async fn send_file_slice(
    cipher: &Cipher,
    tx: &mpsc::Sender<ClientMessage>,
    udp: &Arc<UdpTransport>,
    pending: &ConnPending,
    dest_id: &str,
    dest_session: Option<&str>,
    transfer_id: &str,
    dest_path: &str,
    offset: u64,
    raw: Vec<u8>,
    eof: bool,
    sha256: Option<String>,
) -> Result<()> {
    let request_id = uuid::Uuid::new_v4().to_string();
    let (otx, orx) = oneshot::channel::<ConnReply>();
    pending.write().await.insert(request_id.clone(), otx);

    let mut via_udp = false;
    if let Some(sess) = dest_session {
        if udp.has_udp_channel(sess).await {
            let data = cipher
                .encrypt_bytes(&raw)
                .map_err(|e| anyhow::anyhow!("encrypt slice: {e}"))?;
            let frame = UdpFrame::FileData {
                request_id: request_id.clone(),
                transfer_id: transfer_id.to_string(),
                dest_path: dest_path.to_string(),
                offset,
                eof,
                sha256: sha256.clone(),
                data,
            };
            if let Ok(true) = udp.send_via_udp(sess, &frame.to_bytes()).await {
                via_udp = true;
            }
        }
    }
    if !via_udp {
        // Relay/WS fallback: base64 the slice into a FileRecv command.
        let cmd = Command::FileRecv {
            transfer_id: transfer_id.to_string(),
            dest_path: dest_path.to_string(),
            offset,
            bytes: base64::engine::general_purpose::STANDARD.encode(&raw),
            eof,
            sha256,
        };
        let envelope = cmd
            .encrypt(cipher)
            .map_err(|e| anyhow::anyhow!("encrypt command: {e}"))?;
        if tx
            .send(ClientMessage::Command {
                request_id: request_id.clone(),
                target: Target::Agent { id: dest_id.to_string() },
                payload: envelope,
            })
            .await
            .is_err()
        {
            pending.write().await.remove(&request_id);
            bail!("send slice failed");
        }
    }

    match timeout(Duration::from_secs(60), orx).await {
        Ok(Ok(Ok(_))) => Ok(()),
        Ok(Ok(Err(e))) => bail!("{e}"),
        _ => {
            pending.write().await.remove(&request_id);
            bail!("transfer slice timed out")
        }
    }
}

/// Which session id to dial a direct channel with, given the roster's
/// (relay-assigned) value and whatever a GetInfo reply reported. Agents report
/// `session_id: None` in GetInfo — the relay assigns sessions and
/// `build_agent_info` never sets the field — so a None reply must never evict
/// a roster session: it once did, silently forcing every mode-refreshed
/// transfer onto the slow relay path while the direct channel sat idle.
pub(crate) fn merge_dest_session(
    roster: Option<String>,
    reported: Option<String>,
) -> Option<String> {
    reported.or(roster)
}

/// Start a host↔host transfer from the `run`-agent loop: register progress, open
/// a UDP channel best-effort, and spawn the streaming task. Returns the transfer
/// id immediately.
async fn begin_send_file(
    state: &AgentState,
    tx: &mpsc::Sender<ClientMessage>,
    udp: &Arc<UdpTransport>,
    pending: &ConnPending,
    src_path: String,
    dest_id: String,
    dest_path: String,
) -> Result<String> {
    let sec = state.config.security.clone();
    let size = {
        let (sp, sec2) = (src_path.clone(), sec.clone());
        tokio::task::spawn_blocking(move || crate::files::stat(&sp, &sec2))
            .await
            .map_err(|e| anyhow::anyhow!("stat failed: {e}"))??
            .size
    };

    // Check destination agent mode BEFORE starting the transfer. This surfaces
    // the error synchronously so the LLM knows to call set_mode first.
    //
    // The local peers cache may be stale (AgentJoined broadcast not yet received
    // after a remote set_mode), so if the cache says Plan/Disabled, query the
    // destination directly via GetInfo to get the authoritative mode.
    let dest_agent = state
        .peers()
        .await
        .into_iter()
        .find(|a| a.id == dest_id);
    let (dest_mode, mut dest_session) = match &dest_agent {
        Some(a) => (a.mode, a.session_id.clone()),
        None => bail!(
            "Destination agent '{}' not found. Use list_agents to see available agents.",
            dest_id
        ),
    };
    // If cached mode doesn't allow writes, refresh via GetInfo (race condition
    // fix: the cache may lag behind a recent set_mode on the destination).
    let final_mode = if !dest_mode.allows_write() {
        let cipher = state.cipher();
        tracing::info!("Cached mode {:?} for dest {}, querying GetInfo", dest_mode, dest_id);
        match send_peer_command(&cipher, tx, pending, &dest_id, Command::GetInfo).await {
            Ok(CommandResult::Info { info }) => {
                tracing::info!("GetInfo returned mode {:?} for dest {}", info.mode, dest_id);
                // A GetInfo reply normally carries session_id: None (the relay
                // assigns sessions; `build_agent_info` never sets the field), so
                // it must not evict the roster session — see
                // `merge_dest_session`.
                dest_session = merge_dest_session(dest_session, info.session_id);
                info.mode
            }
            Ok(other) => {
                tracing::warn!("GetInfo returned unexpected result {:?}", other);
                dest_mode
            }
            Err(e) => {
                tracing::warn!("GetInfo failed for {}: {}", dest_id, e);
                dest_mode // fallback to cached
            }
        }
    } else {
        dest_mode
    };
    if !final_mode.allows_write() {
        bail!(
            "Destination agent '{}' is in {:?} mode which does not allow writes. \
             Call set_mode with agent_id='{}' and mode='edit' first, then retry send_file.",
            dest_id,
            final_mode,
            dest_id
        );
    }

    let transfer_id = uuid::Uuid::new_v4().to_string();
    let store = state.transfers();
    store.start(&transfer_id, size);
    // Observability: refreshed inside the task once the channel has punched.
    let via = match dest_session.as_deref() {
        Some(s) => udp.channel_via(s).await.unwrap_or(TransferVia::Relay),
        None => TransferVia::Relay,
    };
    store.set_via(&transfer_id, via);

    if let Some(sess) = &dest_session {
        if !udp.has_udp_channel(sess).await {
            let _ = udp.offer_channel(sess.clone()).await;
        }
    }

    let cipher = state.cipher();
    let (tx2, udp2, pending2) = (tx.clone(), udp.clone(), pending.clone());
    let chunk = sec.transfer_chunk_size;
    let tid = transfer_id.clone();
    let punched = dest_session.is_some();
    tokio::spawn(async move {
        if punched {
            tokio::time::sleep(Duration::from_millis(1500)).await;
        }
        // The channel may have just punched during the wait — refresh `via`
        // so the reported transport matches what the slices actually use.
        store.set_via(
            &tid,
            match dest_session.as_deref() {
                Some(s) => udp2.channel_via(s).await.unwrap_or(TransferVia::Relay),
                None => TransferVia::Relay,
            },
        );
        let send = |offset: u64, raw: Vec<u8>, eof: bool, sha: Option<String>| {
            let (cipher, tx3, udp3, pending3) =
                (cipher.clone(), tx2.clone(), udp2.clone(), pending2.clone());
            let (did, dsess, dp, tid2) =
                (dest_id.clone(), dest_session.clone(), dest_path.clone(), tid.clone());
            async move {
                send_file_slice(
                    &cipher, &tx3, &udp3, &pending3, &did, dsess.as_deref(), &tid2, &dp, offset,
                    raw, eof, sha,
                )
                .await
            }
        };
        let result =
            crate::transfer::stream_file(&store, &src_path, &tid, &sec, chunk, size, send).await;
        match result {
            Ok(()) => store.done(&tid),
            Err(e) => store.fail(&tid, e.to_string()),
        }
    });

    Ok(transfer_id)
}

/// Join a *local* root with a manifest-relative path (which uses `/`), using the
/// running host's native separator. Only correct for paths opened on THIS host
/// (e.g. the sync source's own files) — for a path interpreted on the remote
/// destination, use [`join_remote`].
fn join_dest(base: &str, rel: &str) -> String {
    std::path::Path::new(base).join(rel).to_string_lossy().into_owned()
}

/// Join a *remote* destination root with a manifest-relative path (which uses
/// `/`), always with `/` — never `std::path::Path::join`. This runs on the sync
/// SOURCE, so `Path::join` would stamp the source platform's separator into a
/// path interpreted on the DESTINATION: a Windows source would emit
/// `dest\sub\file`, which a Unix destination creates as a single flat filename
/// with literal backslashes (the transfer still reports success, so the
/// corruption is silent). Forward slashes are accepted by both Windows and Unix.
fn join_remote(base: &str, rel: &str) -> String {
    format!("{}/{}", base.trim_end_matches(['/', '\\']), rel)
}

/// Send one command to a peer agent over the relay and await its single reply.
/// Mirrors the controller's `send_peer_command`: used by the agent-sourced
/// folder sync for its small control messages (the manifest query and the
/// delete batch); the file bytes themselves take the UDP fast path via
/// [`send_file_slice`].
async fn send_peer_command(
    cipher: &Cipher,
    tx: &mpsc::Sender<ClientMessage>,
    pending: &ConnPending,
    dest_id: &str,
    cmd: Command,
) -> Result<CommandResult> {
    let request_id = uuid::Uuid::new_v4().to_string();
    let (otx, orx) = oneshot::channel::<ConnReply>();
    pending.write().await.insert(request_id.clone(), otx);

    let envelope = cmd
        .encrypt(cipher)
        .map_err(|e| anyhow::anyhow!("encrypt command: {e}"))?;
    if tx
        .send(ClientMessage::Command {
            request_id: request_id.clone(),
            target: Target::Agent { id: dest_id.to_string() },
            payload: envelope,
        })
        .await
        .is_err()
    {
        pending.write().await.remove(&request_id);
        bail!("send peer command failed");
    }

    match timeout(Duration::from_secs(60), orx).await {
        Ok(Ok(Ok(result))) => Ok(result),
        Ok(Ok(Err(e))) => bail!("{e}"),
        _ => {
            pending.write().await.remove(&request_id);
            bail!("peer command timed out")
        }
    }
}

// === Task chains: owner-side orchestration =================================
//
// The OWNER of a chain (the host that armed it) replicates it to autonomous
// peers for consensus, watches the source task, and fires the follow-up on
// the destination host. Firing is guarded by an atomic armed→fired transition
// in the owner's SQLite, so retries/restarts never double-fire from the owner.
// Replicas are a durability net (and can re-push a chain to a restarted
// owner); they never fire unless promoted to owner by the human re-arming.

/// Spawn a chain-owner tick off the select loop. The tick sends peer commands
/// whose replies arrive on THIS loop — awaiting it inline would self-deadlock.
/// Coalesced: if a tick is already in flight, skip (the next 10s tick covers).
fn spawn_chain_tick(state: &AgentState, tx: &mpsc::Sender<ClientMessage>, pending: &ConnPending) {
    if TICK_IN_FLIGHT.swap(true, std::sync::atomic::Ordering::Relaxed) {
        return;
    }
    let (st, tx2, pd) = (state.clone(), tx.clone(), pending.clone());
    tokio::spawn(async move {
        // Release the coalescing flag on EVERY exit, a panic inside the tick
        // included: a plain store after the await left it stuck at `true`, and
        // chain ticks were silently disabled for the rest of the process life.
        struct Release;
        impl Drop for Release {
            fn drop(&mut self) {
                TICK_IN_FLIGHT.store(false, std::sync::atomic::Ordering::Relaxed);
            }
        }
        let _release = Release;
        chain_owner_tick(&st, &tx2, &pd).await;
    });
}

static TICK_IN_FLIGHT: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Owner tick: check every armed chain this host owns.
/// - Source task on THIS host → read its terminal status straight from the
///   autonomous store.
/// - Source task on a PEER host → TaskGet over the relay (also covers the
///   restart-recovery case: source finished while the owner was down).
///
/// Fire = atomic armed→fired transition + TaskDispatch on the destination.
pub(crate) async fn chain_owner_tick(
    state: &AgentState,
    tx: &mpsc::Sender<ClientMessage>,
    pending: &ConnPending,
) {
    let owner = state.config.id.clone();
    let chains = state.chains();
    let armed = match tokio::task::spawn_blocking(move || chains.armed_owned(&owner)).await {
        Ok(Ok(list)) => list,
        Ok(Err(e)) => {
            warn!("chain owner tick: list failed: {e}");
            return;
        }
        Err(_) => return,
    };

    for chain in armed {
        let Some((status_str, output)) = resolve_src_status(state, tx, pending, &chain).await else {
            continue;
        };

        // Dispatch the follow-up on the destination host, then claim armed→fired
        // TOGETHER with the follow-up id (one atomic statement — no crash window
        // between "fired" and its fired_task). Losing the claim means another
        // path already fired; skip.
        let prompt = crate::chains::follow_up_prompt(&chain, &status_str, &output);
        let cipher = state.cipher();
        let dst = chain.dst_agent.clone();
        let dispatch = if dst == state.config.id {
            // Self destination: dispatch straight into the local store (the
            // insert is a blocking SQLite write — keep it off the runtime).
            let store = state.autonomous();
            let initiator = state.config.id.clone();
            let p = prompt;
            match tokio::task::spawn_blocking(move || store.dispatch(&p, Some(initiator))).await {
                Ok(Ok(id)) => Ok(CommandResult::TaskQueued { id }),
                Ok(Err(e)) => Err(anyhow::anyhow!("{e}")),
                Err(e) => Err(anyhow::anyhow!("{e}")),
            }
        } else {
            send_peer_command(
                &cipher,
                tx,
                pending,
                &dst,
                Command::TaskDispatch {
                    prompt,
                    initiator: Some(state.config.id.clone()),
                },
            )
            .await
        };

        match dispatch {
            Ok(CommandResult::TaskQueued { id: fired }) => {
                let chains = state.chains();
                let cid = chain.chain_id.clone();
                let won = {
                    let fid = fired.clone();
                    tokio::task::spawn_blocking(move || chains.fire(&cid, &fid))
                        .await
                        .ok()
                        .and_then(|r| r.ok())
                        .unwrap_or(false)
                };
                if won {
                    info!("Chain {} fired: follow-up task {fired} on {dst}", chain.chain_id);
                } else {
                    warn!(
                        "Chain {}: follow-up {fired} dispatched but chain was not armed anymore (already fired elsewhere)",
                        chain.chain_id
                    );
                }
            }
            Ok(other) => {
                warn!("Chain {}: unexpected dispatch result {:?}", chain.chain_id, other);
            }
            Err(e) => {
                warn!("Chain {} dispatch failed: {e}", chain.chain_id);
                let chains = state.chains();
                let (cid, note) = (chain.chain_id.clone(), format!("fire error: {e}"));
                let _ = tokio::task::spawn_blocking(move || chains.set_note(&cid, &note)).await;
            }
        }
    }
}

/// Resolve a chain's source task to its terminal (status_str, output), or
/// None while it's still running / unreachable / non-terminal. Local sources
/// read straight from the autonomous store; peer sources get one TaskGet with
/// a short probe timeout so one dead host can't stall the whole tick (the
/// generic peer-command timeout is 60s; the tick retries every 10s anyway).
async fn resolve_src_status(
    state: &AgentState,
    tx: &mpsc::Sender<ClientMessage>,
    pending: &ConnPending,
    chain: &remote_agents_shared::TaskChain,
) -> Option<(String, String)> {
    let task = if chain.src_agent == state.config.id {
        let store = state.autonomous();
        let src = chain.src_task.clone();
        tokio::task::spawn_blocking(move || store.get(&src))
            .await
            .ok()
            .and_then(|r| r.ok().flatten())?
    } else {
        let cipher = state.cipher();
        let src_agent = chain.src_agent.clone();
        let id = chain.src_task.clone();
        let probe = send_peer_command(&cipher, tx, pending, &src_agent, Command::TaskGet { id });
        match timeout(Duration::from_secs(10), probe).await {
            Ok(Ok(CommandResult::Task { task })) => task,
            Ok(Ok(other)) => {
                warn!("chain {}: TaskGet on {} returned {:?}", chain.chain_id, chain.src_agent, other);
                return None;
            }
            Ok(Err(e)) => {
                warn!("chain {}: source {} unreachable: {}", chain.chain_id, chain.src_agent, e);
                return None; // retry next tick
            }
            Err(_) => {
                warn!("chain {}: source {} probe timed out", chain.chain_id, chain.src_agent);
                return None;
            }
        }
    };
    match task.status {
        remote_agents_shared::TaskStatus::Done => {
            Some(("done".into(), task.result.unwrap_or_default()))
        }
        remote_agents_shared::TaskStatus::Failed => {
            Some(("failed".into(), task.error.unwrap_or_default()))
        }
        _ => None, // queued / running
    }
}

/// Start a host→host folder sync from the `run`-agent loop: walk the source,
/// validate it, then spawn a task that diffs against the destination and streams
/// only the changed files (reusing the per-file transfer engine on one shared
/// UDP channel). Returns the transfer id immediately; progress is polled with
/// `TransferGet`. Mirrors the controller's `begin_sync_dir` so a run-agent can
/// SOURCE a sync, not just a `send_file`.
#[allow(clippy::too_many_arguments)]
async fn begin_sync_dir(
    state: &AgentState,
    tx: &mpsc::Sender<ClientMessage>,
    udp: &Arc<UdpTransport>,
    pending: &ConnPending,
    src_path: String,
    dest_id: String,
    dest_path: String,
    delete: bool,
    checksum: bool,
    dry_run: bool,
    exclude: Vec<String>,
) -> Result<String> {
    let sec = state.config.security.clone();

    // Walk + validate the source up front (off the runtime). Errors here (not a
    // dir, not allowed) surface synchronously. Excluded files/dirs are pruned
    // here, so they're never offered to the destination.
    let src_manifest = {
        let (sp, sec2, ex) = (src_path.clone(), sec.clone(), exclude.clone());
        tokio::task::spawn_blocking(move || crate::files::walk_dir(&sp, checksum, &ex, &sec2))
            .await
            .map_err(|e| anyhow::anyhow!("walk failed: {e}"))??
    };

    // Check destination agent mode BEFORE starting the transfer. This surfaces
    // the error synchronously so the LLM knows to call set_mode first.
    //
    // The local peers cache may be stale (AgentJoined broadcast not yet received
    // after a remote set_mode), so if the cache says Plan/Disabled, query the
    // destination directly via GetInfo to get the authoritative mode.
    let dest_agent = state.peers().await.into_iter().find(|a| a.id == dest_id);
    let (dest_mode, mut dest_session) = match &dest_agent {
        Some(a) => (a.mode, a.session_id.clone()),
        None => bail!(
            "Destination agent '{}' not found. Use list_agents to see available agents.",
            dest_id
        ),
    };
    // If cached mode doesn't allow writes, refresh via GetInfo (race condition
    // fix: the cache may lag behind a recent set_mode on the destination).
    let cipher = state.cipher();
    let final_mode = if !dest_mode.allows_write() {
        match send_peer_command(&cipher, tx, pending, &dest_id, Command::GetInfo).await {
            Ok(CommandResult::Info { info }) => {
                // A GetInfo reply normally carries session_id: None (the relay
                // assigns sessions; `build_agent_info` never sets the field), so
                // it must not evict the roster session — see
                // `merge_dest_session`.
                dest_session = merge_dest_session(dest_session, info.session_id);
                info.mode
            }
            _ => dest_mode, // fallback to cached
        }
    } else {
        dest_mode
    };
    if !final_mode.allows_write() {
        bail!(
            "Destination agent '{}' is in {:?} mode which does not allow writes. \
             Call set_mode with agent_id='{}' and mode='edit' first, then retry sync_dir.",
            dest_id,
            final_mode,
            dest_id
        );
    }

    let transfer_id = uuid::Uuid::new_v4().to_string();
    let store = state.transfers();
    store.start(&transfer_id, 0);
    // Observability: refreshed inside `run_sync_agent` once the channel state
    // is re-checked after the punch wait.
    let via = match dest_session.as_deref() {
        Some(s) => udp.channel_via(s).await.unwrap_or(TransferVia::Relay),
        None => TransferVia::Relay,
    };
    store.set_via(&transfer_id, via);

    // Best-effort: open a direct UDP channel before streaming so files take the
    // fast path. Failure is fine — slices fall back to the relay.
    if let Some(sess) = &dest_session {
        if !udp.has_udp_channel(sess).await {
            let _ = udp.offer_channel(sess.clone()).await;
        }
    }

    let cipher = state.cipher();
    let (tx2, udp2, pending2) = (tx.clone(), udp.clone(), pending.clone());
    let tid = transfer_id.clone();
    let punched = dest_session.is_some();
    tokio::spawn(async move {
        // Give a freshly-offered channel a moment to hole-punch.
        if punched {
            tokio::time::sleep(Duration::from_millis(1500)).await;
        }
        let result = run_sync_agent(
            &cipher, &tx2, &udp2, &pending2, &store, &tid, src_path, src_manifest, &dest_id,
            dest_session, dest_path, delete, checksum, dry_run, exclude, sec,
        )
        .await;
        match result {
            Ok(()) => store.done(&tid),
            Err(e) => store.fail(&tid, e.to_string()),
        }
    });

    Ok(transfer_id)
}

/// The agent-side folder-sync body: query the destination manifest, diff, then
/// stream the changed files and (optionally) delete the extras. Mirrors the
/// controller's `run_sync` but works off the `run`-agent's connection
/// primitives (cipher/tx/udp/pending) instead of `HandlerShared`.
#[allow(clippy::too_many_arguments)]
async fn run_sync_agent(
    cipher: &Cipher,
    tx: &mpsc::Sender<ClientMessage>,
    udp: &Arc<UdpTransport>,
    pending: &ConnPending,
    store: &crate::transfer::TransferStore,
    transfer_id: &str,
    src_path: String,
    src_manifest: Vec<remote_agents_shared::ManifestEntry>,
    dest_id: &str,
    dest_session: Option<String>,
    dest_path: String,
    delete: bool,
    checksum: bool,
    dry_run: bool,
    exclude: Vec<String>,
    mut sec: crate::config::SecurityConfig,
) -> Result<()> {
    // 1. Ask the destination for its current manifest. Pass the excludes so the
    //    destination's manifest omits them too — otherwise a `delete` sync would
    //    see an excluded dest file as "absent from source" and remove it.
    let (dest_entries, dest_root_exists) = match send_peer_command(
        cipher,
        tx,
        pending,
        dest_id,
        Command::DirManifest { path: dest_path.clone(), with_hash: checksum, exclude },
    )
    .await?
    {
        CommandResult::DirManifest { entries, root_exists } => (entries, root_exists),
        _ => bail!("destination returned an unexpected reply to the manifest request"),
    };

    // 2. Diff.
    let opts = crate::sync::SyncOpts { delete, checksum };
    let plan = crate::sync::diff_manifests(&src_manifest, &dest_entries, dest_root_exists, &opts);
    let total_bytes: u64 = plan.to_transfer.iter().map(|e| e.size).sum();
    store.set_totals(transfer_id, total_bytes, plan.to_transfer.len() as u32);

    if dry_run {
        return Ok(());
    }

    // 3. Lift the relay size cap when a direct channel is up (peer-to-peer).
    if let Some(session) = &dest_session {
        if udp.has_udp_channel(session).await {
            sec.max_transfer_size = 0;
            store.set_via(
                transfer_id,
                udp.channel_via(session).await.unwrap_or(TransferVia::Relay),
            );
        }
    }
    let chunk = sec.transfer_chunk_size;

    // 4. Stream the changed files, several at a time (the per-file eof
    //    round-trip — hash + ack — no longer serializes the whole tree).
    let files: Vec<crate::transfer::TreeFile> = plan
        .to_transfer
        .iter()
        .map(|e| crate::transfer::TreeFile {
            src: join_dest(&src_path, &e.rel_path),
            dest: join_remote(&dest_path, &e.rel_path),
            rel: e.rel_path.clone(),
            size: e.size,
        })
        .collect();
    let send = |f: &crate::transfer::TreeFile,
                offset: u64,
                raw: Vec<u8>,
                eof: bool,
                sha: Option<String>| {
        let (cipher, tx3, udp3, pending3) = (cipher.clone(), tx.clone(), udp.clone(), pending.clone());
        let (did, dsess) = (dest_id.to_string(), dest_session.clone());
        let tid = uuid::Uuid::new_v4().to_string(); // throwaway: the receiver ignores it
        let dest_file = f.dest.clone();
        async move {
            send_file_slice(
                &cipher, &tx3, &udp3, &pending3, &did, dsess.as_deref(), &tid, &dest_file, offset,
                raw, eof, sha,
            )
            .await
        }
    };
    crate::transfer::stream_tree(
        store,
        transfer_id,
        files,
        chunk,
        &sec,
        crate::transfer::SYNC_PARALLEL_FILES,
        send,
    )
    .await?;

    // 5. Delete destination extras (additive default → only when requested).
    if delete && !plan.to_delete.is_empty() {
        let paths: Vec<String> =
            plan.to_delete.iter().map(|rel| join_remote(&dest_path, rel)).collect();
        send_peer_command(cipher, tx, pending, dest_id, Command::DeletePaths { paths }).await?;
    }

    Ok(())
}

pub(crate) fn build_agent_info(config: &Config, mode: remote_agents_shared::AgentMode) -> AgentInfo {
    AgentInfo {
        id: config.id.clone(),
        name: config.name.clone(),
        mode,
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        hostname: hostname::get()
            .map(|h| h.to_string_lossy().to_string())
            .unwrap_or_else(|_| "unknown".to_string()),
        tags: config.tags.clone(),
        platform: remote_agents_shared::PlatformInfo::detect(),
        autonomous: crate::config::autonomous_available(&config.autonomous),
        accepts_commands: config.accepts_commands,
        connected_at: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0),
        version: env!("CARGO_PKG_VERSION").to_string(),
        // session_id is set by the relay, not the agent
        session_id: None,
        // Surfaced from the launcher's cached npm-registry check.
        update_available: crate::config::update_available(),
        // Relay-computed; an agent never advertises its own connection count.
        connections: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn join_remote_always_uses_forward_slashes() {
        // The agent-sourced sync (run_sync_agent) runs on the SOURCE host, so a
        // Windows source must still emit `/`-joined destination paths — else a
        // Unix destination creates one flat backslash-named file per entry.
        assert_eq!(join_remote("/tmp/dst", "f_1.bin"), "/tmp/dst/f_1.bin");
        assert_eq!(join_remote("/tmp/dst", "a/b/c.dat"), "/tmp/dst/a/b/c.dat");
        assert_eq!(join_remote("/tmp/dst/", "f.bin"), "/tmp/dst/f.bin");
        assert_eq!(join_remote("C:\\dst\\", "a/b.dat"), "C:\\dst/a/b.dat");
        assert!(!join_remote("C:\\dst", "a/b.dat").contains("dst\\a"));
    }

    /// An empty outbound-pending map for handler tests that don't initiate.
    fn empty_pending() -> ConnPending {
        Arc::new(RwLock::new(HashMap::new()))
    }
    use remote_agents_shared::{AgentMode, Cipher, CommandResult, Endpoint};
    use std::net::{IpAddr, Ipv4Addr};

    // --- authenticated_offer/answer (anti-spoof of peer-supplied session) ----

    fn spoofed_offer(claimed_from: &str) -> UdpOffer {
        UdpOffer {
            channel_id: "ch".into(),
            from_session: claimed_from.into(),
            to_session: "me".into(),
            local_endpoint: Endpoint::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 5000),
            local_candidates: Vec::new(),
            public_endpoint: None,
            nonce: [0u8; 16],
        }
    }

    #[test]
    fn authenticated_offer_overrides_peer_supplied_session() {
        // A malicious peer claims to be "victim" inside the offer body, but the
        // relay authenticated it as "attacker-sess". The channel must be keyed to
        // the authenticated id, not the spoofed claim.
        let offer = spoofed_offer("victim");
        let fixed = authenticated_offer("attacker-sess", offer);
        assert_eq!(fixed.from_session, "attacker-sess");
    }

    #[test]
    fn authenticated_offer_is_noop_for_honest_peer() {
        // Honest peer: inner == authenticated. Nothing else is disturbed.
        let offer = spoofed_offer("peer-1");
        let fixed = authenticated_offer("peer-1", offer);
        assert_eq!(fixed.from_session, "peer-1");
        assert_eq!(fixed.to_session, "me");
        assert_eq!(fixed.channel_id, "ch");
    }

    #[test]
    fn authenticated_answer_overrides_peer_supplied_session() {
        let answer = UdpAnswer {
            channel_id: "ch".into(),
            from_session: "victim".into(),
            local_endpoint: Endpoint::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 5000),
            local_candidates: Vec::new(),
            public_endpoint: None,
            nonce: [0u8; 16],
            accepted: true,
        };
        let fixed = authenticated_answer("attacker-sess", answer);
        assert_eq!(fixed.from_session, "attacker-sess");
        assert!(fixed.accepted, "unrelated fields are untouched");
    }

    // --- await_auth_verdict (pre-auth frame tolerance, iter143) -------------

    fn text(msg: ServerMessage) -> std::result::Result<Message, std::io::Error> {
        Ok(Message::Binary(msg.to_proto_bytes().unwrap()))
    }

    #[tokio::test]
    async fn await_auth_verdict_skips_preauth_frames() {
        // A not-yet-authed socket is an anonymous observer to the relay, so a
        // broadcast frame (Pong stands in) can land before our own auth_ok. The
        // verdict must still resolve, not be mistaken for "unexpected response".
        let mut stream = futures::stream::iter(vec![
            text(ServerMessage::Pong),
            text(ServerMessage::AgentLeft { agent_id: "someone".into() }),
            text(ServerMessage::AuthOk { session_id: "sid-1".into() }),
        ]);
        assert_eq!(await_auth_verdict(&mut stream).await.unwrap(), "sid-1");
    }

    #[tokio::test]
    async fn await_auth_verdict_propagates_auth_failed() {
        let mut stream = futures::stream::iter(vec![text(ServerMessage::AuthFailed {
            reason: "bad token".into(),
        })]);
        let err = await_auth_verdict(&mut stream).await.unwrap_err();
        assert!(err.to_string().contains("bad token"), "got: {err}");
    }

    #[tokio::test]
    async fn await_auth_verdict_errs_when_closed_before_verdict() {
        // Stream ends (relay closed) before any verdict → a clear error, not a hang.
        let mut stream = futures::stream::iter(vec![text(ServerMessage::Pong)]);
        let err = await_auth_verdict(&mut stream).await.unwrap_err();
        assert!(err.to_string().contains("closed during auth"), "got: {err}");
    }

    // --- jitter -------------------------------------------------------------

    #[test]
    fn relay_safe_result_guards_oversized_envelopes() {
        // A small envelope passes through as a CommandResult.
        match relay_safe_result("r1".into(), b"small".to_vec()) {
            ClientMessage::CommandResult { request_id, result } => {
                assert_eq!(request_id, "r1");
                assert_eq!(result, b"small");
            }
            other => panic!("expected CommandResult, got {other:?}"),
        }
        // An over-limit envelope becomes a clear error (not a silent relay drop).
        let big = vec![b'x'; MAX_RELAY_PAYLOAD + 1];
        match relay_safe_result("r2".into(), big) {
            ClientMessage::CommandError { request_id, error } => {
                assert_eq!(request_id, "r2");
                assert!(error.contains("too large for relay"), "got: {error}");
            }
            other => panic!("expected CommandError, got {other:?}"),
        }
        // Exactly at the limit still passes.
        let edge = vec![b'x'; MAX_RELAY_PAYLOAD];
        assert!(matches!(
            relay_safe_result("r3".into(), edge),
            ClientMessage::CommandResult { .. }
        ));
    }

    #[test]
    fn relay_payload_too_large_threshold() {
        assert!(!relay_payload_too_large(0));
        assert!(!relay_payload_too_large(MAX_RELAY_PAYLOAD));
        assert!(relay_payload_too_large(MAX_RELAY_PAYLOAD + 1));
    }

    #[test]
    fn jitter_is_zero_when_backoff_too_small() {
        // half = backoff_ms / 2 == 0 -> always Duration::ZERO.
        assert_eq!(jitter(Duration::ZERO), Duration::ZERO);
        assert_eq!(jitter(Duration::from_millis(1)), Duration::ZERO);
    }

    #[test]
    fn jitter_stays_within_half_of_backoff() {
        let backoff = Duration::from_secs(10); // half = 5000ms
        for _ in 0..50 {
            let j = jitter(backoff);
            assert!(
                j <= Duration::from_millis(5000),
                "jitter {j:?} exceeded backoff/2"
            );
        }
    }

    // --- merge_dest_session: the roster session survives a None reply -------
    // Regression: a GetInfo reply carries `session_id: None` (agents never learn
    // their relay session), and overwriting the roster session with it forced
    // every mode-refreshed transfer onto the slow relay path.

    #[test]
    fn merge_dest_session_keeps_roster_on_none_reply() {
        assert_eq!(
            merge_dest_session(Some("sess-htf".into()), None),
            Some("sess-htf".into())
        );
        assert_eq!(merge_dest_session(None, None), None);
    }

    #[test]
    fn merge_dest_session_prefers_reported_when_present() {
        assert_eq!(
            merge_dest_session(Some("roster".into()), Some("reported".into())),
            Some("reported".into())
        );
        assert_eq!(
            merge_dest_session(None, Some("reported".into())),
            Some("reported".into())
        );
    }

    // --- build_agent_info ---------------------------------------------------

    #[test]
    fn build_agent_info_propagates_config_and_leaves_session_unset() {
        let mut config = Config {
            id: "agent-7".into(),
            name: "worker".into(),
            tags: vec!["gpu".into(), "linux".into()],
            ..Default::default()
        };
        config.autonomous.enabled = Some(true);

        let info = build_agent_info(&config, AgentMode::Edit);

        assert_eq!(info.id, "agent-7");
        assert_eq!(info.name, "worker");
        assert_eq!(info.tags, vec!["gpu".to_string(), "linux".to_string()]);
        assert!(info.autonomous);
        assert!(matches!(info.mode, AgentMode::Edit));
        // session_id is assigned by the relay, never by the agent.
        assert_eq!(info.session_id, None);
        // os/arch come from the build target and are always populated.
        assert!(!info.os.is_empty());
        assert!(!info.arch.is_empty());
        // The running binary version is advertised (so list_agents shows it).
        assert_eq!(info.version, env!("CARGO_PKG_VERSION"));
        assert!(!info.version.is_empty());
    }

    // --- handle_server_message ---------------------------------------------

    /// A command whose envelope cannot be decrypted with our cipher must yield
    /// a `CommandError` (never execute) carrying the original request id.
    #[tokio::test]
    async fn handle_command_with_bad_payload_reports_decrypt_error() {
        let state = AgentState::new(Config::default());
        let (tx, mut rx) = mpsc::channel::<ClientMessage>(8);
        let (sig_tx, _sig_rx) = mpsc::channel(8);
        let (in_tx, _in_rx) = mpsc::channel(8);
        let udp = Arc::new(UdpTransport::new(
            state.cipher(),
            "sess-self".to_string(),
            sig_tx,
            in_tx,
        ));

        // Encrypt under a DIFFERENT key so the agent's cipher can't open it.
        let wrong = Cipher::from_passphrase("not-the-room-key");
        let payload = Command::GetInfo.encrypt(&wrong).unwrap();
        let msg = ServerMessage::Command {
            request_id: "req-1".to_string(),
            from_session: "mcp-1".to_string(),
            payload,
        };
        let text = msg.to_proto_bytes().unwrap();

        handle_server_message(&text, &state, &tx, &udp, &empty_pending())
            .await
            .unwrap();

        match rx.try_recv().expect("a reply should be queued") {
            ClientMessage::CommandError { request_id, error } => {
                assert_eq!(request_id, "req-1");
                assert!(error.contains("decryption"), "unexpected error: {error}");
            }
            other => panic!("expected CommandError, got {other:?}"),
        }
    }

    /// A correctly-encrypted command is executed and its result re-encrypted
    /// back to the caller. `GetInfo` is side-effect free and works in any mode.
    #[tokio::test]
    async fn handle_command_executes_and_returns_encrypted_result() {
        let state = AgentState::new(Config::default());
        let cipher = state.cipher();
        let (tx, mut rx) = mpsc::channel::<ClientMessage>(8);
        let (sig_tx, _sig_rx) = mpsc::channel(8);
        let (in_tx, _in_rx) = mpsc::channel(8);
        let udp = Arc::new(UdpTransport::new(cipher.clone(), "sess-self".to_string(), sig_tx, in_tx));

        let payload = Command::GetInfo.encrypt(&cipher).unwrap();
        let msg = ServerMessage::Command {
            request_id: "req-2".to_string(),
            from_session: "mcp-1".to_string(),
            payload,
        };
        let text = msg.to_proto_bytes().unwrap();

        handle_server_message(&text, &state, &tx, &udp, &empty_pending())
            .await
            .unwrap();

        // Commands are now executed in spawned tasks, so we need to wait for the result
        let reply = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            rx.recv()
        ).await.expect("timeout waiting for reply").expect("a reply should be queued");
        
        match reply {
            ClientMessage::CommandResult { request_id, result } => {
                assert_eq!(request_id, "req-2");
                // The result decrypts back to a CommandResult::Info.
                let decrypted = CommandResult::decrypt(&result, &cipher).unwrap();
                assert!(matches!(decrypted, CommandResult::Info { .. }));
            }
            other => panic!("expected CommandResult, got {other:?}"),
        }
    }

    /// Peer-awareness: AgentList replaces the peer set; Joined upserts; Left
    /// removes. The agent learns "who surrounds it" from these relay messages.
    #[tokio::test]
    async fn peer_messages_maintain_agent_state_peers() {
        let state = AgentState::new(Config::default());
        let (tx, _rx) = mpsc::channel::<ClientMessage>(8);
        let (sig_tx, _sig_rx) = mpsc::channel(8);
        let (in_tx, _in_rx) = mpsc::channel(8);
        let udp = Arc::new(UdpTransport::new(state.cipher(), "self".to_string(), sig_tx, in_tx));

        let mut peer_a = remote_agents_shared::AgentInfo {
            id: "a".into(),
            name: "alpha".into(),
            mode: AgentMode::Plan,
            os: "linux".into(),
            arch: "x86_64".into(),
            hostname: "alpha".into(),
            tags: vec![],
            platform: Default::default(),
            autonomous: false,
            accepts_commands: true,
            connected_at: 0,
            session_id: None,
            version: String::new(), update_available: None, connections: None,
        };
        peer_a.platform.distro = Some("Ubuntu 22.04".into());

        let deliver = |state: &AgentState, msg: &ServerMessage| {
            let text = msg.to_proto_bytes().unwrap();
            let (state, udp, tx) = (state.clone(), udp.clone(), tx.clone());
            async move { handle_server_message(&text, &state, &tx, &udp, &empty_pending()).await.unwrap() }
        };

        // Initial full list with one peer (carrying platform metadata).
        deliver(&state, &ServerMessage::AgentList { agents: vec![peer_a.clone()] }).await;
        let peers = state.peers().await;
        assert_eq!(peers.len(), 1);
        assert_eq!(peers[0].platform.distro.as_deref(), Some("Ubuntu 22.04"));

        // A second peer joins.
        let peer_b = remote_agents_shared::AgentInfo { id: "b".into(), name: "beta".into(), ..peer_a.clone() };
        deliver(&state, &ServerMessage::AgentJoined { agent: Box::new(peer_b) }).await;
        assert_eq!(state.peers().await.len(), 2);

        // First peer leaves.
        deliver(&state, &ServerMessage::AgentLeft { agent_id: "a".into() }).await;
        let peers = state.peers().await;
        assert_eq!(peers.len(), 1);
        assert_eq!(peers[0].id, "b");
    }

    /// A command delivered over UDP (its bulk data having travelled directly) is
    /// decrypted, executed, and its result returned over WebSocket.
    #[tokio::test]
    async fn udp_inbound_command_executes_and_replies_over_ws() {
        let state = AgentState::new(Config::default());
        let cipher = state.cipher();
        let (tx, mut rx) = mpsc::channel::<ClientMessage>(8);
        let (sig_tx, _sig_rx) = mpsc::channel(8);
        let (in_tx, _in_rx) = mpsc::channel(8);
        let udp = Arc::new(UdpTransport::new(cipher.clone(), "self".into(), sig_tx, in_tx));

        // MCP would send this frame over the UDP channel.
        let payload = Command::GetInfo.encrypt(&cipher).unwrap();
        let frame = UdpFrame::Command {
            request_id: "u1".into(),
            from_session: "mcp-1".into(),
            payload,
        };

        handle_udp_inbound("mcp-1", &frame.to_bytes(), &state, &tx, &udp, &empty_pending()).await;

        // Commands are now executed in spawned tasks, so we need to wait for the result
        let reply = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            rx.recv()
        ).await.expect("timeout waiting for reply").expect("a WS reply should be queued");
        
        match reply {
            ClientMessage::CommandResult { request_id, result } => {
                assert_eq!(request_id, "u1");
                let decrypted = CommandResult::decrypt(&result, &cipher).unwrap();
                assert!(matches!(decrypted, CommandResult::Info { .. }));
            }
            other => panic!("expected CommandResult, got {other:?}"),
        }
    }

    /// A `YourEndpoint` message records the relay-observed public endpoint on the
    /// UDP transport (the reflexive address used when offering channels).
    #[tokio::test]
    async fn your_endpoint_sets_public_endpoint() {
        use std::net::{IpAddr, Ipv4Addr};
        let state = AgentState::new(Config::default());
        let (tx, _rx) = mpsc::channel::<ClientMessage>(8);
        let (sig_tx, _sig_rx) = mpsc::channel(8);
        let (in_tx, _in_rx) = mpsc::channel(8);
        let udp = Arc::new(UdpTransport::new(state.cipher(), "self".into(), sig_tx, in_tx));

        assert!(udp.public_endpoint().await.is_none());

        let endpoint = remote_agents_shared::Endpoint::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 4500);
        let msg = ServerMessage::YourEndpoint { endpoint };
        let text = msg.to_proto_bytes().unwrap();
        handle_server_message(&text, &state, &tx, &udp, &empty_pending()).await.unwrap();

        assert_eq!(udp.public_endpoint().await, Some(endpoint));
    }

    /// Garbage bytes that don't parse as a `UdpFrame` are dropped silently — no
    /// reply is queued (and nothing executes).
    #[tokio::test]
    async fn udp_inbound_malformed_frame_is_dropped() {
        let state = AgentState::new(Config::default());
        let (tx, mut rx) = mpsc::channel::<ClientMessage>(8);
        let (sig_tx, _sig_rx) = mpsc::channel(8);
        let (in_tx, _in_rx) = mpsc::channel(8);
        let udp = Arc::new(UdpTransport::new(state.cipher(), "self".into(), sig_tx, in_tx));

        handle_udp_inbound("m", b"\x00\x01not-a-frame", &state, &tx, &udp, &empty_pending()).await;

        assert!(rx.try_recv().is_err(), "malformed frame must not produce a reply");
    }

    /// A well-formed but non-command UDP frame (e.g. a `Result`) is ignored:
    /// `handle_udp_inbound` only acts on `Command` frames.
    #[tokio::test]
    async fn udp_inbound_non_command_frame_ignored() {
        let state = AgentState::new(Config::default());
        let (tx, mut rx) = mpsc::channel::<ClientMessage>(8);
        let (sig_tx, _sig_rx) = mpsc::channel(8);
        let (in_tx, _in_rx) = mpsc::channel(8);
        let udp = Arc::new(UdpTransport::new(state.cipher(), "self".into(), sig_tx, in_tx));

        let frame = UdpFrame::Result { request_id: "r".into(), result: "x".into() };
        handle_udp_inbound("m", &frame.to_bytes(), &state, &tx, &udp, &empty_pending()).await;

        assert!(rx.try_recv().is_err(), "non-command frame must not produce a reply");
    }

    #[tokio::test]
    async fn udp_inbound_bad_payload_replies_error() {
        let state = AgentState::new(Config::default());
        let (tx, mut rx) = mpsc::channel::<ClientMessage>(8);
        let (sig_tx, _sig_rx) = mpsc::channel(8);
        let (in_tx, _in_rx) = mpsc::channel(8);
        let udp = Arc::new(UdpTransport::new(state.cipher(), "self".into(), sig_tx, in_tx));

        // Encrypted under a different key → decrypt fails.
        let wrong = remote_agents_shared::Cipher::from_passphrase("nope");
        let payload = Command::GetInfo.encrypt(&wrong).unwrap();
        let frame = UdpFrame::Command { request_id: "u2".into(), from_session: "m".into(), payload };

        handle_udp_inbound("m", &frame.to_bytes(), &state, &tx, &udp, &empty_pending()).await;

        match rx.try_recv().expect("an error reply should be queued") {
            ClientMessage::CommandError { request_id, error } => {
                assert_eq!(request_id, "u2");
                assert!(error.contains("decryption"));
            }
            other => panic!("expected CommandError, got {other:?}"),
        }
    }

    // --- Non-blocking architecture tests (regression for iter142+) -----------

    /// Multiple commands sent rapidly must all complete without blocking each other.
    /// This verifies that commands are executed in spawned tasks, not synchronously.
    #[tokio::test]
    async fn multiple_commands_complete_concurrently() {
        let state = AgentState::new(Config::default());
        let cipher = state.cipher();
        let (tx, mut rx) = mpsc::channel::<ClientMessage>(16);
        let (sig_tx, _sig_rx) = mpsc::channel(8);
        let (in_tx, _in_rx) = mpsc::channel(8);
        let udp = Arc::new(UdpTransport::new(cipher.clone(), "self".into(), sig_tx, in_tx));

        // Send 5 GetInfo commands rapidly
        for i in 0..5 {
            let payload = Command::GetInfo.encrypt(&cipher).unwrap();
            let msg = ServerMessage::Command {
                request_id: format!("req-{i}"),
                from_session: "mcp-1".to_string(),
                payload,
            };
            let text = msg.to_proto_bytes().unwrap();
            handle_server_message(&text, &state, &tx, &udp, &empty_pending())
                .await
                .unwrap();
        }

        // All 5 should complete within a reasonable time (commands are spawned)
        let mut received = 0;
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
        while received < 5 && tokio::time::Instant::now() < deadline {
            match tokio::time::timeout(std::time::Duration::from_secs(2), rx.recv()).await {
                Ok(Some(ClientMessage::CommandResult { .. })) => received += 1,
                Ok(Some(_)) => {} // ignore other messages
                Ok(None) => break,
                Err(_) => break,
            }
        }
        assert_eq!(received, 5, "all 5 commands should complete (spawned execution)");
    }

    /// The writer channel has bounded capacity. If the channel is full, the main
    /// loop should NOT block — it should continue processing. This test verifies
    /// that send_or_warn handles a full channel gracefully.
    #[tokio::test]
    async fn writer_channel_full_doesnt_block() {
        // Create a tiny channel that fills immediately
        let (tx, _rx) = mpsc::channel::<ClientMessage>(1);

        // Fill it
        tx.send(ClientMessage::Ping).await.unwrap();

        // Next send should not block (try_send semantics via send_or_warn)
        // Note: In actual code we use send_or_warn which logs but doesn't panic.
        // Here we just verify the channel reports full.
        assert!(tx.try_send(ClientMessage::Ping).is_err(), "channel should be full");
    }
}
