//! Connection pool management for relay servers

use crate::connection::{
    authenticated_answer, authenticated_offer, dial_auth, merge_dest_session, warn_short_token,
    DialErr,
};
use crate::relay_udp::{SignalMessage, UdpTransport};
use anyhow::{bail, Result};
use base64::Engine;
use futures::{SinkExt, StreamExt};
use remote_agents_shared::{
    AgentEvent, AgentInfo, AutonomousTask, Cipher, ClientMessage, Command,
    CommandResult, ManifestEntry, ServerMessage, Target, TaskStatus, TransferVia, UdpFrame,
};
use serde::Serialize;
use std::collections::HashMap;
use std::sync::{Arc, Once};
use std::time::Duration;

/// Install the rustls crypto provider once, so outbound `wss://` connections work.
static CRYPTO_INIT: Once = Once::new();
fn ensure_crypto_provider() {
    CRYPTO_INIT.call_once(|| {
        // ring, not aws-lc-rs: no C toolchain demands on musl/Windows release
        // builds. Post-quant handshake readiness is moot here — payloads are
        // E2E-encrypted under the room key anyway (see quic.rs::provider for
        // the full rationale).
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}
use futures::stream::{SplitSink, SplitStream};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, Notify, RwLock};
use tokio::time::{sleep_until, timeout, timeout_at, Instant};
use tokio_tungstenite::{tungstenite::Message, MaybeTlsStream, WebSocketStream};
use tracing::{debug, error, info, warn};

/// Overall backstop for collecting replies to a command.
const COMMAND_TIMEOUT: Duration = Duration::from_secs(60);
/// For broadcasts: once at least one reply has arrived, stop waiting after this
/// much idle time with no new reply (bounds latency if the agent count is stale).
const FLEET_IDLE_GAP: Duration = Duration::from_secs(3);
/// Max time `list_agents` waits for a fresh `AgentList` reply before falling
/// back to the cached list. Returns early the instant the reply arrives; this
/// is only the slow-relay backstop (replaces the old fixed 100ms sleep that
/// raced the round-trip and returned stale/empty lists on any slower relay).
const LIST_AGENTS_WAIT: Duration = Duration::from_secs(3);
/// Liveness probe budget. An agent can hold its relay WebSocket open while its
/// command loop is wedged — it then shows up in `list_agents` looking healthy but
/// answers nothing. A healthy peer replies to `GetInfo` in ~100ms, so this only
/// costs real time when a peer is actually dead. Used for the `list_agents`
/// health column and the transfer preflight, both of which must fail fast rather
/// than sit on `COMMAND_TIMEOUT`.
const PROBE_TIMEOUT: Duration = Duration::from_secs(5);
/// Controller reconnect backoff bounds (mirrors the agent-side connection loop).
/// Shared with the initial-join background retry (see `McpServer::
/// join_room_with_retry`): the first dial and every reconnect use ONE policy.
pub(crate) const RECONNECT_MIN: Duration = Duration::from_secs(1);
pub(crate) const RECONNECT_MAX: Duration = Duration::from_secs(60);

type WsStream = WebSocketStream<MaybeTlsStream<TcpStream>>;
type WsWrite = SplitSink<WsStream, Message>;
type WsRead = SplitStream<WsStream>;

/// Dial the relay and authenticate, returning the split halves + session id.
/// Returns `None` on any failure (the supervisor loop retries with backoff).
/// The token rides in the Authorization header when the URL has no
/// `?token=` (legacy URLs carry it in the query instead).
async fn redial(
    ws_url: &str,
    room: &str,
    token: &str,
    agent_info: Option<Box<AgentInfo>>,
) -> Option<(WsWrite, WsRead, String)> {
    let auth = ClientMessage::Auth {
        room: room.to_string(),
        token: token.to_string(),
        agent_info,
    };
    let auth_bytes = auth.to_proto_bytes().ok()?;
    let (ws, session_id) = dial_auth(ws_url, auth_bytes, token).await.ok()?;
    let (write, read) = ws.split();
    Some((write, read, session_id))
}

/// One reply from one agent for a request: Ok(result) or Err(error string).
type AgentReply = (String, Result<CommandResult, String>);

/// Map of in-flight request IDs to the collector receiving every agent's reply.
type PendingMap = Arc<RwLock<HashMap<String, mpsc::UnboundedSender<AgentReply>>>>;

/// Latest known status of autonomous tasks, populated by push events.
type EventMap = Arc<RwLock<HashMap<String, TaskStatus>>>;

/// A reminder cron to cancel automatically when its task completes.
#[derive(Clone)]
struct Watch {
    reminder_name: String,
    self_agent_id: String,
}

/// Map of watched task ids to their reminder cron (for auto-cancel on push).
type WatchMap = Arc<RwLock<HashMap<String, Watch>>>;

/// Per-agent outcome for a (possibly fleet-wide) command.
#[derive(Serialize)]
pub struct AgentOutcome {
    pub agent_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<CommandResult>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// A connection to a single room.
///
/// Holds the same [`HandlerShared`] context the WS and UDP inbound tasks run
/// on, so a transfer can be SOURCED in this process (`source_transfer`) with
/// the very maps, cipher and transport that the background tasks use.
#[derive(Clone)]
pub(crate) struct RoomConnection {
    shared: HandlerShared,
}

impl RoomConnection {
    /// Ask the room's connection to close (best effort: bounded channel,
    /// ignored if the loop is already gone).
    pub(crate) async fn close(&self) -> Result<()> {
        self.shared.tx.send(ClientMessage::Close).await?;
        Ok(())
    }
}

/// Pool of connections to relay servers.
///
/// Cheap to clone — a map of shared contexts, each a handful of `Arc`s. The MCP
/// server publishes it copy-on-write precisely so that no caller ever holds a
/// lock on it across a network round trip (see `relay_api::McpServer`): every
/// method here takes `&self` and may await for as long as the operation needs.
#[derive(Clone)]
pub struct ConnectionPool {
    rooms: HashMap<String, RoomConnection>,
}

impl ConnectionPool {
    pub fn new() -> Self {
        Self {
            rooms: HashMap::new(),
        }
    }

    /// Is a connection registered for `room`?
    pub fn contains_room(&self, room: &str) -> bool {
        self.rooms.contains_key(room)
    }

    /// Register a dialled connection. No duplicate check here: at most one
    /// connection per room is decided by the caller, under its own lock.
    pub(crate) fn insert_room(&mut self, room: &str, conn: RoomConnection) {
        self.rooms.insert(room.to_string(), conn);
    }

    /// Take a room's connection out; the caller closes it.
    pub(crate) fn remove_room(&mut self, room: &str) -> Option<RoomConnection> {
        self.rooms.remove(room)
    }

    /// Dial a room on the relay and start its background tasks, returning the
    /// connection. `key` optionally overrides the token-derived end-to-end
    /// encryption key (must match the agents' key).
    ///
    /// This performs network IO, so it runs as a free function with NO pool
    /// lock held: a dial takes seconds, and a caller retrying it may keep
    /// trying for minutes — a lock held across that froze everyone else who
    /// needed the pool.
    pub(crate) async fn dial(
        relay_url: &str,
        room: &str,
        token: &str,
        key: Option<&str>,
        // The node's own peer identity, advertised so this node is visible in the
        // room's `list_agents` (peer model).
        agent_info: Option<Box<AgentInfo>>,
        // Local executor state. When present, incoming commands from other peers
        // are executed here too — making this a full peer (executes + controls)
        // on a single connection, not a send-only controller.
        executor_state: Option<Arc<crate::state::AgentState>>,
    ) -> Result<(String, RoomConnection)> {
        ensure_crypto_provider();
        let cipher = Cipher::for_transport(token, key);
        warn_short_token(token);

        // Token-free URL: the room token travels in the Authorization header
        // (and the auth frame), keeping it out of URLs → proxy/access logs.
        let ws_base = format!("{}/ws/room/{}", relay_url.trim_end_matches('/'), room);
        info!("Connecting to {}", ws_base);

        // (ws, session_id, ws_url_for_redials):
        let ((write, read), session_id, ws_url) = {
            // Send auth — peer model: we join as a peer carrying our agent_info.
            let auth_msg = ClientMessage::Auth {
                room: room.to_string(),
                token: token.to_string(),
                agent_info: agent_info.clone(),
            };
            let auth_bytes = auth_msg.to_proto_bytes()?;
            match dial_auth(&ws_base, auth_bytes.clone(), token).await {
                Ok((ws, session_id)) => (ws.split(), session_id, ws_base.clone()),
                Err(DialErr::Auth(reason)) => {
                    // A legacy relay that only knows `?token=`: retry once with
                    // the query-string form and keep using it for redials.
                    warn!("relay rejected header auth ({}); retrying with legacy ?token= URL", reason);
                    let legacy_url = format!("{}?token={}", ws_base, token);
                    match dial_auth(&legacy_url, auth_bytes, token).await {
                        Ok((ws, session_id)) => (ws.split(), session_id, legacy_url),
                        Err(DialErr::Auth(reason)) => bail!("{}", reason),
                        Err(DialErr::Other(e)) => {
                            return Err(e.context("Failed to connect to relay"))
                        }
                    }
                }
                Err(DialErr::Other(e)) => return Err(e.context("Failed to connect to relay")),
            }
        };
        info!("Connected to room '{}' with session '{}'", room, session_id);

        // Create channels
        let (tx, mut rx) = mpsc::channel::<ClientMessage>(32);

        // Keepalive: the relay reaps a connection idle past its timeout (90s).
        // Unlike the run-agent, the controller had no proactive ping — so its WS
        // was reset every ~90s, dropping the MCP session and disrupting any
        // transfer that ran longer. Ping every 30s (survives reconnects: the tx
        // is stable, drained by whichever connection is live).
        {
            let ping_tx = tx.clone();
            tokio::spawn(async move {
                let mut ping = tokio::time::interval(std::time::Duration::from_secs(30));
                loop {
                    ping.tick().await;
                    if ping_tx.send(ClientMessage::Ping).await.is_err() {
                        break;
                    }
                }
            });
        }

        let agents = Arc::new(RwLock::new(Vec::new()));
        let pending: PendingMap = Arc::new(RwLock::new(HashMap::new()));
        let events: EventMap = Arc::new(RwLock::new(HashMap::new()));
        let events_notify = Arc::new(Notify::new());
        let agents_notify = Arc::new(Notify::new());
        let watched: WatchMap = Arc::new(RwLock::new(HashMap::new()));

        // Create UDP signaling channel
        let (udp_signal_tx, mut udp_signal_rx) = mpsc::channel::<SignalMessage>(32);
        // Inbound application data over UDP channels (peer_session, bytes) — replies
        // to our commands and commands addressed to us. Without draining this the
        // controller is send-only and UDP replies/commands are silently dropped.
        let (udp_inbound_tx, udp_inbound_rx) = mpsc::channel::<(String, Vec<u8>)>(64);
        let udp_transport = Arc::new(UdpTransport::new(cipher.clone(), udp_signal_tx, udp_inbound_tx));

        // Keep a copy of our identity to re-send on every reconnect.
        let agent_info_redial = agent_info.clone();

        // Set session ID on UDP transport
        udp_transport.set_session_id(session_id.clone()).await;
        info!("UDP transport initialized");

        // One handler context per connection, shared by the WS task, the UDP
        // inbound task and `source_transfer`. They must all see the same pending
        // map / cipher / transport / executor state — a transfer sourced here is
        // registered in THIS process's transfer store, which is what
        // `transfer_get` then polls.
        let shared = HandlerShared {
            agents,
            agents_notify,
            pending,
            cipher,
            events,
            events_notify,
            watched,
            tx: tx.clone(),
            udp_transport,
            executor_state,
        };

        // Drain inbound UDP frames: resolve replies to our commands and execute
        // commands addressed to us that arrived over a direct UDP channel,
        // replying back over the same channel. Without this the controller could
        // only SEND over UDP, so any reply (e.g. a FileRecv ack from a peer it is
        // streaming to) would be lost and the transfer would stall.
        {
            // Full handler context so the UDP inbound path can SOURCE transfers
            // (begin_send_file/begin_sync_dir), not just receive them. A command
            // that starts a transfer rides the direct UDP channel, so it lands
            // here — it must be sourceable here, exactly like the WS path.
            let shared_udp = shared.clone();
            let mut rx_in = udp_inbound_rx;
            tokio::spawn(async move {
                // One task per frame (mirrors the agent side): a slow frame —
                // a FileData disk write, a long-running command — must not
                // stall the drain of every other frame behind it, which is
                // what made the controller-as-destination look wedged during
                // an inbound transfer.
                while let Some((peer_session, data)) = rx_in.recv().await {
                    let shared = shared_udp.clone();
                    tokio::spawn(async move {
                        handle_controller_udp_inbound(&peer_session, &data, &shared).await;
                    });
                }
            });
        }

        // Spawn message handler
        let ws_url_task = ws_url.clone();
        let room_task = room.to_string();
        let token_task = token.to_string();
        let udp_for_session = shared.udp_transport.clone();
        let shared_ws = shared.clone();
        tokio::spawn(async move {
            let shared = shared_ws;

            // The first connection is handed in; thereafter the supervisor loop
            // re-dials with exponential backoff so the controller survives relay
            // restarts (like the agent-side connection::run). The mpsc channels
            // and shared maps persist across reconnects, so send_command keeps
            // working (messages queue while offline, flush on reconnect).
            let mut current = Some((write, read));
            let mut backoff = RECONNECT_MIN;
            loop {
                let (mut write, mut read) = match current.take() {
                    Some(c) => c,
                    None => {
                        tokio::time::sleep(backoff).await;
                        backoff = (backoff * 2).min(RECONNECT_MAX);
                        match redial(
                            &ws_url_task,
                            &room_task,
                            &token_task,
                            agent_info_redial.clone(),
                        )
                        .await
                        {
                            Some((w, r, session)) => {
                                info!("Controller reconnected to room '{}'", room_task);
                                udp_for_session.set_session_id(session).await;
                                let _ = shared.tx.send(ClientMessage::ListAgents).await;
                                backoff = RECONNECT_MIN;
                                (w, r)
                            }
                            None => {
                                warn!("Controller reconnect to '{}' failed; retrying", room_task);
                                continue;
                            }
                        }
                    }
                };

                // Run until the link drops, then fall through to reconnect.
                loop {
                    tokio::select! {
                        msg = read.next() => {
                            match msg {
                                Some(Ok(Message::Binary(bytes))) => {
                                    if let Err(e) = handle_message(&bytes, &shared).await {
                                        error!("Error handling message: {}", e);
                                    }
                                }
                                Some(Ok(Message::Ping(data))) => {
                                    let _ = write.send(Message::Pong(data)).await;
                                }
                                Some(Ok(Message::Close(_))) | None => {
                                    info!("Controller connection closed");
                                    break;
                                }
                                Some(Err(e)) => {
                                    error!("WebSocket error: {}", e);
                                    break;
                                }
                                _ => {}
                            }
                        }
                        msg = rx.recv() => {
                            if let Some(msg) = msg {
                                if let Ok(bytes) = msg.to_proto_bytes() {
                                    if let Err(e) = write.send(Message::Binary(bytes)).await {
                                        error!("Failed to send message: {}", e);
                                        break;
                                    }
                                }
                            }
                        }
                        signal = udp_signal_rx.recv() => {
                            if let Some(signal) = signal {
                                let msg = match signal {
                                    SignalMessage::Offer(offer) => ClientMessage::UdpOffer(offer),
                                    SignalMessage::Answer(answer) => ClientMessage::UdpAnswer(answer),
                                    SignalMessage::Result(result) => ClientMessage::UdpResult(result),
                                };
                                if let Ok(bytes) = msg.to_proto_bytes() {
                                    if let Err(e) = write.send(Message::Binary(bytes)).await {
                                        error!("Failed to send UDP signal: {}", e);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        });

        // Request initial agent list
        tx.send(ClientMessage::ListAgents).await?;

        Ok((
            format!("Connected to room '{}' as session '{}'", room, session_id),
            RoomConnection { shared },
        ))
    }


    /// List agents in a room
    pub async fn list_agents(&self, room: &str) -> Result<Vec<AgentInfo>> {
        let conn = self.rooms.get(room).ok_or_else(|| {
            anyhow::anyhow!("Not connected to room '{}'", room)
        })?;

        // Register interest in the next fresh `AgentList` BEFORE sending the
        // request, so a fast relay reply can't fire the notify before we start
        // waiting (lost-wakeup race). `enable()` arms the waiter without awaiting.
        let notified = conn.shared.agents_notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();

        // Request a fresh list.
        conn.shared.tx.send(ClientMessage::ListAgents).await?;

        // Return as soon as the response lands; fall back to the cached list if
        // the relay is slow past the deadline. The old fixed 100ms sleep raced
        // the round-trip: any relay slower than 100ms (public relay/jitter)
        // returned a stale-or-empty list, which then broke dest_id lookups in
        // sync_dir/send_file. Waiting on the actual reply removes that race.
        let _ = timeout(LIST_AGENTS_WAIT, notified).await;

        let agents = conn.shared.agents.read().await;
        Ok(agents.clone())
    }

    /// Probe each agent for liveness, concurrently, and report which ones
    /// actually answered.
    ///
    /// Relay presence is not health: an agent whose command loop is wedged holds
    /// its WebSocket open and keeps appearing in the roster as connected and
    /// `accepts_commands: true`, so every subsequent exec/sync against it hangs
    /// until some longer timeout fires. A `GetInfo` round trip is the cheapest
    /// thing that distinguishes the two. Healthy peers answer in ~100ms, so this
    /// only costs [`PROBE_TIMEOUT`] when a host is genuinely dead.
    pub async fn probe_liveness(&self, room: &str, ids: &[String]) -> HashMap<String, bool> {
        let Some(conn) = self.rooms.get(room) else {
            return HashMap::new();
        };
        let probes = ids.iter().map(|id| {
            let shared = conn.shared.clone();
            async move {
                let alive =
                    send_peer_command(&shared, id, Command::GetInfo, PROBE_TIMEOUT).await.is_ok();
                (id.clone(), alive)
            }
        });
        futures::future::join_all(probes).await.into_iter().collect()
    }

    /// SOURCE a transfer (`SendFileTo` / `SyncDirTo`) from THIS process, using
    /// this room connection's peer-send primitives.
    ///
    /// This must never round-trip through the relay to our own agent id: several
    /// processes on one machine share that id (one per MCP client — `list_agents`
    /// reports them as `connections: N`), and `Target::Agent` picks exactly one
    /// of them by capability score. The transfer would then start in a *different*
    /// process, registered in that process's `TransferStore`, so the returned id
    /// was unknown to the caller and `transfer_get` answered "no such transfer"
    /// while the sync ran — or silently failed — out of reach. Sourcing in-process
    /// keeps the id and the transfer in the same store.
    pub async fn source_transfer(&self, room: &str, command: Command) -> Result<CommandResult> {
        let conn = self
            .rooms
            .get(room)
            .ok_or_else(|| anyhow::anyhow!("Not connected to room '{}'", room))?;
        let shared = &conn.shared;
        let state = shared.executor_state.as_ref().ok_or_else(|| {
            anyhow::anyhow!(
                "This node runs with --no-agent (no executor), so it cannot source a transfer. \
                 Set agent_id to a host that can."
            )
        })?;

        let id = match command {
            Command::SendFileTo { src_path, dest_id, dest_path } => {
                begin_send_file(shared, state, src_path, dest_id, dest_path).await?
            }
            Command::SyncDirTo { src_path, dest_id, dest_path, delete, checksum, dry_run, exclude } => {
                begin_sync_dir(
                    shared, state, src_path, dest_id, dest_path, delete, checksum, dry_run, exclude,
                )
                .await?
            }
            other => bail!("not a transfer command: {:?}", other),
        };
        Ok(CommandResult::TransferQueued { id })
    }

    /// Send a command to agent(s) and return only the successful results.
    /// Now correctly aggregates across a broadcast (every matching agent), not
    /// just the first responder. Used by the single-result helpers.
    pub async fn send_command(
        &self,
        room: &str,
        target: Target,
        payload: Command,
    ) -> Result<Vec<(String, CommandResult)>> {
        let (successes, errors) = self.dispatch(room, target, payload).await?;
        if successes.is_empty() {
            if let Some((_, e)) = errors.into_iter().next() {
                bail!("{}", e);
            }
            bail!("Command timeout");
        }
        Ok(successes)
    }

    /// Send a command to agent(s) and return a per-agent outcome (success OR
    /// error for each), so one failing host doesn't sink the whole batch.
    pub async fn send_command_fleet(
        &self,
        room: &str,
        target: Target,
        payload: Command,
    ) -> Result<Vec<AgentOutcome>> {
        let (successes, errors) = self.dispatch(room, target, payload).await?;
        let mut out: Vec<AgentOutcome> = successes
            .into_iter()
            .map(|(agent_id, result)| AgentOutcome {
                agent_id,
                result: Some(result),
                error: None,
            })
            .collect();
        out.extend(errors.into_iter().map(|(agent_id, error)| AgentOutcome {
            agent_id,
            result: None,
            error: Some(error),
        }));
        Ok(out)
    }

    /// Encrypt, broadcast, and collect replies from every targeted agent.
    async fn dispatch(
        &self,
        room: &str,
        target: Target,
        payload: Command,
    ) -> Result<(Vec<(String, CommandResult)>, Vec<(String, String)>)> {
        let conn = self
            .rooms
            .get(room)
            .ok_or_else(|| anyhow::anyhow!("Not connected to room '{}'", room))?;

        let request_id = uuid::Uuid::new_v4().to_string();

        // Encrypt the command into an opaque envelope before it touches the relay.
        let envelope = payload
            .encrypt(&conn.shared.cipher)
            .map_err(|e| anyhow::anyhow!("failed to encrypt command: {}", e))?;

        // How many replies do we expect? Filter the cached agent list with the
        // same rules the relay's resolveTarget uses. This is a hint for early
        // return only — correctness is guaranteed by the deadline backstop.
        let expected = {
            let agents = conn.shared.agents.read().await;
            match &target {
                Target::Agent { id } => agents.iter().filter(|a| &a.id == id).count(),
                Target::All => agents.len(),
                Target::Tagged { tags } => agents
                    .iter()
                    .filter(|a| a.tags.iter().any(|t| tags.contains(t)))
                    .count(),
                Target::Platform { family } => agents
                    .iter()
                    .filter(|a| {
                        family.eq_ignore_ascii_case(&a.platform.family)
                            || family.eq_ignore_ascii_case(&a.os)
                    })
                    .count(),
            }
        };
        let single = matches!(target, Target::Agent { .. });

        // For a single-agent command, prefer the direct UDP channel (bulk data
        // like a MapTask partition then bypasses the relay). The agent replies
        // over WS, correlated by request_id, so the collector below is unchanged.
        let udp_session = {
            let agents = conn.shared.agents.read().await;
            udp_session_for(&agents, &target)
        };

        // Register the collector BEFORE sending so no reply can race ahead of it.
        let (reply_tx, reply_rx) = mpsc::unbounded_channel::<AgentReply>();
        {
            let mut pending = conn.shared.pending.write().await;
            pending.insert(request_id.clone(), reply_tx);
        }

        let mut sent_via_udp = false;
        if let Some(session) = &udp_session {
            if conn.shared.udp_transport.has_udp_channel(session).await {
                let frame = UdpFrame::Command {
                    request_id: request_id.clone(),
                    // Agent replies over WS (correlated by request_id), so the
                    // origin session is not needed for the reply path.
                    from_session: String::new(),
                    payload: envelope.clone(),
                };
                if let Ok(true) = conn.shared.udp_transport.send_via_udp(session, &frame.to_bytes()).await {
                    sent_via_udp = true;
                    debug!("Sent command {} via UDP to {}", request_id, session);
                }
            }
        }

        // WS path (fallback when no UDP channel, or the broadcast/tagged cases).
        if !sent_via_udp {
            // The relay caps a WS frame at ~1 MiB; a too-large command (e.g.
            // write_file of a multi-MB file, MapTask data) sent here would be
            // silently dropped. Fail loudly — the only uncapped path is the
            // direct UDP channel, which wasn't available for this send.
            if crate::connection::relay_payload_too_large(envelope.len()) {
                conn.shared.pending.write().await.remove(&request_id);
                bail!(
                    "command too large for relay ({} bytes); no direct UDP channel \
                     was available — use a smaller payload or write in chunks",
                    envelope.len()
                );
            }
            info!("Sending command {} to target via WS (envelope {} bytes)", request_id, envelope.len());
            if let Err(e) = conn
                .shared
                .tx
                .send(ClientMessage::Command {
                    request_id: request_id.clone(),
                    target,
                    payload: envelope,
                })
                .await
            {
                conn.shared.pending.write().await.remove(&request_id);
                return Err(e.into());
            }
        }

        info!("Waiting for replies to command {}, expected={}", request_id, expected);
        let collected = collect_replies(reply_rx, expected, single, COMMAND_TIMEOUT).await;
        info!("Collected {} successes, {} errors for command {}", collected.0.len(), collected.1.len(), request_id);

        // Single cleanup covering every exit path; late replies are then dropped.
        conn.shared.pending.write().await.remove(&request_id);

        Ok(collected)
    }

    /// Register a reminder cron to auto-cancel when `task_id` completes.
    pub async fn register_watch(
        &self,
        room: &str,
        task_id: &str,
        reminder_name: &str,
        self_agent_id: &str,
    ) -> Result<()> {
        let conn = self
            .rooms
            .get(room)
            .ok_or_else(|| anyhow::anyhow!("Not connected to room '{}'", room))?;
        conn.shared.watched.write().await.insert(
            task_id.to_string(),
            Watch {
                reminder_name: reminder_name.to_string(),
                self_agent_id: self_agent_id.to_string(),
            },
        );
        Ok(())
    }

    /// Block until an autonomous task completes (via push event) or `timeout_ms`
    /// elapses, then fetch and return its full state over the encrypted path.
    pub async fn task_wait(
        &self,
        room: &str,
        agent_id: &str,
        task_id: &str,
        timeout_ms: u64,
    ) -> Result<AutonomousTask> {
        let (events, notify) = {
            let conn = self
                .rooms
                .get(room)
                .ok_or_else(|| anyhow::anyhow!("Not connected to room '{}'", room))?;
            (conn.shared.events.clone(), conn.shared.events_notify.clone())
        };

        let deadline = Instant::now() + Duration::from_millis(timeout_ms);
        loop {
            // Arm the waiter BEFORE checking, so an event between the check and
            // the await is not missed.
            let notified = notify.notified();
            if let Some(status) = events.read().await.get(task_id).copied() {
                if matches!(status, TaskStatus::Done | TaskStatus::Failed) {
                    break;
                }
            }
            tokio::select! {
                _ = notified => {}
                _ = sleep_until(deadline) => break,
            }
        }

        // Fetch the full task (status + result) over the encrypted command path.
        let results = self
            .send_command(
                room,
                Target::Agent {
                    id: agent_id.to_string(),
                },
                Command::TaskGet {
                    id: task_id.to_string(),
                },
            )
            .await?;
        match results.into_iter().next() {
            Some((_, CommandResult::Task { task })) => Ok(task),
            _ => Err(anyhow::anyhow!("unexpected task_wait result")),
        }
    }
}

/// The peer session to try a direct UDP send for, if any. Only single-agent
/// targets are eligible (broadcast/tagged/platform commands go over the WS
/// fan-out); the agent must have a relay-assigned `session_id`.
fn udp_session_for(agents: &[AgentInfo], target: &Target) -> Option<String> {
    match target {
        Target::Agent { id } => agents
            .iter()
            .find(|a| &a.id == id)
            .and_then(|a| a.session_id.clone()),
        _ => None,
    }
}

/// Drain agent replies for one request, returning (successes, errors).
///
/// Returns as soon as all `expected` replies arrive (or the first, for a
/// single-agent target). After at least one reply, a broadcast also stops on an
/// idle gap; an overall deadline backstops everything.
async fn collect_replies(
    mut rx: mpsc::UnboundedReceiver<AgentReply>,
    expected: usize,
    single: bool,
    budget: Duration,
) -> (Vec<(String, CommandResult)>, Vec<(String, String)>) {
    let mut successes: Vec<(String, CommandResult)> = Vec::new();
    let mut errors: Vec<(String, String)> = Vec::new();
    let deadline = Instant::now() + budget;

    loop {
        let total = successes.len() + errors.len();
        if single && total >= 1 {
            break;
        }
        if !single && expected > 0 && total >= expected {
            break;
        }

        // Once we have any reply on a broadcast, cap further waiting on an idle gap.
        let next_deadline = if total > 0 && !single {
            (Instant::now() + FLEET_IDLE_GAP).min(deadline)
        } else {
            deadline
        };

        match timeout_at(next_deadline, rx.recv()).await {
            Ok(Some((agent_id, Ok(result)))) => successes.push((agent_id, result)),
            Ok(Some((agent_id, Err(e)))) => errors.push((agent_id, e)),
            Ok(None) => break, // all senders dropped
            Err(_) => break,   // deadline / idle gap elapsed
        }
    }

    (successes, errors)
}

/// Wrap a command result into an encrypted `CommandResult` reply (or an error
/// reply if encryption fails). Shared by the incoming-command handler.
fn encrypt_result(cipher: &Cipher, request_id: String, result: CommandResult) -> ClientMessage {
    match result.encrypt(cipher) {
        // Same relay-frame guard as the run-mode agent: an oversized result
        // becomes a clear error instead of being silently dropped by the relay.
        Ok(envelope) => crate::connection::relay_safe_result(request_id, envelope),
        Err(e) => ClientMessage::CommandError {
            request_id,
            error: format!("result encryption failed: {e}"),
        },
    }
}

/// Send a single-target command to a peer from within a connection handler and
/// await its reply. Mirrors `ConnectionPool::dispatch` (UDP-preferred with a WS
/// fallback, correlated by request_id) but works off `HandlerShared` — used by
/// the host↔host transfer sender to push each file slice to the destination.
/// Push one file slice to the destination and await its ack. Raw encrypted
/// bytes in a `UdpFrame::FileData` over a direct UDP channel (no base64);
/// otherwise base64 in a `FileRecv` command over the relay.
#[allow(clippy::too_many_arguments)]
async fn send_file_slice(
    shared: &HandlerShared,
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
    let (reply_tx, reply_rx) = mpsc::unbounded_channel::<AgentReply>();
    shared
        .pending
        .write()
        .await
        .insert(request_id.clone(), reply_tx);

    let mut via_udp = false;
    if let Some(sess) = dest_session {
        if shared.udp_transport.has_udp_channel(sess).await {
            match shared.cipher.encrypt_bytes(&raw) {
                Ok(data) => {
                    let frame = UdpFrame::FileData {
                        request_id: request_id.clone(),
                        transfer_id: transfer_id.to_string(),
                        dest_path: dest_path.to_string(),
                        offset,
                        eof,
                        sha256: sha256.clone(),
                        data,
                    };
                    if let Ok(true) = shared
                        .udp_transport
                        .send_via_udp(sess, &frame.to_bytes())
                        .await
                    {
                        via_udp = true;
                    }
                }
                Err(e) => {
                    shared.pending.write().await.remove(&request_id);
                    bail!("encrypt slice: {e}");
                }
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
            .encrypt(&shared.cipher)
            .map_err(|e| anyhow::anyhow!("encrypt command: {e}"))?;
        if let Err(e) = shared
            .tx
            .send(ClientMessage::Command {
                request_id: request_id.clone(),
                target: Target::Agent { id: dest_id.to_string() },
                payload: envelope,
            })
            .await
        {
            shared.pending.write().await.remove(&request_id);
            return Err(e.into());
        }
    }

    let (mut ok, mut err) = collect_replies(reply_rx, 1, true, COMMAND_TIMEOUT).await;
    shared.pending.write().await.remove(&request_id);
    if ok.drain(..).next().is_some() {
        return Ok(());
    }
    if let Some((_, e)) = err.drain(..).next() {
        bail!("{e}");
    }
    bail!("transfer slice timed out")
}

/// Start a host↔host file transfer: register progress, best-effort open a direct
/// UDP channel to the destination, and spawn the streaming task. Returns the
/// transfer id immediately (progress is polled with `TransferGet`).
/// Validate the destination BEFORE a transfer id is minted: it must be in the
/// roster, actually answering, and in a mode that allows writes. Returns its
/// session id (for the direct-UDP fast path) on success.
///
/// The liveness probe is the point. An agent whose command loop is wedged keeps
/// its relay WebSocket open, so the roster still reports it connected and
/// `accepts_commands: true`. The old path trusted that, minted a transfer, and
/// left it sitting in `Queued` for a full `COMMAND_TIMEOUT` before the manifest
/// request gave up with a bare "peer command timed out" — which reads, to anyone
/// not polling for a solid minute, as a sync that succeeded instantly. Probing
/// with `GetInfo` on a short budget turns that into a synchronous, named error.
///
/// `GetInfo` gives the authoritative mode (the roster cache can lag a remote
/// `set_mode`); the session id for the direct-UDP fast path comes from the
/// roster, where the relay assigned it — agents report `session_id: None` in
/// GetInfo because they never learn their relay session.
async fn preflight_dest(
    shared: &HandlerShared,
    dest_id: &str,
    op: &str,
) -> Result<Option<String>> {
    if !shared.agents.read().await.iter().any(|a| a.id == dest_id) {
        bail!(
            "Destination agent '{}' not found. Use list_agents to see available agents.",
            dest_id
        );
    }

    let info = match send_peer_command(shared, dest_id, Command::GetInfo, PROBE_TIMEOUT).await {
        Ok(CommandResult::Info { info }) => info,
        Ok(other) => bail!("destination probe returned an unexpected reply: {:?}", other),
        Err(e) => bail!(
            "Destination agent '{}' is connected to the relay but not responding \
             (no reply to a liveness probe within {}s: {e}). Its command loop is likely \
             wedged — restart the agent on that host, then retry {}.",
            dest_id,
            PROBE_TIMEOUT.as_secs(),
            op
        ),
    };

    if !info.mode.allows_write() {
        bail!(
            "Destination agent '{}' is in {:?} mode which does not allow writes. \
             Call set_mode with agent_id='{}' and mode='edit' first, then retry {}.",
            dest_id,
            info.mode,
            dest_id,
            op
        );
    }

    // The session to dial the direct channel with comes from the ROSTER, not
    // from the GetInfo reply: the relay assigns session ids and agents never
    // learn theirs, so `info.session_id` is always None (see the executor's
    // GetInfo and `build_agent_info`). Trusting it made EVERY controller-sourced
    // transfer silently fall back to the slow relay path while the healthy
    // direct channel sat idle — measured ~1 MB/s through the relay vs a direct
    // QUIC channel that was up the whole time, with liveness probes starved
    // behind the base64 slice flood on the same relay connection ("NOT
    // RESPONDING" during transfers). Re-read AFTER the probe so a session that
    // changed while we waited is picked up.
    let roster = shared
        .agents
        .read()
        .await
        .iter()
        .find(|a| a.id == dest_id)
        .and_then(|a| a.session_id.clone());
    Ok(merge_dest_session(roster, info.session_id))
}

async fn begin_send_file(
    shared: &HandlerShared,
    state: &Arc<crate::state::AgentState>,
    src_path: String,
    dest_id: String,
    dest_path: String,
) -> Result<String> {
    let sec = state.config.security.clone();

    // Size up-front (instant) — also validates the source is readable & allowed.
    let size = {
        let (sp, sec2) = (src_path.clone(), sec.clone());
        tokio::task::spawn_blocking(move || crate::files::stat(&sp, &sec2))
            .await
            .map_err(|e| anyhow::anyhow!("stat failed: {e}"))??
            .size
    };

    let dest_session = preflight_dest(shared, &dest_id, "send_file").await?;

    let transfer_id = uuid::Uuid::new_v4().to_string();
    let store = state.transfers();
    store.start(&transfer_id, size);
    // Observability: which transport this transfer actually rides. Refreshed
    // inside the task once a freshly-offered channel has punched.
    let via = match dest_session.as_deref() {
        Some(s) => shared.udp_transport.channel_via(s).await.unwrap_or(TransferVia::Relay),
        None => TransferVia::Relay,
    };
    store.set_via(&transfer_id, via);

    // Best-effort: open a direct UDP channel before streaming so chunks take the
    // fast path. Failure is fine — send_peer_command falls back to the relay.
    if let Some(session) = &dest_session {
        if !shared.udp_transport.has_udp_channel(session).await {
            let _ = shared.udp_transport.offer_channel(session.clone()).await;
        }
    }

    let shared = shared.clone();
    let tid = transfer_id.clone();
    let chunk = state.config.security.transfer_chunk_size;
    let punched = dest_session.is_some();
    let dest_session_task = dest_session.clone();
    tokio::spawn(async move {
        // Give a freshly-offered channel a moment to hole-punch before the first
        // chunk decides UDP-vs-WS.
        if punched {
            tokio::time::sleep(Duration::from_millis(1500)).await;
        }
        // Lift the relay size cap when a direct UDP channel to the dest is up:
        // the transfer goes peer-to-peer and never loads the relay. Without one
        // it streams over the relay, where `max_transfer_size` still applies.
        let mut sec = sec.clone();
        if let Some(session) = &dest_session_task {
            if shared.udp_transport.has_udp_channel(session).await {
                sec.max_transfer_size = 0;
                store.set_via(
                    &tid,
                    shared.udp_transport.channel_via(session).await.unwrap_or(TransferVia::Relay),
                );
            }
        }
        // Each slice is pushed to the destination as raw bytes over a direct UDP
        // channel (no base64), or base64'd into a FileRecv command over the relay.
        let send = |offset: u64, raw: Vec<u8>, eof: bool, sha: Option<String>| {
            let shared = shared.clone();
            let dest_id = dest_id.clone();
            let dest_session = dest_session_task.clone();
            let dest_path = dest_path.clone();
            let tid = tid.clone();
            async move {
                send_file_slice(
                    &shared,
                    &dest_id,
                    dest_session.as_deref(),
                    &tid,
                    &dest_path,
                    offset,
                    raw,
                    eof,
                    sha,
                )
                .await
            }
        };
        let result = crate::transfer::stream_file(&store, &src_path, &tid, &sec, chunk, size, send).await;
        match result {
            Ok(()) => store.done(&tid),
            Err(e) => store.fail(&tid, e.to_string()),
        }
    });

    Ok(transfer_id)
}

/// Send one command to a single peer and await its single reply. Used by the
/// folder-sync source for its small control messages (the manifest query and
/// the delete batch) and by the liveness preflight; the file bytes themselves
/// take the fast path via [`send_file_slice`].
/// Prefers the direct UDP channel (like `dispatch`), so control traffic —
/// liveness probes especially — keeps working even while the relay WS is
/// congested by a transfer that fell back to it (the "NOT RESPONDING during a
/// transfer" failure mode). Replies resolve the pending map over either path.
/// `budget` bounds the wait for the reply. Control messages that do real work
/// (manifest walk, delete batch) get the full [`COMMAND_TIMEOUT`]; liveness
/// probes pass [`PROBE_TIMEOUT`] so a wedged peer fails fast instead of parking
/// the caller for a minute.
async fn send_peer_command(
    shared: &HandlerShared,
    dest_id: &str,
    cmd: Command,
    budget: Duration,
) -> Result<CommandResult> {
    let request_id = uuid::Uuid::new_v4().to_string();
    let (reply_tx, reply_rx) = mpsc::unbounded_channel::<AgentReply>();
    shared.pending.write().await.insert(request_id.clone(), reply_tx);

    let envelope = cmd
        .encrypt(&shared.cipher)
        .map_err(|e| anyhow::anyhow!("encrypt command: {e}"))?;

    let mut sent_via_udp = false;
    let udp_session = {
        let agents = shared.agents.read().await;
        agents
            .iter()
            .find(|a| a.id == dest_id)
            .and_then(|a| a.session_id.clone())
    };
    if let Some(session) = &udp_session {
        if shared.udp_transport.has_udp_channel(session).await {
            let frame = UdpFrame::Command {
                request_id: request_id.clone(),
                from_session: String::new(),
                payload: envelope.clone(),
            };
            if let Ok(true) = shared.udp_transport.send_via_udp(session, &frame.to_bytes()).await {
                sent_via_udp = true;
                debug!("Sent control command {} via UDP to {}", request_id, session);
            }
        }
    }
    if !sent_via_udp {
        // The relay caps a WS frame at ~1 MiB — fail loudly instead of the
        // relay silently dropping it (same guard as `dispatch`).
        if crate::connection::relay_payload_too_large(envelope.len()) {
            shared.pending.write().await.remove(&request_id);
            bail!(
                "command too large for relay ({} bytes); no direct UDP channel \
                 was available — use a smaller payload",
                envelope.len()
            );
        }
        if let Err(e) = shared
            .tx
            .send(ClientMessage::Command {
                request_id: request_id.clone(),
                target: Target::Agent { id: dest_id.to_string() },
                payload: envelope,
            })
            .await
        {
            shared.pending.write().await.remove(&request_id);
            return Err(e.into());
        }
    }

    let (mut ok, mut err) = collect_replies(reply_rx, 1, true, budget).await;
    shared.pending.write().await.remove(&request_id);
    if let Some((_, result)) = ok.drain(..).next() {
        return Ok(result);
    }
    if let Some((_, e)) = err.drain(..).next() {
        bail!("{e}");
    }
    bail!("peer command timed out")
}

/// Join a *local* root with a manifest-relative path (which uses `/`), using the
/// running host's native separator. Only correct for paths opened on THIS host
/// (e.g. the sync source's own files) — for a path that will be interpreted on
/// the remote destination, use [`join_remote`].
fn join_dest(base: &str, rel: &str) -> String {
    std::path::Path::new(base).join(rel).to_string_lossy().into_owned()
}

/// Join a *remote* destination root with a manifest-relative path (which uses
/// `/`), always with `/` — never `std::path::Path::join`. The sync orchestrator
/// runs on the SOURCE, so `Path::join` would stamp the source platform's
/// separator into a path that is interpreted on the DESTINATION: a Windows
/// source would emit `dest\sub\file`, which a Unix destination then creates as a
/// single flat filename with literal backslashes (the transfer still reports
/// success — byte/file counts match — so the corruption is silent). Forward
/// slashes are accepted by both Windows and Unix, so a `/`-join is correct
/// regardless of either host's OS.
fn join_remote(base: &str, rel: &str) -> String {
    format!("{}/{}", base.trim_end_matches(['/', '\\']), rel)
}

/// Start a host→host folder sync: walk the source tree, then spawn a task that
/// diffs it against the destination and streams only the changed files (reusing
/// the per-file transfer engine on one shared UDP channel). Returns the transfer
/// id immediately; progress is polled with `TransferGet`. Mirrors
/// [`begin_send_file`].
#[allow(clippy::too_many_arguments)]
async fn begin_sync_dir(
    shared: &HandlerShared,
    state: &Arc<crate::state::AgentState>,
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
    // dir, not allowed) surface synchronously to the caller. Excluded files/dirs
    // are pruned here, so they're never offered to the destination.
    let src_manifest = {
        let (sp, sec2, ex) = (src_path.clone(), sec.clone(), exclude.clone());
        tokio::task::spawn_blocking(move || crate::files::walk_dir(&sp, checksum, &ex, &sec2))
            .await
            .map_err(|e| anyhow::anyhow!("walk failed: {e}"))??
    };

    let dest_session = preflight_dest(shared, &dest_id, "sync_dir").await?;

    let transfer_id = uuid::Uuid::new_v4().to_string();
    let store = state.transfers();
    store.start(&transfer_id, 0);
    // Observability: refreshed inside `run_sync` once the channel state is
    // re-checked after the punch wait.
    let via = match dest_session.as_deref() {
        Some(s) => shared.udp_transport.channel_via(s).await.unwrap_or(TransferVia::Relay),
        None => TransferVia::Relay,
    };
    store.set_via(&transfer_id, via);

    // Best-effort: open a direct UDP channel before streaming so files take the
    // fast path. Failure is fine — slices fall back to the relay.
    if let Some(session) = &dest_session {
        if !shared.udp_transport.has_udp_channel(session).await {
            let _ = shared.udp_transport.offer_channel(session.clone()).await;
        }
    }

    let shared = shared.clone();
    let tid = transfer_id.clone();
    tokio::spawn(async move {
        // Give a freshly-offered channel a moment to hole-punch.
        if dest_session.is_some() {
            tokio::time::sleep(Duration::from_millis(1500)).await;
        }
        let result = run_sync(
            &shared, &store, &tid, src_path, src_manifest, &dest_id, dest_session, dest_path,
            delete, checksum, dry_run, exclude, sec,
        )
        .await;
        match result {
            Ok(()) => store.done(&tid),
            Err(e) => store.fail(&tid, e.to_string()),
        }
    });

    Ok(transfer_id)
}

/// The folder-sync body: query the destination manifest, diff, then stream the
/// changed files and (optionally) delete the extras. Each file reuses
/// [`crate::transfer::stream_file`] with a throwaway per-file id, so its internal
/// byte progress doesn't disturb the folder-level status — we bump that with
/// `file_done` after each file completes.
#[allow(clippy::too_many_arguments)]
async fn run_sync(
    shared: &HandlerShared,
    store: &crate::transfer::TransferStore,
    transfer_id: &str,
    src_path: String,
    src_manifest: Vec<ManifestEntry>,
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
        shared,
        dest_id,
        Command::DirManifest { path: dest_path.clone(), with_hash: checksum, exclude },
        COMMAND_TIMEOUT,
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
        if shared.udp_transport.has_udp_channel(session).await {
            sec.max_transfer_size = 0;
            store.set_via(
                transfer_id,
                shared.udp_transport.channel_via(session).await.unwrap_or(TransferVia::Relay),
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
        let (shared, dest_id, dest_session) =
            (shared.clone(), dest_id.to_string(), dest_session.clone());
        let tid = uuid::Uuid::new_v4().to_string(); // throwaway: the receiver ignores it
        let dest_file = f.dest.clone();
        async move {
            send_file_slice(
                &shared, &dest_id, dest_session.as_deref(), &tid, &dest_file, offset, raw, eof,
                sha,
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
        send_peer_command(shared, dest_id, Command::DeletePaths { paths }, COMMAND_TIMEOUT).await?;
    }

    Ok(())
}

/// Process one inbound UDP frame received by the controller over a direct
/// channel: resolve a reply to a command we sent (Result/Error → pending), or
/// execute a command addressed to us (Command) and reply back over the same
/// channel. This makes the controller's UDP transport bidirectional — required
/// because commands AND file chunks ride UDP, and their replies must return.
async fn handle_controller_udp_inbound(
    peer_session: &str,
    data: &[u8],
    shared: &HandlerShared,
) {
    let pending = &shared.pending;
    let cipher = &shared.cipher;
    let agents = &shared.agents;
    let udp = &shared.udp_transport;
    let executor = &shared.executor_state;
    let Some(frame) = UdpFrame::from_bytes(data) else {
        return;
    };
    // The replying peer's agent id (for the collector tuple); fall back to its
    // session id if it isn't in our roster yet.
    async fn agent_id_of(agents: &Arc<RwLock<Vec<AgentInfo>>>, session: &str) -> String {
        agents
            .read()
            .await
            .iter()
            .find(|a| a.session_id.as_deref() == Some(session))
            .map(|a| a.id.clone())
            .unwrap_or_else(|| session.to_string())
    }
    match frame {
        UdpFrame::Result { request_id, result } => {
            let reply = CommandResult::decrypt(&result, cipher).map_err(|e| e.to_string());
            let aid = agent_id_of(agents, peer_session).await;
            if let Some(s) = pending.read().await.get(&request_id) {
                let _ = s.send((aid, reply));
            }
        }
        UdpFrame::Error { request_id, error } => {
            let aid = agent_id_of(agents, peer_session).await;
            if let Some(s) = pending.read().await.get(&request_id) {
                let _ = s.send((aid, Err(error)));
            }
        }
        // Binary bulk file slice addressed to us (we're the destination). Decrypt
        // raw bytes, write at offset, ack over the same channel.
        UdpFrame::FileData { request_id, transfer_id: _, dest_path, offset, eof, sha256, data } => {
            let Some(state) = executor else {
                return;
            };
            let error = match cipher.decrypt_bytes(&data) {
                Ok(raw) => crate::executor::recv_file_chunk_raw(
                    state, &dest_path, offset, raw, eof, sha256.as_deref(), true,
                )
                .await
                .err()
                .map(|e| e.to_string()),
                Err(e) => Some(format!("decrypt slice: {e}")),
            };
            let frame = UdpFrame::FileAck { request_id, error };
            let _ = udp.send_via_udp(peer_session, &frame.to_bytes()).await;
        }
        // Ack for a slice WE sourced — resolve the waiting send_file_slice.
        UdpFrame::FileAck { request_id, error } => {
            let aid = agent_id_of(agents, peer_session).await;
            if let Some(s) = pending.read().await.get(&request_id) {
                let _ = s.send((
                    aid,
                    match error {
                        Some(e) => Err(e),
                        None => Ok(CommandResult::Ok),
                    },
                ));
            }
        }
        UdpFrame::Command { request_id, payload, .. } => {
            // A command addressed to us over UDP. Execute and reply over the same
            // channel. Transfers (SendFileTo / SyncDirTo) are SOURCED here just
            // like the WS ServerMessage::Command path — the control command that
            // starts a transfer rides this UDP channel, so it must be sourceable
            // here; the bulk file data then streams over the same channel.
            let Some(state) = executor else {
                return;
            };
            // Sourcing a transfer issues its own round trips to the destination
            // (liveness preflight, manifest query) whose replies arrive on THIS
            // inbound loop. Awaiting them here deadlocks it, so hand them to a
            // task that sends the reply itself — same reasoning as the WS
            // ServerMessage::Command path.
            if let Ok(cmd @ (Command::SendFileTo { .. } | Command::SyncDirTo { .. })) =
                Command::decrypt(&payload, cipher)
            {
                let (shared, state) = (shared.clone(), state.clone());
                let (udp, peer_session) = (udp.clone(), peer_session.to_string());
                tokio::spawn(async move {
                    let outcome = match cmd {
                        Command::SendFileTo { src_path, dest_id, dest_path } => {
                            begin_send_file(&shared, &state, src_path, dest_id, dest_path).await
                        }
                        Command::SyncDirTo {
                            src_path,
                            dest_id,
                            dest_path,
                            delete,
                            checksum,
                            dry_run,
                            exclude,
                        } => {
                            begin_sync_dir(
                                &shared, &state, src_path, dest_id, dest_path, delete, checksum,
                                dry_run, exclude,
                            )
                            .await
                        }
                        _ => unreachable!("guarded by the match above"),
                    };
                    let reply = match outcome {
                        Ok(id) => CommandResult::TransferQueued { id }
                            .encrypt(&shared.cipher)
                            .ok()
                            .map(|result| UdpFrame::Result { request_id, result }),
                        Err(e) => Some(UdpFrame::Error { request_id, error: e.to_string() }),
                    };
                    if let Some(f) = reply {
                        let _ = udp.send_via_udp(&peer_session, &f.to_bytes()).await;
                    }
                });
                return;
            }

            let outcome: Result<CommandResult> = match Command::decrypt(&payload, cipher) {
                Ok(Command::FileRecv { dest_path, offset, bytes, eof, sha256, .. }) => {
                    crate::executor::recv_file_chunk(
                        state, &dest_path, offset, &bytes, eof, sha256.as_deref(), true,
                    )
                    .await
                }
                Ok(cmd) => crate::executor::execute(&cmd, state).await,
                Err(e) => Err(anyhow::anyhow!("payload decryption failed: {e}")),
            };
            let reply = match &outcome {
                Ok(r) => r
                    .encrypt(cipher)
                    .ok()
                    .map(|env| UdpFrame::Result { request_id: request_id.clone(), result: env }),
                Err(e) => Some(UdpFrame::Error { request_id: request_id.clone(), error: e.to_string() }),
            };
            if let Some(f) = reply {
                let _ = udp.send_via_udp(peer_session, &f.to_bytes()).await;
            }
        }
    }
}

/// Shared per-connection state handed to the message handler.
#[derive(Clone)]
struct HandlerShared {
    agents: Arc<RwLock<Vec<AgentInfo>>>,
    agents_notify: Arc<Notify>,
    pending: PendingMap,
    cipher: Cipher,
    events: EventMap,
    events_notify: Arc<Notify>,
    watched: WatchMap,
    tx: mpsc::Sender<ClientMessage>,
    udp_transport: Arc<UdpTransport>,
    /// When set, this node also executes commands received from other peers.
    executor_state: Option<Arc<crate::state::AgentState>>,
}

/// Agents we can open a UDP data channel to: those that the relay has assigned
/// a `session_id`. Returns `(session_id, name)` pairs.
fn dial_targets(agents: &[AgentInfo]) -> Vec<(String, String)> {
    agents
        .iter()
        .filter_map(|a| a.session_id.clone().map(|s| (s, a.name.clone())))
        .collect()
}

/// Offer a UDP channel to `session` in the background, unless one already
/// exists (connected or mid-handshake) so a list refresh never clobbers an
/// in-flight offer. Failure is non-fatal — WebSocket remains the transport.
async fn spawn_udp_dial(udp: &Arc<UdpTransport>, session: String, name: String) {
    if udp.has_channel(&session).await {
        return;
    }
    let udp = udp.clone();
    tokio::spawn(async move {
        match udp.offer_channel(session).await {
            Ok(channel_id) => {
                info!("Initiated UDP channel {} to agent {}", channel_id, name);
            }
            Err(e) => {
                debug!("Failed to initiate UDP channel to {}: {}", name, e);
            }
        }
    });
}

async fn handle_message(bytes: &[u8], shared: &HandlerShared) -> Result<()> {
    let msg: ServerMessage = ServerMessage::from_proto_bytes(bytes)?;

    match msg {
        ServerMessage::AgentList { agents: new_agents } => {
            // Dial agents that were already present when we connected (or
            // appeared in a refresh). Without this, only agents that join
            // *after* us via AgentJoined ever get a UDP channel.
            for (session, name) in dial_targets(&new_agents) {
                spawn_udp_dial(&shared.udp_transport, session, name).await;
            }
            let mut list = shared.agents.write().await;
            *list = new_agents;
            debug!("Updated agent list: {} agents", list.len());
            drop(list);
            // Wake any `list_agents` caller waiting for this fresh response.
            shared.agents_notify.notify_waiters();
        }

        ServerMessage::AgentJoined { agent } => {
            let agent = *agent; // unbox (the wire variant is boxed)
            let mut list = shared.agents.write().await;
            // Upsert by id: a re-announce (or a second connection reusing the
            // same persistent node id) must not create a duplicate entry.
            if let Some(slot) = list.iter_mut().find(|a| a.id == agent.id) {
                *slot = agent.clone();
            } else {
                list.push(agent.clone());
            }
            info!("Agent joined: {} ({})", agent.name, agent.id);

            // Initiate UDP channel if agent has session_id.
            if let Some(session_id) = &agent.session_id {
                spawn_udp_dial(&shared.udp_transport, session_id.clone(), agent.name.clone())
                    .await;
            }
        }

        ServerMessage::AgentLeft { agent_id } => {
            // The relay announces a peer as left only once its LAST connection
            // is gone, so every UDP channel keyed by one of its (now dead)
            // session ids is unreachable: drop it, or its socket and parked
            // ARQ/QUIC tasks persist for the life of the process.
            let mut list = shared.agents.write().await;
            let stale_sessions: Vec<String> = list
                .iter()
                .filter(|a| a.id == agent_id)
                .filter_map(|a| a.session_id.clone())
                .collect();
            list.retain(|a| a.id != agent_id);
            drop(list);
            for session in stale_sessions {
                if let Err(e) = shared.udp_transport.close_channel(&session).await {
                    debug!("UDP channel to departed peer {}: {}", session, e);
                }
            }
            info!("Agent left: {}", agent_id);
        }

        ServerMessage::CommandResult {
            request_id,
            agent_id,
            result,
        } => {
            // Decrypt, then forward to the collector (do NOT remove the entry —
            // other agents in the same broadcast still need to deliver).
            let reply = match CommandResult::decrypt(&result, &shared.cipher) {
                Ok(r) => Ok(r),
                Err(e) => {
                    error!("Failed to decrypt result for {}: {}", request_id, e);
                    Err(format!("result decryption failed: {}", e))
                }
            };
            let pending_map = shared.pending.read().await;
            if let Some(tx) = pending_map.get(&request_id) {
                let _ = tx.send((agent_id, reply));
            }
        }

        ServerMessage::CommandError {
            request_id,
            agent_id,
            error,
        } => {
            warn!("Command error from {}: {}", agent_id, error);
            // Per-agent error; record it without dropping other agents' replies.
            let pending_map = shared.pending.read().await;
            if let Some(tx) = pending_map.get(&request_id) {
                let _ = tx.send((agent_id, Err(error)));
            }
        }

        ServerMessage::Event { agent_id, event } => {
            handle_event(shared, &agent_id, event).await;
        }

        // Incoming command from another peer — execute it locally if we have an
        // executor (peer model: this node is a full peer, not just a controller).
        ServerMessage::Command { request_id, payload, .. } => {
            info!("Received incoming command {} ({} bytes)", request_id, payload.len());
            let Some(state) = &shared.executor_state else {
                info!("No executor state, ignoring command {}", request_id);
                return Ok(()); // no executor: we don't run others' commands
            };
            // SendFileTo/SyncDirTo need the connection's peer-send primitives, so
            // they're handled here rather than in the generic executor: start a
            // background transfer and reply with its id.
            //
            // Spawn rather than await: sourcing a transfer issues its own round
            // trips to the destination (the liveness preflight, then the manifest
            // query). This function runs INLINE in the WebSocket read loop, so
            // awaiting them here wedges the very loop that must deliver their
            // replies — a self-deadlock that only unblocks when the probe times
            // out, turning every relayed sync into a spurious "destination not
            // responding". Same reasoning as the UdpOffer arm below.
            if let Ok(cmd @ (Command::SendFileTo { .. } | Command::SyncDirTo { .. })) =
                Command::decrypt(&payload, &shared.cipher)
            {
                let shared = shared.clone();
                let state = state.clone();
                tokio::spawn(async move {
                    let started = match cmd {
                        Command::SendFileTo { src_path, dest_path, dest_id } => {
                            begin_send_file(&shared, &state, src_path, dest_id, dest_path).await
                        }
                        Command::SyncDirTo {
                            src_path,
                            dest_id,
                            dest_path,
                            delete,
                            checksum,
                            dry_run,
                            exclude,
                        } => {
                            begin_sync_dir(
                                &shared, &state, src_path, dest_id, dest_path, delete, checksum,
                                dry_run, exclude,
                            )
                            .await
                        }
                        _ => unreachable!("guarded by the match above"),
                    };
                    let reply = match started {
                        Ok(id) => encrypt_result(
                            &shared.cipher,
                            request_id,
                            CommandResult::TransferQueued { id },
                        ),
                        Err(e) => {
                            ClientMessage::CommandError { request_id, error: e.to_string() }
                        }
                    };
                    let _ = shared.tx.send(reply).await;
                });
                return Ok(());
            }

            // Decrypt here (cheap, and a bad envelope gets an immediate reply)…
            let command = match Command::decrypt(&payload, &shared.cipher) {
                Ok(cmd) => cmd,
                Err(e) => {
                    warn!("Failed to decrypt incoming command {}: {}", request_id, e);
                    let _ = shared.tx
                        .send(ClientMessage::CommandError {
                            request_id,
                            error: "payload decryption failed (key mismatch?)".to_string(),
                        })
                        .await;
                    return Ok(());
                }
            };
            // …and run it OFF this read loop: `execute` can take the whole
            // command timeout (minutes for a long exec or an AI dispatch),
            // and this loop is the one that must deliver the replies that
            // resolve pending collectors and transfer-slice acks, plus the
            // relay pings — an inline run wedges all of them (unanswered
            // pings get the connection reaped at ~90 s). Same shape as the
            // transfer arm above and the agent-side loop (connection.rs).
            let is_set_mode = matches!(command, Command::SetMode { .. });
            let shared = shared.clone();
            let state = state.clone();
            tokio::spawn(async move {
                let reply = match crate::executor::execute(&command, &state).await {
                    Ok(result) => {
                        // After a successful SetMode, notify the relay of our new info
                        if is_set_mode {
                            let updated_info = crate::connection::build_agent_info(
                                &state.config,
                                state.mode().await,
                            );
                            let _ = shared.tx.send(ClientMessage::UpdateAgent {
                                agent_info: Box::new(updated_info),
                            }).await;
                        }
                        encrypt_result(&shared.cipher, request_id, result)
                    }
                    Err(e) => ClientMessage::CommandError {
                        request_id,
                        error: e.to_string(),
                    },
                };
                let _ = shared.tx.send(reply).await;
            });
        }

        ServerMessage::Pong => {
            debug!("Received pong");
        }

        // UDP Signaling messages
        ServerMessage::YourEndpoint { endpoint } => {
            info!("Relay reports our public endpoint: {}", endpoint);
            shared.udp_transport.set_public_endpoint(endpoint).await;
        }

        ServerMessage::UdpOffer { from_session, offer } => {
            debug!("Received UDP offer from {}", from_session);
            let offer = authenticated_offer(&from_session, offer);
            // Spawn: handle_offer runs STUN discovery (seconds when STUN is
            // blocked/slow). Awaiting it inline stalls this message loop, so
            // command replies (e.g. set_mode) can't be read until it returns —
            // a CI-only "Command timeout". Mirror the agent-side connection loop.
            let udp = shared.udp_transport.clone();
            tokio::spawn(async move {
                if let Err(e) = udp.handle_offer(offer).await {
                    warn!("Failed to handle UDP offer: {}", e);
                }
            });
        }

        ServerMessage::UdpAnswer { from_session, answer } => {
            debug!("Received UDP answer from {}", from_session);
            let answer = authenticated_answer(&from_session, answer);
            // Spawn for the same reason as UdpOffer: handle_answer also runs STUN.
            let udp = shared.udp_transport.clone();
            tokio::spawn(async move {
                if let Err(e) = udp.handle_answer(answer).await {
                    warn!("Failed to handle UDP answer: {}", e);
                }
            });
        }

        ServerMessage::UdpResult { from_session, result } => {
            if result.success {
                info!(
                    "UDP channel {} established with {}",
                    result.channel_id, from_session
                );
            } else {
                warn!(
                    "UDP channel {} failed with {}: {:?}",
                    result.channel_id, from_session, result.error
                );
            }
        }

        _ => {
            debug!("Ignoring message: {:?}", msg);
        }
    }

    Ok(())
}

/// Handle an unsolicited agent event: record status, wake `task_wait` callers,
/// and auto-cancel the reminder cron when a watched task completes.
async fn handle_event(shared: &HandlerShared, agent_id: &str, event: AgentEvent) {
    match event {
        AgentEvent::TaskCompleted { task_id, status } => {
            info!("Event: task {} on {} -> {:?}", task_id, agent_id, status);
            shared.events.write().await.insert(task_id.clone(), status);
            shared.events_notify.notify_waiters();

            // If this task had a reminder cron registered, cancel it now
            // (fire-and-forget ScheduleRemove on the initiator's self-agent).
            if matches!(status, TaskStatus::Done | TaskStatus::Failed) {
                let watch = shared.watched.write().await.remove(&task_id);
                if let Some(watch) = watch {
                    let cmd = Command::ScheduleRemove {
                        name: watch.reminder_name,
                    };
                    if let Ok(envelope) = cmd.encrypt(&shared.cipher) {
                        let _ = shared
                            .tx
                            .send(ClientMessage::Command {
                                request_id: uuid::Uuid::new_v4().to_string(),
                                target: Target::Agent {
                                    id: watch.self_agent_id,
                                },
                                payload: envelope,
                            })
                            .await;
                    }
                }
            }
        }
    }
}

impl Default for ConnectionPool {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn join_remote_always_uses_forward_slashes() {
        // A remote destination path must be assembled with `/` regardless of the
        // orchestrator's (source) OS, so a Windows source syncing to a Unix
        // destination doesn't emit backslash-joined paths that the destination
        // then creates as a single flat filename.
        assert_eq!(join_remote("/tmp/dst", "f_1.bin"), "/tmp/dst/f_1.bin");
        assert_eq!(join_remote("/tmp/dst", "a/b/c.dat"), "/tmp/dst/a/b/c.dat");
        // Trailing separators on the root (either flavor) are collapsed.
        assert_eq!(join_remote("/tmp/dst/", "f.bin"), "/tmp/dst/f.bin");
        assert_eq!(join_remote("C:\\dst\\", "a/b.dat"), "C:\\dst/a/b.dat");
        // The rel path never gains a backslash even when the base has them.
        assert!(!join_remote("C:\\dst", "a/b.dat").contains("dst\\a"));
    }

    #[tokio::test]
    async fn collect_aggregates_successes_and_errors() {
        let (tx, rx) = mpsc::unbounded_channel::<AgentReply>();
        tx.send(("a".into(), Ok(CommandResult::Ok))).unwrap();
        tx.send(("b".into(), Err("boom".into()))).unwrap();
        tx.send(("c".into(), Ok(CommandResult::Ok))).unwrap();
        // expected=3 → early return without hitting any timeout.
        let (ok, err) = collect_replies(rx, 3, false, COMMAND_TIMEOUT).await;
        assert_eq!(ok.len(), 2);
        assert_eq!(err.len(), 1);
        assert_eq!(err[0].0, "b");
    }

    #[tokio::test]
    async fn collect_single_returns_first_reply() {
        let (tx, rx) = mpsc::unbounded_channel::<AgentReply>();
        tx.send(("a".into(), Ok(CommandResult::Ok))).unwrap();
        tx.send(("b".into(), Ok(CommandResult::Ok))).unwrap();
        let (ok, _err) = collect_replies(rx, 1, true, COMMAND_TIMEOUT).await;
        assert_eq!(ok.len(), 1, "single target must stop at the first reply");
        assert_eq!(ok[0].0, "a");
    }

    #[tokio::test]
    async fn event_registry_records_and_wakes() {
        // Simulate handle_event's effect on the shared registry + notify.
        let events: EventMap = Arc::new(RwLock::new(HashMap::new()));
        let notify = Arc::new(Notify::new());

        // A waiter arms notified() then awaits.
        let (e2, n2) = (events.clone(), notify.clone());
        let waiter = tokio::spawn(async move {
            loop {
                let notified = n2.notified();
                if let Some(s) = e2.read().await.get("t1").copied() {
                    if matches!(s, TaskStatus::Done | TaskStatus::Failed) {
                        return s;
                    }
                }
                notified.await;
            }
        });

        // Producer records completion and wakes waiters.
        tokio::time::sleep(Duration::from_millis(10)).await;
        events.write().await.insert("t1".into(), TaskStatus::Done);
        notify.notify_waiters();

        let status = tokio::time::timeout(Duration::from_secs(2), waiter)
            .await
            .expect("waiter did not wake")
            .unwrap();
        assert_eq!(status, TaskStatus::Done);
    }

    #[tokio::test]
    async fn collect_no_match_error_is_captured() {
        // Relay "No matching agents found" arrives as an error with empty id.
        let (tx, rx) = mpsc::unbounded_channel::<AgentReply>();
        tx.send(("".into(), Err("No matching agents found".into()))).unwrap();
        // Single target → returns on first reply (no 60s wait).
        let (ok, err) = collect_replies(rx, 1, true, COMMAND_TIMEOUT).await;
        assert!(ok.is_empty());
        assert_eq!(err.len(), 1);
    }

    fn agent(name: &str, session: Option<&str>) -> AgentInfo {
        AgentInfo {
            id: format!("id-{name}"),
            name: name.to_string(),
            mode: remote_agents_shared::AgentMode::Plan,
            os: "linux".into(),
            arch: "x86_64".into(),
            hostname: "h".into(),
            tags: vec![],
            platform: Default::default(),
            autonomous: false,
            accepts_commands: true,
            connected_at: 0,
            session_id: session.map(String::from),
            version: String::new(), update_available: None, connections: None,
        }
    }

    #[test]
    fn dial_targets_skips_agents_without_session() {
        let agents = vec![
            agent("a", Some("sess-a")),
            agent("b", None), // no session yet → not dialable
            agent("c", Some("sess-c")),
        ];
        let targets = dial_targets(&agents);
        assert_eq!(
            targets,
            vec![
                ("sess-a".to_string(), "a".to_string()),
                ("sess-c".to_string(), "c".to_string()),
            ]
        );
    }

    #[test]
    fn dial_targets_empty_when_no_sessions() {
        assert!(dial_targets(&[]).is_empty());
        assert!(dial_targets(&[agent("a", None)]).is_empty());
    }

    #[test]
    fn udp_session_only_for_known_single_agent() {
        let agents = vec![
            agent("a", Some("sess-a")),
            agent("b", None), // no session yet
        ];
        // Single agent with a session → eligible for UDP (helper ids are "id-<name>").
        assert_eq!(
            udp_session_for(&agents, &Target::Agent { id: "id-a".into() }),
            Some("sess-a".to_string())
        );
        // Agent without a session, unknown agent, and broadcasts → WS only.
        assert_eq!(udp_session_for(&agents, &Target::Agent { id: "id-b".into() }), None);
        assert_eq!(udp_session_for(&agents, &Target::Agent { id: "zzz".into() }), None);
        assert_eq!(udp_session_for(&agents, &Target::All), None);
        assert_eq!(
            udp_session_for(&agents, &Target::Tagged { tags: vec!["x".into()] }),
            None
        );
    }

    #[tokio::test]
    async fn has_channel_false_before_any_offer() {
        let (sig_tx, _rx) = mpsc::channel(4);
        let udp = UdpTransport::new(Cipher::from_passphrase("k"), sig_tx, mpsc::channel(8).0);
        assert!(!udp.has_channel("sess-x").await);
    }

    // --- handle_event: push-driven reminder auto-cancel (Phase 11) -----------

    const WATCH_KEY: &str = "k";

    fn handler_shared() -> (HandlerShared, mpsc::Receiver<ClientMessage>, WatchMap, EventMap) {
        let (tx, rx) = mpsc::channel::<ClientMessage>(8);
        let (sig_tx, _sig_rx) = mpsc::channel(4);
        let cipher = Cipher::from_passphrase(WATCH_KEY);
        let watched: WatchMap = Arc::new(RwLock::new(HashMap::new()));
        let events: EventMap = Arc::new(RwLock::new(HashMap::new()));
        let shared = HandlerShared {
            agents: Arc::new(RwLock::new(Vec::new())),
            agents_notify: Arc::new(Notify::new()),
            pending: Arc::new(RwLock::new(HashMap::new())),
            cipher: cipher.clone(),
            events: events.clone(),
            events_notify: Arc::new(Notify::new()),
            watched: watched.clone(),
            tx,
            udp_transport: Arc::new(UdpTransport::new(cipher, sig_tx, mpsc::channel(8).0)),
            executor_state: None,
        };
        (shared, rx, watched, events)
    }

    #[tokio::test]
    async fn completion_event_cancels_registered_watch() {
        let (shared, mut rx, watched, events) = handler_shared();
        watched.write().await.insert(
            "t1".into(),
            Watch {
                reminder_name: "remind-t1".into(),
                self_agent_id: "self-agent".into(),
            },
        );

        handle_event(
            &shared,
            "host-agent",
            AgentEvent::TaskCompleted { task_id: "t1".into(), status: TaskStatus::Done },
        )
        .await;

        // Status recorded; watch consumed.
        assert_eq!(events.read().await.get("t1").copied(), Some(TaskStatus::Done));
        assert!(!watched.read().await.contains_key("t1"));

        // A ScheduleRemove for the reminder is sent to the INITIATOR's self-agent.
        match rx.try_recv().expect("schedule-remove should be queued") {
            ClientMessage::Command { target, payload, .. } => {
                assert!(matches!(target, Target::Agent { id } if id == "self-agent"));
                let cipher = Cipher::from_passphrase(WATCH_KEY);
                match Command::decrypt(&payload, &cipher).unwrap() {
                    Command::ScheduleRemove { name } => assert_eq!(name, "remind-t1"),
                    other => panic!("expected ScheduleRemove, got {other:?}"),
                }
            }
            other => panic!("expected Command, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn completion_without_watch_sends_nothing() {
        let (shared, mut rx, _watched, events) = handler_shared();
        handle_event(
            &shared,
            "host",
            AgentEvent::TaskCompleted { task_id: "t2".into(), status: TaskStatus::Failed },
        )
        .await;
        assert_eq!(events.read().await.get("t2").copied(), Some(TaskStatus::Failed));
        assert!(rx.try_recv().is_err(), "no watch → no schedule-remove emitted");
    }

    #[tokio::test]
    async fn non_terminal_status_keeps_watch() {
        let (shared, mut rx, watched, events) = handler_shared();
        watched.write().await.insert(
            "t3".into(),
            Watch { reminder_name: "remind-t3".into(), self_agent_id: "s".into() },
        );

        // A non-terminal status records progress but must NOT cancel the reminder.
        handle_event(
            &shared,
            "host",
            AgentEvent::TaskCompleted { task_id: "t3".into(), status: TaskStatus::Running },
        )
        .await;

        assert_eq!(events.read().await.get("t3").copied(), Some(TaskStatus::Running));
        assert!(watched.read().await.contains_key("t3"), "watch must survive non-terminal status");
        assert!(rx.try_recv().is_err());
    }

    // --- single-peer execution: a node also runs others' commands (step 2c) ---

    /// A `HandlerShared` with a local executor, so it runs incoming commands.
    fn shared_with_executor() -> (HandlerShared, mpsc::Receiver<ClientMessage>, Cipher) {
        let (tx, rx) = mpsc::channel::<ClientMessage>(8);
        let (sig_tx, _sig_rx) = mpsc::channel(4);
        let cipher = Cipher::from_passphrase(WATCH_KEY);
        let state = Arc::new(crate::state::AgentState::new(crate::config::Config::default()));
        let shared = HandlerShared {
            agents: Arc::new(RwLock::new(Vec::new())),
            agents_notify: Arc::new(Notify::new()),
            pending: Arc::new(RwLock::new(HashMap::new())),
            cipher: cipher.clone(),
            events: Arc::new(RwLock::new(HashMap::new())),
            events_notify: Arc::new(Notify::new()),
            watched: Arc::new(RwLock::new(HashMap::new())),
            tx,
            udp_transport: Arc::new(UdpTransport::new(cipher.clone(), sig_tx, mpsc::channel(8).0)),
            executor_state: Some(state),
        };
        (shared, rx, cipher)
    }

    fn command_msg(cipher: &Cipher, request_id: &str) -> Vec<u8> {
        let payload = Command::GetInfo.encrypt(cipher).unwrap();
        ServerMessage::Command {
            request_id: request_id.to_string(),
            from_session: "peer".to_string(),
            payload,
        }
        .to_proto_bytes()
        .unwrap()
    }

    #[tokio::test]
    async fn incoming_command_executed_when_executor_present() {
        let (shared, mut rx, cipher) = shared_with_executor();
        handle_message(&command_msg(&cipher, "r1"), &shared).await.unwrap();

        // The command runs in its own task, so the reply is queued shortly
        // AFTER `handle_message` returns (not synchronously inside it).
        let msg = tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("the reply should be queued")
            .expect("channel open");
        match msg {
            ClientMessage::CommandResult { request_id, result } => {
                assert_eq!(request_id, "r1");
                let decrypted = CommandResult::decrypt(&result, &cipher).unwrap();
                assert!(matches!(decrypted, CommandResult::Info { .. }));
            }
            other => panic!("expected CommandResult, got {other:?}"),
        }
    }

    /// The read loop must not wait for a command to finish. `handle_message`
    /// runs inline in the WebSocket read loop, which also has to deliver the
    /// replies that resolve pending collectors and transfer-slice acks, and
    /// answer the relay's pings (unanswered → the connection is reaped at
    /// ~90 s). A long `exec` awaited here wedged all of that.
    #[tokio::test]
    async fn a_slow_command_does_not_block_the_read_loop() {
        let (shared, mut rx, cipher) = shared_with_executor();
        // Read-only (the default Plan mode admits `tail`) and bounded by its
        // own timeout: `tail -f` on /dev/null never returns on its own.
        let payload = Command::Exec {
            command: "tail -f /dev/null".into(),
            timeout_ms: Some(1500),
            cwd: None,
        }
        .encrypt(&cipher)
        .unwrap();
        let msg = ServerMessage::Command {
            request_id: "slow".into(),
            from_session: "peer".into(),
            payload,
        }
        .to_proto_bytes()
        .unwrap();

        let started = std::time::Instant::now();
        handle_message(&msg, &shared).await.unwrap();
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "handle_message returned only once the command finished ({:?})",
            started.elapsed()
        );
        // …and the reply still arrives when the command is done.
        let reply = tokio::time::timeout(Duration::from_secs(10), rx.recv())
            .await
            .expect("the slow command's reply should arrive")
            .expect("channel open");
        assert!(
            matches!(reply, ClientMessage::CommandResult { ref request_id, .. } if request_id == "slow"),
            "expected the slow command's result, got {reply:?}"
        );
    }

    #[tokio::test]
    async fn agent_joined_upserts_by_id() {
        let (shared, _rx, _w, _e) = handler_shared();

        let a = agent("x", Some("s1")); // id = "id-x"
        let text = ServerMessage::AgentJoined { agent: Box::new(a) }.to_proto_bytes().unwrap();
        handle_message(&text, &shared).await.unwrap();

        // A re-announce / second connection with the SAME id must not duplicate.
        let mut a2 = agent("x", Some("s2"));
        a2.name = "x-renamed".into();
        let text2 = ServerMessage::AgentJoined { agent: Box::new(a2) }.to_proto_bytes().unwrap();
        handle_message(&text2, &shared).await.unwrap();

        let list = shared.agents.read().await;
        assert_eq!(list.len(), 1, "same id must not appear twice");
        assert_eq!(list[0].name, "x-renamed", "upsert replaces in place");
    }

    #[tokio::test]
    async fn agent_list_updates_cache_and_wakes_waiter() {
        // Regression: `list_agents` used to sleep a fixed 100ms and read the
        // cache, racing the relay round-trip — a slower reply returned a
        // stale/empty list (the intermittent `list_agents` error that then
        // broke dest_id lookups in sync_dir/send_file). The handler must signal
        // `agents_notify` so a waiter returns the instant the reply lands, and
        // the wait must be race-free: a waiter armed via `enable()` before the
        // notify fires must NOT miss the wakeup.
        let (shared, _rx, _w, _e) = handler_shared();

        // Arm the waiter first (mirrors list_agents: register before request).
        let notified = shared.agents_notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();

        let a = agent("x", Some("s1"));
        let text = ServerMessage::AgentList { agents: vec![a] }.to_proto_bytes().unwrap();
        handle_message(&text, &shared).await.unwrap();

        // The notify must already be pending — this resolves without timing out.
        tokio::time::timeout(Duration::from_secs(1), notified)
            .await
            .expect("AgentList must wake a pre-armed list_agents waiter");

        let list = shared.agents.read().await;
        assert_eq!(list.len(), 1, "AgentList replaces the cached list");
        assert_eq!(list[0].name, "x");
    }

    #[tokio::test]
    async fn incoming_command_ignored_without_executor() {
        // A send-only node (no executor) silently drops incoming commands.
        let (shared, mut rx, _watched, _events) = handler_shared();
        let cipher = Cipher::from_passphrase(WATCH_KEY);
        handle_message(&command_msg(&cipher, "r1"), &shared).await.unwrap();
        assert!(rx.try_recv().is_err(), "no executor → no reply");
    }

    // --- preflight_dest: the session comes from the roster (regression) ------
    // Agents report `session_id: None` in GetInfo (the relay assigns sessions;
    // `build_agent_info` leaves the field unset). preflight used to return that
    // None, so every controller-sourced transfer skipped the healthy direct
    // UDP/QUIC channel and crawled through the relay in base64 instead — and
    // liveness probes starved behind the slice flood on the same relay
    // connection ("NOT RESPONDING" during transfers).

    #[tokio::test]
    async fn preflight_takes_session_from_roster_not_getinfo() {
        let (shared, mut rx, cipher) = shared_with_executor();
        // Destination in the roster with a relay-assigned session, writable mode.
        let mut dest = agent("htf", Some("sess-htf"));
        dest.mode = remote_agents_shared::AgentMode::Bypass;
        shared.agents.write().await.push(dest);

        let probe = {
            let shared = shared.clone();
            tokio::spawn(async move { preflight_dest(&shared, "id-htf", "send_file").await })
        };

        // Answer the liveness GetInfo with what agents actually send: an Info
        // whose session_id is None (they never learn their relay session).
        match timeout(Duration::from_secs(2), rx.recv()).await.expect("probe sent") {
            Some(ClientMessage::Command { request_id, .. }) => {
                let mut info = agent("htf", None);
                info.mode = remote_agents_shared::AgentMode::Bypass;
                let result = CommandResult::Info { info }.encrypt(&cipher).unwrap();
                let msg = ServerMessage::CommandResult {
                    request_id,
                    agent_id: "id-htf".into(),
                    result,
                };
                handle_message(&msg.to_proto_bytes().unwrap(), &shared).await.unwrap();
            }
            other => panic!("expected a GetInfo command, got {other:?}"),
        }

        let session = timeout(Duration::from_secs(2), probe)
            .await
            .expect("preflight completes")
            .unwrap()
            .expect("rostered writable destination must pass preflight");
        assert_eq!(
            session,
            Some("sess-htf".to_string()),
            "session must come from the roster, not the (None) GetInfo reply"
        );
    }

    // A destination that answers but reports a non-writable mode fails the
    // preflight with a named error (the reply's mode is what the probe is for).
    #[tokio::test]
    async fn preflight_rejects_non_writable_reply() {
        let (shared, mut rx, cipher) = shared_with_executor();
        shared.agents.write().await.push(agent("ro", Some("sess-ro")));

        let probe = {
            let shared = shared.clone();
            tokio::spawn(async move { preflight_dest(&shared, "id-ro", "send_file").await })
        };

        match timeout(Duration::from_secs(2), rx.recv()).await.expect("probe sent") {
            Some(ClientMessage::Command { request_id, .. }) => {
                let info = agent("ro", None); // Plan mode: not writable
                let result = CommandResult::Info { info }.encrypt(&cipher).unwrap();
                let msg = ServerMessage::CommandResult {
                    request_id,
                    agent_id: "id-ro".into(),
                    result,
                };
                handle_message(&msg.to_proto_bytes().unwrap(), &shared).await.unwrap();
            }
            other => panic!("expected a GetInfo command, got {other:?}"),
        }

        let err = timeout(Duration::from_secs(2), probe)
            .await
            .expect("preflight completes")
            .unwrap()
            .unwrap_err();
        assert!(err.to_string().contains("does not allow writes"), "got: {err}");
    }
}
