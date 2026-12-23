//! Relay API for controlling remote agents
//!
//! Provides high-level API for controlling remote agents via relay server.

use crate::relay_controller::{AgentOutcome, ConnectionPool};
use anyhow::Result;
use remote_agents_shared::{AgentInfo, AgentMode, Command, CommandResult};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use tokio::sync::RwLock;
use tracing::{info, warn};

/// A fleet host that has a newer version available and is safe to update
/// ("idle": connected and not `Disabled`). Surfaced so the orchestrator can
/// recommend rolling the update out across the fleet.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct UpdateRecommendation {
    pub agent_id: String,
    pub name: String,
    /// The version the host is currently running (`AgentInfo.version`); empty if
    /// the host predates the version field.
    pub current_version: String,
    /// The newer version published for this host (from `AgentInfo.update_available`).
    pub latest_version: String,
}

/// From a room's agent list, pick the idle hosts that have an update available.
/// Pure (no I/O) so the selection is unit-testable. "Idle" here means connected
/// and not `Disabled` — AgentInfo carries no active-task busy flag, so updating
/// is recommended on a host that isn't administratively blocked.
fn update_recommendations(agents: &[AgentInfo]) -> Vec<UpdateRecommendation> {
    agents
        .iter()
        .filter(|a| a.mode != AgentMode::Disabled)
        .filter_map(|a| {
            a.update_available.as_ref().map(|latest| UpdateRecommendation {
                agent_id: a.id.clone(),
                name: a.name.clone(),
                current_version: a.version.clone(),
                latest_version: latest.clone(),
            })
        })
        .collect()
}

/// Build the wire `Command` for a fleet git operation. Pure (no I/O) so the
/// op-name → command mapping can be unit-tested without a live relay.
/// `op` is one of `status` | `pull` | `commit` | `push`; a `None` remote
/// defaults to `origin`.
fn build_git_command(
    op: &str,
    repo: &str,
    remote: Option<String>,
    branch: Option<String>,
    message: Option<String>,
    files: Vec<String>,
) -> Result<Command> {
    let remote = remote.unwrap_or_else(|| "origin".to_string());
    Ok(match op {
        "status" => Command::GitStatus {
            repo: repo.to_string(),
        },
        "pull" => Command::GitPull {
            repo: repo.to_string(),
            remote,
            branch,
        },
        "commit" => Command::GitCommit {
            repo: repo.to_string(),
            message: message.unwrap_or_default(),
            files,
        },
        "push" => Command::GitPush {
            repo: repo.to_string(),
            remote,
            branch,
        },
        other => return Err(anyhow::anyhow!("unknown git op '{}'", other)),
    })
}

/// Render a `CommandResult` from a git operation into human-readable text.
/// Pure, so the variant → text mapping is unit-testable.
fn git_result_text(r: CommandResult) -> String {
    match r {
        CommandResult::Git { output, .. } => output,
        CommandResult::Ok => "ok".to_string(),
        other => format!("{:?}", other),
    }
}

/// MCP Server state
pub struct McpServer {
    /// Connections to relay rooms, published copy-on-write: every tool call
    /// clones the current snapshot out under a lock held for ONE statement,
    /// then does its network round trip with no lock held.
    ///
    /// It used to be a plain `RwLock<ConnectionPool>` whose guard was held
    /// through every dispatch and through the dial in `join_room`. Tokio's
    /// RwLock is write-preferring, so one pending writer — a reconnect dial
    /// taking 10-20 s — parked every reader, i.e. every MCP tool call.
    connections: Arc<RwLock<Arc<ConnectionPool>>>,
    /// Background join-retry task per room, so `leave_room` can stop it.
    /// Without this a room whose relay never came back kept a task re-dialing
    /// (with backoff) forever — even after the room was left.
    retries: Mutex<HashMap<String, tokio::task::JoinHandle<()>>>,
    /// This node's own peer id, stamped as the `initiator` on tasks it dispatches.
    self_id: Arc<RwLock<Option<String>>>,
}

impl McpServer {
    /// Create a new MCP server instance
    pub fn new() -> Self {
        Self {
            connections: Arc::new(RwLock::new(Arc::new(ConnectionPool::new()))),
            self_id: Arc::new(RwLock::new(None)),
            retries: Mutex::new(HashMap::new()),
        }
    }

    /// The current pool snapshot. The lock is taken for the `Arc` clone only;
    /// whatever the caller awaits afterwards runs on the snapshot.
    async fn pool(&self) -> Arc<ConnectionPool> {
        Arc::clone(&*self.connections.read().await)
    }

    /// Join a room on the relay server. `key` optionally overrides the
    /// token-derived end-to-end encryption key (must match the agents).
    pub async fn join_room(
        &self,
        relay_url: &str,
        room: &str,
        token: &str,
        key: Option<&str>,
        agent_info: Option<Box<AgentInfo>>,
        executor_state: Option<Arc<crate::state::AgentState>>,
    ) -> Result<String> {
        // Remember our own id so dispatched tasks can record us as initiator.
        if let Some(info) = &agent_info {
            *self.self_id.write().await = Some(info.id.clone());
        }
        if self.pool().await.contains_room(room) {
            return Ok(format!("Already connected to room '{}'", room));
        }
        // Dial with NO pool lock held: this takes seconds, and the retry loop
        // keeps re-dialing for minutes. The pool used to be write-locked for
        // the whole dial, which parked every reader (every tool call) behind it.
        let (msg, conn) =
            ConnectionPool::dial(relay_url, room, token, key, agent_info, executor_state)
                .await?;
        // Publish copy-on-write, re-based on the LATEST snapshot so a room
        // joined concurrently is not lost. If this room was connected while we
        // were dialing, keep theirs and close ours.
        let mut ours = Some(conn);
        let mut raced = false;
        {
            let mut current = self.connections.write().await;
            let mut next = (**current).clone();
            if next.contains_room(room) {
                raced = true;
            } else if let Some(conn) = ours.take() {
                next.insert_room(room, conn);
            }
            *current = Arc::new(next);
        }
        if raced {
            if let Some(loser) = ours {
                let _ = loser.close().await;
            }
            return Ok(format!("Already connected to room '{}'", room));
        }
        Ok(msg)
    }

    /// Join a room, retrying in the background if the relay is unreachable.
    ///
    /// The FIRST dial still happens inline (a reachable relay connects before
    /// this returns, and the Ok message is the real connect message). On
    /// failure this returns Err — but the room is NOT abandoned: a spawned
    /// task keeps re-dialing with the same exponential backoff the reconnect
    /// supervisor uses, so a transient outage at startup (relay restart,
    /// network hiccup, firewall rule) cannot permanently disable remote
    /// control for the whole MCP session. The earlier one-shot behavior
    /// degraded to "local-only forever", which looked exactly like a
    /// token/room mismatch while the relay was merely unreachable.
    ///
    /// Callers should treat the Err as "not connected YET": remote tools stay
    /// enabled and start working once a retry lands (the pool answers
    /// "Not connected to room" until then).
    pub async fn join_room_with_retry(
        self: &Arc<Self>,
        relay_url: &str,
        room: &str,
        token: &str,
        key: Option<&str>,
        agent_info: Option<Box<AgentInfo>>,
        executor_state: Option<Arc<crate::state::AgentState>>,
    ) -> Result<String> {
        // Clone for the inline attempt; the retry task keeps its own copy and
        // re-clones per attempt (join_room consumes the Box).
        let inline_info = agent_info.as_ref().map(|b| Box::new((**b).clone()));
        match self
            .join_room(relay_url, room, token, key, inline_info, executor_state.clone())
            .await
        {
            Ok(msg) => Ok(msg),
            Err(first) => {
                let relay = Arc::clone(self);
                let relay_url = relay_url.to_string();
                let token = token.to_string();
                let key = key.map(str::to_string);
                let room = room.to_string();
                // The task logs this label; `room` itself is the key it dials.
                let room_label = room.clone();
                let room_key = room.clone();
                let retry = tokio::spawn(async move {
                    let mut backoff = crate::relay_controller::RECONNECT_MIN;
                    loop {
                        tokio::time::sleep(backoff).await;
                        backoff = (backoff * 2).min(crate::relay_controller::RECONNECT_MAX);
                        let attempt_info =
                            agent_info.as_ref().map(|b| Box::new((**b).clone()));
                        match relay
                            .join_room(
                                &relay_url,
                                &room,
                                &token,
                                key.as_deref(),
                                attempt_info,
                                executor_state.clone(),
                            )
                            .await
                        {
                            Ok(msg) => {
                                info!("Connected to relay (background retry): {msg}");
                                break;
                            }
                            Err(e) => {
                                warn!(
                                    "Relay '{}' still unreachable ({}); retrying room '{}' in {:?}",
                                    relay_url, e, room_label, backoff
                                );
                            }
                        }
                    }
                });
                // Replace (and stop) any earlier retry for this room.
                let mut retries = self.retries.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(old) = retries.insert(room_key, retry) {
                    old.abort();
                }
                Err(first)
            }
        }
    }

    /// Leave a room
    pub async fn leave_room(&self, room: &str) -> Result<()> {
        // Take the connection out under a lock held only for the map swap;
        // the close message is sent after it (it can wait on the room's
        // bounded channel).
        let removed = {
            let mut current = self.connections.write().await;
            let mut next = (**current).clone();
            let removed = next.remove_room(room);
            *current = Arc::new(next);
            removed
        };
        // Stop re-dialing a room we have left.
        if let Some(retry) = self
            .retries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(room)
        {
            retry.abort();
        }
        if let Some(conn) = removed {
            conn.close().await?;
        }
        Ok(())
    }

    /// List agents in a room
    pub async fn list_agents(
        &self,
        room: &str,
    ) -> Result<Vec<remote_agents_shared::AgentInfo>> {
        let pool = self.pool().await;
        pool.list_agents(room).await
    }

    /// Probe the given agents for liveness (concurrently), reporting which ones
    /// actually replied. See [`ConnectionPool::probe_liveness`] for why relay
    /// presence alone is not a health signal.
    pub async fn probe_liveness(
        &self,
        room: &str,
        ids: &[String],
    ) -> std::collections::HashMap<String, bool> {
        let pool = self.pool().await;
        pool.probe_liveness(room, ids).await
    }

    /// Start a `SendFileTo`/`SyncDirTo` sourced by THIS process, returning its
    /// transfer id. See [`ConnectionPool::source_transfer`] for why this must not
    /// be dispatched to our own agent id over the relay.
    pub async fn source_transfer(
        &self,
        room: &str,
        command: remote_agents_shared::Command,
    ) -> Result<remote_agents_shared::CommandResult> {
        let pool = self.pool().await;
        pool.source_transfer(room, command).await
    }

    /// Recommend which idle hosts in a room should be updated (those reporting a
    /// newer published version). Lets the orchestrator roll an update across the
    /// fleet instead of chasing per-host logs.
    pub async fn update_recommendations(
        &self,
        room: &str,
    ) -> Result<Vec<UpdateRecommendation>> {
        let agents = self.list_agents(room).await?;
        Ok(update_recommendations(&agents))
    }

    /// Execute a command on an agent
    pub async fn exec(
        &self,
        room: &str,
        target: remote_agents_shared::Target,
        command: &str,
        timeout_ms: Option<u64>,
    ) -> Result<Vec<(String, remote_agents_shared::CommandResult)>> {
        self.send_raw(
            room,
            target,
            remote_agents_shared::Command::Exec {
                command: command.to_string(),
                timeout_ms,
                cwd: None,
            },
        )
        .await
    }

    /// Send an arbitrary command to a target and collect per-agent results.
    /// Used by chain arming (ChainArm fan-out, TaskGet probing) and anything
    /// else that needs a typed Command beyond exec's shell string.
    pub async fn send_raw(
        &self,
        room: &str,
        target: remote_agents_shared::Target,
        command: remote_agents_shared::Command,
    ) -> Result<Vec<(String, remote_agents_shared::CommandResult)>> {
        let pool = self.pool().await;
        pool.send_command(room, target, command).await
    }

    /// Execute a command across a fleet (single agent, all, or tagged),
    /// returning a per-agent outcome so one failure doesn't sink the batch.
    pub async fn fleet_exec(
        &self,
        room: &str,
        target: remote_agents_shared::Target,
        command: &str,
        timeout_ms: Option<u64>,
    ) -> Result<Vec<AgentOutcome>> {
        let pool = self.pool().await;
        pool.send_command_fleet(
            room,
            target,
            remote_agents_shared::Command::Exec {
                command: command.to_string(),
                timeout_ms,
                cwd: None,
            },
        )
        .await
    }

    /// Read a file across a fleet (single agent, all, or tagged).
    pub async fn fleet_read(
        &self,
        room: &str,
        target: remote_agents_shared::Target,
        path: &str,
    ) -> Result<Vec<AgentOutcome>> {
        let pool = self.pool().await;
        pool.send_command_fleet(
            room,
            target,
            remote_agents_shared::Command::ReadFile {
                path: path.to_string(),
            },
        )
        .await
    }

    /// Search files across a fleet (single agent, all, or tagged) — "find this
    /// file on any of my machines". Each host returns its own hits.
    pub async fn fleet_search(
        &self,
        room: &str,
        target: remote_agents_shared::Target,
        query: &str,
        kind: remote_agents_shared::SearchKind,
        roots: Vec<String>,
    ) -> Result<Vec<AgentOutcome>> {
        let pool = self.pool().await;
        pool.send_command_fleet(
            room,
            target,
            remote_agents_shared::Command::FileSearch {
                roots,
                query: query.to_string(),
                kind,
            },
        )
        .await
    }

    /// Full-text search over AI-chat history across a fleet (single agent,
    /// all, or tagged) — "which session discussed this, on which host". Each
    /// host queries its local session index and returns ranked cited hits.
    pub async fn fleet_session_search(
        &self,
        room: &str,
        target: remote_agents_shared::Target,
        query: &str,
        providers: Vec<String>,
        limit: Option<u32>,
    ) -> Result<Vec<AgentOutcome>> {
        let pool = self.pool().await;
        pool.send_command_fleet(
            room,
            target,
            remote_agents_shared::Command::SessionSearch {
                query: query.to_string(),
                providers,
                limit,
            },
        )
        .await
    }

    /// Write a file across a fleet (single agent, all, or tagged).
    pub async fn fleet_write(
        &self,
        room: &str,
        target: remote_agents_shared::Target,
        path: &str,
        content: &str,
    ) -> Result<Vec<AgentOutcome>> {
        let pool = self.pool().await;
        pool.send_command_fleet(
            room,
            target,
            remote_agents_shared::Command::WriteFile {
                path: path.to_string(),
                content: content.to_string(),
                create_backup: true,
            },
        )
        .await
    }

    /// Run a git operation across a fleet. `op` is one of
    /// `status` | `pull` | `commit` | `push`.
    #[allow(clippy::too_many_arguments)]
    pub async fn fleet_git(
        &self,
        room: &str,
        target: remote_agents_shared::Target,
        op: &str,
        repo: &str,
        remote: Option<String>,
        branch: Option<String>,
        message: Option<String>,
        files: Vec<String>,
    ) -> Result<Vec<AgentOutcome>> {
        let command = build_git_command(op, repo, remote, branch, message, files)?;
        let pool = self.pool().await;
        pool.send_command_fleet(room, target, command).await
    }

    /// Read a file from an agent
    pub async fn read_file(
        &self,
        room: &str,
        agent_id: &str,
        path: &str,
    ) -> Result<String> {
        let pool = self.pool().await;
        let results = pool
            .send_command(
                room,
                remote_agents_shared::Target::Agent {
                    id: agent_id.to_string(),
                },
                remote_agents_shared::Command::ReadFile {
                    path: path.to_string(),
                },
            )
            .await?;

        if let Some((_, remote_agents_shared::CommandResult::File { content, .. })) =
            results.into_iter().next()
        {
            Ok(content)
        } else {
            Err(anyhow::anyhow!("Failed to read file"))
        }
    }

    /// Write a file to an agent
    pub async fn write_file(
        &self,
        room: &str,
        agent_id: &str,
        path: &str,
        content: &str,
    ) -> Result<()> {
        let pool = self.pool().await;
        pool.send_command(
            room,
            remote_agents_shared::Target::Agent {
                id: agent_id.to_string(),
            },
            remote_agents_shared::Command::WriteFile {
                path: path.to_string(),
                content: content.to_string(),
                create_backup: true,
            },
        )
        .await?;

        Ok(())
    }

    /// Send an arbitrary command to a target (agent, all, or tagged).
    /// Returns a list of (agent_id, result) pairs.
    pub async fn send_command(
        &self,
        room: &str,
        target: remote_agents_shared::Target,
        command: remote_agents_shared::Command,
    ) -> Result<Vec<(String, remote_agents_shared::CommandResult)>> {
        let pool = self.pool().await;
        pool.send_command(room, target, command).await
    }

    /// Change an agent's operating mode.
    pub async fn set_mode(
        &self,
        room: &str,
        agent_id: &str,
        mode: remote_agents_shared::AgentMode,
    ) -> Result<()> {
        let pool = self.pool().await;
        pool.send_command(
            room,
            remote_agents_shared::Target::Agent {
                id: agent_id.to_string(),
            },
            remote_agents_shared::Command::SetMode { mode },
        )
        .await?;
        Ok(())
    }

    /// Get structured git status for a repo on an agent.
    pub async fn git_status(
        &self,
        room: &str,
        agent_id: &str,
        repo: &str,
    ) -> Result<remote_agents_shared::GitStatus> {
        let pool = self.pool().await;
        let results = pool
            .send_command(
                room,
                remote_agents_shared::Target::Agent {
                    id: agent_id.to_string(),
                },
                remote_agents_shared::Command::GitStatus {
                    repo: repo.to_string(),
                },
            )
            .await?;

        match results.into_iter().next() {
            Some((_, remote_agents_shared::CommandResult::GitStatus { status })) => Ok(status),
            _ => Err(anyhow::anyhow!("unexpected git status result")),
        }
    }

    /// Commit staged/all changes on an agent's repo.
    pub async fn git_commit(
        &self,
        room: &str,
        agent_id: &str,
        repo: &str,
        message: &str,
        files: Vec<String>,
    ) -> Result<String> {
        self.git_text(
            room,
            remote_agents_shared::Target::Agent {
                id: agent_id.to_string(),
            },
            remote_agents_shared::Command::GitCommit {
                repo: repo.to_string(),
                message: message.to_string(),
                files,
            },
        )
        .await
        .map(|v| v.into_iter().map(|(_, o)| o).collect::<Vec<_>>().join("\n"))
    }

    /// Pull every agent's repo in one broadcast — the `git_merge_all`
    /// convenience for keeping a fleet in sync.
    pub async fn git_merge_all(
        &self,
        room: &str,
        repo: &str,
        remote: &str,
        branch: Option<String>,
    ) -> Result<Vec<(String, String)>> {
        self.git_text(
            room,
            remote_agents_shared::Target::All,
            remote_agents_shared::Command::GitPull {
                repo: repo.to_string(),
                remote: remote.to_string(),
                branch,
            },
        )
        .await
    }

    async fn git_text(
        &self,
        room: &str,
        target: remote_agents_shared::Target,
        command: remote_agents_shared::Command,
    ) -> Result<Vec<(String, String)>> {
        let pool = self.pool().await;
        let results = pool.send_command(room, target, command).await?;
        Ok(results
            .into_iter()
            .map(|(id, r)| (id, git_result_text(r)))
            .collect())
    }

    /// Add a scheduled task on an agent.
    pub async fn schedule_add(
        &self,
        room: &str,
        agent_id: &str,
        name: &str,
        cron: &str,
        command: &str,
    ) -> Result<()> {
        let pool = self.pool().await;
        pool.send_command(
            room,
            remote_agents_shared::Target::Agent {
                id: agent_id.to_string(),
            },
            remote_agents_shared::Command::ScheduleAdd {
                name: name.to_string(),
                cron: cron.to_string(),
                command: command.to_string(),
            },
        )
        .await?;
        Ok(())
    }

    /// List scheduled tasks on an agent.
    pub async fn schedule_list(
        &self,
        room: &str,
        agent_id: &str,
    ) -> Result<Vec<remote_agents_shared::ScheduledTask>> {
        let pool = self.pool().await;
        let results = pool
            .send_command(
                room,
                remote_agents_shared::Target::Agent {
                    id: agent_id.to_string(),
                },
                remote_agents_shared::Command::ScheduleList,
            )
            .await?;
        match results.into_iter().next() {
            Some((_, remote_agents_shared::CommandResult::Schedule { tasks })) => Ok(tasks),
            _ => Err(anyhow::anyhow!("unexpected schedule list result")),
        }
    }

    /// Dispatch an autonomous AI task to a host (runs with the host's own
    /// credentials). Returns the new task id immediately.
    pub async fn task_dispatch(
        &self,
        room: &str,
        agent_id: &str,
        prompt: &str,
    ) -> Result<String> {
        let initiator = self.self_id.read().await.clone();
        let pool = self.pool().await;
        let results = pool
            .send_command(
                room,
                remote_agents_shared::Target::Agent {
                    id: agent_id.to_string(),
                },
                remote_agents_shared::Command::TaskDispatch {
                    prompt: prompt.to_string(),
                    initiator,
                },
            )
            .await?;
        match results.into_iter().next() {
            Some((_, remote_agents_shared::CommandResult::TaskQueued { id })) => Ok(id),
            _ => Err(anyhow::anyhow!("unexpected task dispatch result")),
        }
    }

    /// Dispatch an autonomous task AND register a reminder cron on the
    /// initiator's own agent (`self_agent_id`). The reminder is auto-cancelled
    /// when the host pushes a completion event. Returns the task id.
    pub async fn task_dispatch_watched(
        &self,
        room: &str,
        agent_id: &str,
        prompt: &str,
        self_agent_id: &str,
        cron: &str,
        command: &str,
    ) -> Result<String> {
        let id = self.task_dispatch(room, agent_id, prompt).await?;
        let reminder = format!("remind-{}", id);
        let pool = self.pool().await;
        pool.send_command(
            room,
            remote_agents_shared::Target::Agent {
                id: self_agent_id.to_string(),
            },
            remote_agents_shared::Command::ScheduleAdd {
                name: reminder.clone(),
                cron: cron.to_string(),
                command: command.to_string(),
            },
        )
        .await?;
        pool.register_watch(room, &id, &reminder, self_agent_id).await?;
        Ok(id)
    }

    /// Wait for an autonomous task to complete (push-driven) or time out, then
    /// return its full state.
    pub async fn task_wait(
        &self,
        room: &str,
        agent_id: &str,
        task_id: &str,
        timeout_ms: u64,
    ) -> Result<remote_agents_shared::AutonomousTask> {
        let pool = self.pool().await;
        pool.task_wait(room, agent_id, task_id, timeout_ms).await
    }

    /// Get a single autonomous task (status + result) from a host.
    pub async fn task_get(
        &self,
        room: &str,
        agent_id: &str,
        id: &str,
    ) -> Result<remote_agents_shared::AutonomousTask> {
        let pool = self.pool().await;
        let results = pool
            .send_command(
                room,
                remote_agents_shared::Target::Agent {
                    id: agent_id.to_string(),
                },
                remote_agents_shared::Command::TaskGet { id: id.to_string() },
            )
            .await?;
        match results.into_iter().next() {
            Some((_, remote_agents_shared::CommandResult::Task { task })) => Ok(task),
            _ => Err(anyhow::anyhow!("unexpected task get result")),
        }
    }

    /// List autonomous tasks on a host.
    pub async fn task_list(
        &self,
        room: &str,
        agent_id: &str,
    ) -> Result<Vec<remote_agents_shared::AutonomousTask>> {
        let pool = self.pool().await;
        let results = pool
            .send_command(
                room,
                remote_agents_shared::Target::Agent {
                    id: agent_id.to_string(),
                },
                remote_agents_shared::Command::TaskList,
            )
            .await?;
        match results.into_iter().next() {
            Some((_, remote_agents_shared::CommandResult::TaskList { tasks })) => Ok(tasks),
            _ => Err(anyhow::anyhow!("unexpected task list result")),
        }
    }
}

impl Default for McpServer {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn agent(id: &str, mode: AgentMode, update: Option<&str>) -> AgentInfo {
        AgentInfo {
            id: id.to_string(),
            name: format!("name-{id}"),
            mode,
            os: "linux".into(),
            arch: "x86_64".into(),
            hostname: "h".into(),
            tags: vec![],
            platform: Default::default(),
            autonomous: false,
            accepts_commands: true,
            connected_at: 0,
            version: "0.1.8".into(),
            session_id: None,
            update_available: update.map(String::from),
            connections: None,
        }
    }

    #[test]
    fn update_recommendations_flags_idle_hosts_with_updates() {
        let agents = vec![
            agent("a", AgentMode::Plan, Some("0.1.2")),   // eligible
            agent("b", AgentMode::Edit, None),            // up to date
            agent("c", AgentMode::Disabled, Some("0.1.2")), // has update but not idle
            agent("d", AgentMode::Bypass, Some("0.2.0")), // eligible
        ];
        let recs = update_recommendations(&agents);
        assert_eq!(recs.len(), 2, "only idle hosts with an update: {recs:?}");
        assert_eq!(recs[0].agent_id, "a");
        assert_eq!(recs[0].name, "name-a");
        assert_eq!(recs[0].current_version, "0.1.8", "reports what the host runs now");
        assert_eq!(recs[0].latest_version, "0.1.2");
        assert_eq!(recs[1].agent_id, "d");
        assert_eq!(recs[1].latest_version, "0.2.0");
    }

    #[test]
    fn update_recommendations_empty_when_all_current() {
        let agents = vec![
            agent("a", AgentMode::Plan, None),
            agent("b", AgentMode::Edit, None),
        ];
        assert!(update_recommendations(&agents).is_empty());
    }

    #[test]
    fn build_git_command_maps_each_op() {
        match build_git_command("status", "/repo", None, None, None, vec![]).unwrap() {
            Command::GitStatus { repo } => assert_eq!(repo, "/repo"),
            other => panic!("expected GitStatus, got {other:?}"),
        }

        // pull: explicit remote + branch are threaded through.
        match build_git_command(
            "pull",
            "/repo",
            Some("upstream".into()),
            Some("main".into()),
            None,
            vec![],
        )
        .unwrap()
        {
            Command::GitPull { repo, remote, branch } => {
                assert_eq!(repo, "/repo");
                assert_eq!(remote, "upstream");
                assert_eq!(branch.as_deref(), Some("main"));
            }
            other => panic!("expected GitPull, got {other:?}"),
        }

        match build_git_command(
            "commit",
            "/repo",
            None,
            None,
            Some("msg".into()),
            vec!["a.txt".into()],
        )
        .unwrap()
        {
            Command::GitCommit { repo, message, files } => {
                assert_eq!(repo, "/repo");
                assert_eq!(message, "msg");
                assert_eq!(files, vec!["a.txt".to_string()]);
            }
            other => panic!("expected GitCommit, got {other:?}"),
        }

        match build_git_command("push", "/repo", None, None, None, vec![]).unwrap() {
            Command::GitPush { remote, .. } => assert_eq!(remote, "origin"),
            other => panic!("expected GitPush, got {other:?}"),
        }
    }

    #[test]
    fn build_git_command_defaults_remote_to_origin() {
        match build_git_command("pull", "/repo", None, None, None, vec![]).unwrap() {
            Command::GitPull { remote, .. } => assert_eq!(remote, "origin"),
            other => panic!("expected GitPull, got {other:?}"),
        }
    }

    #[test]
    fn build_git_command_commit_defaults_empty_message() {
        match build_git_command("commit", "/repo", None, None, None, vec![]).unwrap() {
            Command::GitCommit { message, .. } => assert_eq!(message, ""),
            other => panic!("expected GitCommit, got {other:?}"),
        }
    }

    #[test]
    fn build_git_command_rejects_unknown_op() {
        let err = build_git_command("rebase", "/repo", None, None, None, vec![])
            .unwrap_err()
            .to_string();
        assert!(err.contains("unknown git op"), "got: {err}");
        assert!(err.contains("rebase"), "op name should be echoed: {err}");
    }

    #[test]
    fn git_result_text_renders_variants() {
        assert_eq!(
            git_result_text(CommandResult::Git {
                output: "Already up to date.".into(),
                success: true,
            }),
            "Already up to date."
        );
        assert_eq!(git_result_text(CommandResult::Ok), "ok");
        // A non-git variant falls back to its Debug rendering rather than panicking.
        let other = git_result_text(CommandResult::Exec {
            stdout: "hi".into(),
            stderr: String::new(),
            exit_code: 0,
            duration_ms: None,
            timed_out: None,
        });
        assert!(other.contains("Exec"), "got: {other}");
    }

    /// A tool call must not queue behind a dial. `join_room` used to hold the
    /// pool's WRITE lock for the whole dial, and tokio's RwLock is
    /// write-preferring: every reader — every MCP tool call — then waited for
    /// that one dial, for as long as the relay took to answer.
    #[tokio::test]
    async fn a_tool_call_does_not_wait_behind_a_dial_in_progress() {
        // A "relay" that never answers: the kernel's listen backlog completes
        // the TCP handshake, then the HTTP upgrade waits forever (dial_auth has
        // no timeout of its own).
        let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let relay = format!("ws://{}", silent.local_addr().unwrap());

        let mcp = Arc::new(McpServer::new());
        let dial = tokio::spawn({
            let mcp = Arc::clone(&mcp);
            async move { mcp.join_room(&relay, "slow", "secret", None, None, None).await }
        });
        // Let the dial get going — on the old code, long enough to take the
        // pool's write lock.
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        assert!(!dial.is_finished(), "the dial should still be in progress");

        let listed = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            mcp.list_agents("other-room"),
        )
        .await
        .expect("a tool call must not wait for the dial in progress");
        assert!(listed.is_err(), "not connected to that room yet");

        dial.abort();
    }

    /// `leave_room` stops the background re-dial of that room: a relay that
    /// never came back used to leave a task re-dialing with backoff forever —
    /// even after the room was left.
    #[tokio::test]
    async fn leaving_a_room_stops_its_background_retry() {
        // A port that refuses connections, so the first dial fails at once and
        // the retry task is spawned.
        let closed = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let relay = format!("ws://{}", closed.local_addr().unwrap());
        drop(closed);

        let mcp = Arc::new(McpServer::new());
        assert!(mcp
            .join_room_with_retry(&relay, "room", "secret", None, None, None)
            .await
            .is_err());
        {
            let retries = mcp.retries.lock().unwrap();
            let retry = retries.get("room").expect("a retry task must be registered");
            assert!(!retry.is_finished(), "and still re-dialing");
        }

        mcp.leave_room("room").await.unwrap();
        assert!(
            mcp.retries.lock().unwrap().get("room").is_none(),
            "leave_room must stop the retry task"
        );
    }
}
