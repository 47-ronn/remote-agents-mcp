---
name: remote-agents
description: Control a fleet of remote machines through the `remote-agents` MCP server. Tools cover exec, files, transfers, git, tunnels, schedules, autonomous AI tasks, task chains, AI-chat history search (BM25 over claude/opencode/codex/... transcripts), and fleet-wide fan-out (exec/read/write/git/search by 'all', tags, or os:family). Use when the user mentions remote hosts, the fleet, running commands on other machines, transferring files between hosts, or searching past AI chats across machines.
---

# Remote Agents — fleet control

A peer-to-peer fleet of machines ("agents") connected to a relay room; every
command is end-to-end encrypted (AES-256-GCM) — the relay sees only ciphertext.
This MCP server is a **full peer**: it can drive every other host in the room.

Agent-to-agent traffic is carried **by the agents themselves**: the relay only
relays the control plane (commands, results, and tunnel **signaling**), while
bulk data moves over a **direct p2p tunnel the agents punch** (UDP
hole-punching → QUIC), with an automatic relay fallback when NAT blocks the
punch.

## Core concepts

- **agent_id** — almost every tool takes an optional `agent_id`. Omitted →
  runs on the **local host**. Provided → forwarded to that remote agent.
  Resolve ids first with `list_agents` (returns name, hostname, os, version,
  tags, mode, `responsive`).
- **target** (fleet_* tools) — fan-out selector: `'all'`, comma-separated tags
  (`'backend,db'`), or `'os:linux'` / `'os:windows'`. One call runs everywhere,
  results come back per-host.
- **p2p transport** — the relay is signaling + control plane only. For bulk
  data (`send_file` / `sync_dir`) the two agents establish a **direct UDP
  tunnel themselves** (hole-punching negotiated over relay signaling, QUIC on
  top of the punched socket) and move bytes agent-to-agent — no server in the
  data path. NAT in the way → transparent relay fallback. Both paths stay
  E2E-encrypted (AES-256-GCM), and transfers are SHA-256 verified.
- **safety modes** — each host has one: `plan` (read-only), `edit` (writes,
  backups), `bypass`, `disabled`. Check `get_info`; change with `set_mode`.
  A write on a host in `plan` mode fails — that's by design.
- **Autonomous tasks** — `task_dispatch` sends a prompt to a host, which runs
  it with **its own** AI-provider credentials (the token never leaves that
  host). Stream output via `task_get` (status `running` → live partial output),
  answer its questions with `task_input`, abort with `task_cancel`.
- **Chains** — `chain_arm` wires a follow-up: when the source task finishes,
  the prompt is dispatched to `dst_agent` with the source result as context.
- **History search** — every host BM25-indexes the local AI-chat transcripts
  (claude / opencode / codex / cline / roo / kilo / zed / cursor / gemini /
  qwen / goose / continue). `session_search` = one host, `fleet_session_search`
  = merged by score across hosts. Hits cite `seq` — open context with
  `session_get {provider, id, around_seq}` instead of pulling whole chats.

## Tool map

| Area | Tools |
|---|---|
| Shell | `exec`, `fleet_exec` |
| Files (one host) | `read_file`, `write_file`, `list_dir`, `file_search`, `file_stat` |
| Files (fleet-wide) | `fleet_read`, `fleet_write`, `fleet_search` |
| Transfers | `send_file`, `sync_dir`, `transfer_get` (direct p2p UDP/QUIC tunnel the agents punch; relay fallback) |
| Git | `git_status/pull/commit/push` (one host), `fleet_git` (all hosts) |
| Tunnels (public URL) | `tunnel_start`, `tunnel_list`, `tunnel_stop` — Cloudflare quick tunnels: expose a **local port** at a public `*.trycloudflare.com` URL. This is *inbound sharing for humans*, NOT the agent-to-agent transport (that's the p2p tunnel above) |
| Bootstrap | `share` — one-line sh/ps1 script that installs the latest binary on a fresh host and joins THIS room (config embedded as base64; `run --bootstrap <b64>` decodes it) |
| tmux panes | `pane_start`, `pane_send`, `pane_read`, `pane_list`, `pane_kill` (persistent interactive terminals — see below) |
| Host info | `get_info`, `set_mode`, `list_agents`, `fleet_update_check` |
| Schedules (cron) | `schedule_add`, `schedule_remove`, `schedule_list` |
| AI tasks | `task_dispatch`, `task_get`, `task_list`, `task_cancel`, `task_input` |
| Chains | `chain_arm`, `chain_list`, `chain_cancel` |
| History | `session_list`, `session_get`, `session_search`, `fleet_session_search` |
| Compute | `mapreduce` — partition `data` across workers; map_fn gets a JSON array on stdin, reduce_fn folds outputs |

## Working patterns

**Discover first.** Always `list_agents` before addressing hosts; ids change
across restarts. Use `name` for humans, `id` for tools.

**Local vs remote.** Don't pass `agent_id` for work on this machine; passing
your own id wastes a relay round-trip.

**Long output.** `exec` returns full output but big dumps should be filtered
(`| tail`, `| grep`) or written to a file and read with `read_file`.

**Bulk ops.** Prefer one `fleet_exec` over N× `exec`. For parallel data
processing use `mapreduce` with `workers` set to the number of hosts.

**Search before you re-derive.** Past decisions live in old chats:
`fleet_session_search {query, target: 'all'}` surfaces prior solutions and
failed approaches, then `session_get` with `around_seq` reads just the cited
window — much cheaper than whole transcripts.

**Transfers.** `send_file`/`sync_dir` are carried out **by the agents
themselves over a p2p tunnel they create**: signaling goes over the relay, the
two endpoints punch a direct UDP channel (QUIC inside it), and the bytes never
touch a server — SHA-256 verified, E2E encrypted. If NAT blocks the punch, the
transfer transparently falls back to the relay. Poll `transfer_get`.
`sync_dir` supports `dry_run`, `checksum`, `delete`, and gitignore-flavored
`exclude` patterns.

**Timeouts.** `exec` accepts `timeout_ms`; default kills the whole process
group. Long builds: give an explicit generous timeout or run them as
`sched`uled/`task_dispatch` jobs instead.

**tmux panes = live sessions.** Autonomous tasks are one-shot (the AI process
dies when it answers). For a *persistent* interactive terminal — an AI CLI you
keep talking to, a build watcher, a TUI — use the pane tools: `pane_start
{name}` creates a detached tmux pane `ra/<name>` (optionally typing `command`
into it), `pane_send {target, text, enter}` types into it later, `pane_read
{target, history}` reads the screen (this is how you see TUI output), and
`pane_list` shows all panes with their commands (a `dead: true` pane's process
exited — kill it or send a new command). The pane outlives every call, and
like all tools it works with `agent_id` — a live interactive session on a
remote host. Requires tmux on the target host.

**Bootstrapping fresh hosts.** `share` prints a one-line script (sh for
Linux/macOS, ps1 for Windows) that downloads the latest release binary from
GitHub and runs `remote-agent run --bootstrap <b64>` — the room/token/relay/
tags are embedded in the script as base64, so a paste is all a fresh host
needs (no npm/cargo). `share {b64: true}` gives just the base64 for manual
`run --bootstrap` use. The script carries the room token in plain text —
treat it like a password. The web panel's **Share room** button (🔗 in the
header) generates the same scripts plus a **QR for phones**: an encrypted
`#/app/join/<payload>` link (AES-GCM + 6-digit code, TTL 2 minutes) that
auto-fills the room on scan — the token never travels as plain base64
through a camera app.

**Fleet workflows — drover (companion).** Synchronized multi-agent work —
fork-join over autonomous tasks, verify-and-loop contracts, human gates —
lives in the companion orchestrator [drover](https://github.com/47-ronn/drover).
It joins the SAME relay room as a send-only peer, speaking this same wire
protocol, and drives `task_dispatch`/`exec` on the hosts: arm a workflow
(`drover arm --name … --src <agent>:<task> … --dst … --prompt … [--gate]
[--verify '<cmd>']`), watch the board (who holds the next step — NEEDS YOU
is the only loud color), approve gates (`drover approve <id>` or `y` in the
console). Workflows persist in drover's own SQLite and end in one named
ending (done / no-op / blocked / failed / exhausted / stalled / cancelled);
a waiting step with no progress for 6h ends `stalled` (a gated one waits
for the human forever).

## Failure modes

- `No matching agents found` — stale `agent_id`; re-list agents.
- `NOT RESPONDING` in `list_agents` — host is alive but busy/offline; retry later.
- Decrypt/key errors — the host sits in a different room or under a different
  token.
- A write failed → check the host's mode (`get_info`); `plan` blocks writes.
