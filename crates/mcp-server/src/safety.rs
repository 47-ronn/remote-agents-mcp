//! Security policy enforcement.
//!
//! Centralizes all gating decisions so they cannot diverge between call sites:
//!   * command policy per [`AgentMode`] (Plan read-only whitelist + always-on
//!     catastrophic denylist),
//!   * path allow/deny with lexical normalization (so `..` traversal can't
//!     escape the configured lists), and
//!   * file size limits.

use crate::config::SecurityConfig;
use anyhow::{bail, Result};
use remote_agents_shared::AgentMode;
use std::path::{Component, Path, PathBuf};

/// Catastrophic command patterns that are ALWAYS denied, regardless of mode
/// (even `Bypass`). This is the last-resort safety net and is not configurable.
const HARD_DENIED: &[&str] = &[
    "rm -rf /",
    "rm -rf /*",
    ":(){:|:&};:",
    "mkfs",
    "dd if=/dev/zero",
    "> /dev/sda",
    "> /dev/sdb",
];

/// `git` subcommands that only ever read — safe in Plan mode regardless of args.
const GIT_PURE_RO: &[&str] = &[
    "status", "log", "diff", "show", "ls-files", "ls-tree", "rev-parse",
    "describe", "blame", "shortlog", "cat-file", "whatchanged", "grep",
];

/// Read-only `cargo` subcommands permitted in Plan mode.
const CARGO_RO: &[&str] = &["check", "tree", "metadata", "search", "fmt"];

/// Read-only `npm` subcommands permitted in Plan mode.
const NPM_RO: &[&str] = &["ls", "list", "view", "outdated", "audit", "ping"];

/// Default commands permitted in Plan (read-only) mode.
pub fn default_readonly_commands() -> Vec<String> {
    [
        "ls", "cat", "pwd", "echo", "printf", "grep", "egrep", "fgrep", "rg",
        "find", "head", "tail", "wc", "sort", "uniq", "cut", "awk", "sed", "tr",
        "column", "nl", "diff", "ps", "df", "du", "whoami", "hostname", "uname",
        "date", "uptime", "free", "id", "env", "printenv", "which", "type",
        "stat", "file", "tree", "realpath", "dirname", "basename", "readlink",
        "ip", "ifconfig", "netstat", "ss", "dig", "nslookup", "ping", "top",
        "htop", "lsblk", "lscpu", "lsof", "jq", "yq", "md5sum", "sha256sum",
        "git", "cargo", "npm",
        // More read-only text/inspection/system tools (iter125):
        "tac", "rev", "comm", "paste", "join", "fold", "fmt", "expand",
        "unexpand", "numfmt", "seq", "factor", "look", "xxd", "hexdump", "od",
        "strings", "base64", "base32", "cksum", "sha1sum", "sha512sum", "b2sum",
        "pgrep", "pidof", "nproc", "arch", "getconf", "locale", "tty", "groups",
        "who", "w", "host", "whois", "lsmod", "lspci", "lsusb", "findmnt",
        "getent", "ldd", "readelf", "nm", "objdump", "cal", "whatis", "apropos",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect()
}

/// Check whether a shell command is permitted in the current mode.
pub fn check_command_allowed(command: &str, mode: AgentMode, sec: &SecurityConfig) -> Result<()> {
    if mode == AgentMode::Disabled {
        bail!("Agent is disabled");
    }

    // Catastrophic + user denylist always apply, even in Bypass.
    let lc = command.to_lowercase();
    let user_denied = sec.denied_commands.iter().map(String::as_str);
    for pattern in HARD_DENIED.iter().copied().chain(user_denied) {
        if !pattern.is_empty() && lc.contains(&pattern.to_lowercase()) {
            bail!("Command blocked by denylist (matched '{}')", pattern);
        }
    }

    match mode {
        AgentMode::Bypass | AgentMode::Edit => Ok(()),
        AgentMode::Plan => {
            // Redirection writes to files, which is not read-only.
            if command.contains('>') {
                bail!("Plan mode: output redirection (`>`) is not allowed");
            }
            // Command / process substitution runs nested commands that the
            // per-segment whitelist never sees (the shell evaluates them before
            // the outer program). `>(...)` is already caught by the `>` rule
            // above; block `$(...)`, backticks, and `<(...)` too.
            if command.contains("$(") || command.contains('`') || command.contains("<(") {
                bail!("Plan mode: command substitution is not allowed");
            }
            for segment in split_segments(command) {
                let seg = segment.trim();
                if seg.is_empty() {
                    continue;
                }
                if !is_readonly_segment(seg, sec) {
                    bail!(
                        "Plan mode: '{}' is not an allowed read-only command",
                        first_program(seg).unwrap_or_else(|| "?".to_string())
                    );
                }
            }
            Ok(())
        }
        AgentMode::Disabled => unreachable!("handled above"),
    }
}

/// Split a command into segments on shell control operators. Naive (does not
/// honour quoting) but conservative: it can only ever produce *more* segments
/// to check, never fewer, so it cannot be used to smuggle a command past the
/// Plan-mode whitelist.
fn split_segments(command: &str) -> impl Iterator<Item = &str> {
    command.split(['|', ';', '&', '\n'])
}

/// First token of a segment that is an actual program name — with leading
/// `VAR=value` assignments and `env` wrappers unwrapped (see
/// [`resolve_program`]), and any directory prefix stripped.
fn first_program(segment: &str) -> Option<String> {
    match resolve_program(segment) {
        Resolved::Program(prog, _) => Some(prog),
        _ => None,
    }
}

/// Is this token a `VAR=value` environment assignment prefix?
fn is_assignment(tok: &str) -> bool {
    tok.contains('=') && !tok.starts_with('-')
}

/// A segment resolved down to the program that will actually run.
enum Resolved {
    /// `<program> <rest…>` — the whitelist and subcommand checks judge these.
    Program(String, Vec<String>),
    /// Assignments only (`FOO=1 BAR=2`), or a wrapper reduced to its
    /// print-only form (`env`, `env -u VAR`) — nothing user-chosen executes.
    Nothing,
    /// A wrapper form the checker refuses to interpret (unknown `env` flag):
    /// reject rather than guess.
    Opaque,
}

/// Find the program a segment executes, unwrapping `VAR=value` prefixes and
/// `env` wrappers. `env <prog> <args>` EXECUTES `<prog>`, so the whitelist
/// must judge the inner program — `env rm -rf x` must not pass just because
/// `env` itself is whitelisted. Chained wrappers (`env FOO=1 env -i prog`)
/// unwrap step by step; an unrecognized `env` flag is an `Opaque` reject
/// (Plan mode favors safety over convenience).
fn resolve_program(segment: &str) -> Resolved {
    let mut tokens: Vec<&str> = segment.split_whitespace().collect();
    loop {
        match tokens.first().copied() {
            Some(t) if is_assignment(t) => {
                tokens.remove(0);
            }
            Some("env") => {
                tokens.remove(0);
                while let Some(&t) = tokens.first() {
                    if is_assignment(t) {
                        tokens.remove(0);
                    } else if t == "-u" || t == "--unset" {
                        // `-u` consumes the next token (the variable name).
                        tokens.remove(0);
                        if !tokens.is_empty() {
                            tokens.remove(0);
                        }
                    } else if t == "-i" || t == "--ignore-environment" || t == "-"
                        || t == "-0" || t == "--null"
                    {
                        tokens.remove(0);
                    } else if t == "--" {
                        tokens.remove(0);
                        break;
                    } else if t.starts_with("--") && t.contains('=') {
                        tokens.remove(0); // `--VAR=value` form
                    } else if t.starts_with('-') {
                        return Resolved::Opaque; // unknown env flag — refuse to guess
                    } else {
                        break; // the program env will execute
                    }
                }
            }
            _ => break,
        }
    }
    match tokens.first() {
        Some(prog) => Resolved::Program(
            basename(prog).to_string(),
            tokens[1..].iter().map(|s| s.to_string()).collect(),
        ),
        None => Resolved::Nothing,
    }
}

fn basename(token: &str) -> &str {
    token.rsplit('/').next().unwrap_or(token)
}

fn is_readonly_segment(segment: &str, sec: &SecurityConfig) -> bool {
    let (prog, rest) = match resolve_program(segment) {
        // A wrapper we can't interpret (unknown `env` flag) could still exec
        // something — reject.
        Resolved::Opaque => return false,
        // Assignments only / print-only wrapper: nothing user-chosen runs.
        Resolved::Nothing => return true,
        Resolved::Program(prog, rest) => (prog, rest),
    };

    if !sec.readonly_commands.iter().any(|c| c == &prog) {
        return false;
    }

    // Tools that can both read and write require a read-only subcommand.
    // The subcommand is the first non-flag token after the program.
    let sub: Option<&str> = rest.iter().find(|t| !t.starts_with('-')).map(|t| basename(t));
    match prog.as_str() {
        // `git`'s dual-use subcommands (branch/tag/config/remote/reflog) WRITE
        // when given arguments, so they need arg-aware inspection, not a flat
        // subcommand whitelist.
        "git" => git_is_readonly(&rest),
        "cargo" => sub.is_none_or(|s| CARGO_RO.contains(&s)),
        "npm" => matches!(sub, Some(s) if NPM_RO.contains(&s)),
        // Whitelisted, but each can write or run other commands via specific
        // flags/builtins — allow only when used purely for reading.
        "find" => find_is_readonly(segment),
        "sed" => !sed_in_place(segment) && !sed_writes_file(segment),
        // `sort -o FILE` writes a file without shell redirection.
        "sort" => !sort_writes(segment),
        "awk" | "gawk" | "mawk" => !segment.contains("system("),
        // `env` never reaches here: `resolve_program` unwraps it (either down
        // to the inner program or to `Nothing`). If a user whitelists some
        // other exec-style wrapper (`nohup`, `xargs`…), that stays their call.
        _ => true,
    }
}

/// Is this `git` invocation read-only? `rest` is every token after `git`.
///
/// Pure-read subcommands (`GIT_PURE_RO`) always pass. The dual-use ones —
/// `branch`, `tag`, `config`, `remote`, `reflog` — only read in their
/// listing/query form; with a write flag or a positional that names a new
/// ref/value they mutate repo state, which Plan mode must reject. When a form is
/// ambiguous we err toward rejection (Plan mode favors safety over convenience).
fn git_is_readonly(rest: &[String]) -> bool {
    let Some(sub_pos) = rest.iter().position(|t| !t.starts_with('-')) else {
        return false; // bare `git` / only flags — nothing to read, deny
    };
    let sub = basename(&rest[sub_pos]);
    let after: Vec<&str> = rest[sub_pos + 1..].iter().map(|t| t.as_str()).collect();

    if GIT_PURE_RO.contains(&sub) {
        return true;
    }
    match sub {
        "branch" => git_branch_or_tag_ro(&after, GIT_BRANCH_WRITE_FLAGS),
        "tag" => git_branch_or_tag_ro(&after, GIT_TAG_WRITE_FLAGS),
        "config" => git_config_ro(&after),
        "remote" => git_remote_ro(&after),
        "reflog" => git_reflog_ro(&after),
        _ => false,
    }
}

const GIT_BRANCH_WRITE_FLAGS: &[&str] = &[
    "-d", "-D", "--delete", "-m", "-M", "--move", "-c", "-C", "--copy",
];
const GIT_TAG_WRITE_FLAGS: &[&str] = &[
    "-d", "--delete", "-a", "--annotate", "-s", "--sign", "-m", "--message",
    "-F", "--file", "-e", "--edit", "-f", "--force",
];

/// `git branch` / `git tag`: read-only only when *listing* — no write flag and
/// no positional (a positional names a ref to create).
fn git_branch_or_tag_ro(after: &[&str], write_flags: &[&str]) -> bool {
    let has_write_flag = after.iter().any(|t| write_flags.contains(t));
    let has_positional = after.iter().any(|t| !t.starts_with('-'));
    !has_write_flag && !has_positional
}

/// `git config`: reading a value (`--get`/`--list`/a single key) is fine;
/// setting (`key value`, `--unset`, `--add`, …) is a write.
fn git_config_ro(after: &[&str]) -> bool {
    const WRITE: &[&str] = &[
        "--unset", "--unset-all", "--add", "--replace-all", "--rename-section",
        "--remove-section", "-e", "--edit",
    ];
    if after.iter().any(|t| WRITE.contains(t)) {
        return false;
    }
    const READ: &[&str] = &[
        "--get", "--get-all", "--get-regexp", "--get-urlmatch", "--list", "-l",
        "--get-color", "--get-colorbool",
    ];
    if after.iter().any(|t| READ.contains(t)) {
        return true;
    }
    // No explicit read/write flag: `git config key` reads, `git config key value`
    // (two positionals) writes.
    after.iter().filter(|t| !t.starts_with('-')).count() <= 1
}

/// `git remote`: bare/`-v`/`show`/`get-url` list; add/remove/rename/set-* mutate.
fn git_remote_ro(after: &[&str]) -> bool {
    matches!(
        after.iter().find(|t| !t.starts_with('-')).map(|t| basename(t)),
        None | Some("show") | Some("get-url")
    )
}

/// `git reflog`: bare/`show`/`exists` read; `expire`/`delete` mutate.
fn git_reflog_ro(after: &[&str]) -> bool {
    matches!(
        after.iter().find(|t| !t.starts_with('-')).map(|t| basename(t)),
        None | Some("show") | Some("exists")
    )
}

/// `find` action predicates that write files or run commands — disallowed in
/// read-only mode (`-printf`/`-print` to stdout stay allowed).
const FIND_WRITE_ACTIONS: &[&str] = &[
    "-exec", "-execdir", "-ok", "-okdir", "-delete", "-fprintf", "-fprint", "-fls",
];

fn find_is_readonly(segment: &str) -> bool {
    !segment
        .split_whitespace()
        .any(|t| FIND_WRITE_ACTIONS.contains(&t))
}

/// `sed -i` / `--in-place` edits files in place — a write.
fn sed_in_place(segment: &str) -> bool {
    segment.split_whitespace().any(|t| {
        t == "-i" || t.starts_with("-i") || t == "--in-place" || t.starts_with("--in-place=")
    })
}

/// Does this sed segment write a file via the `w` / `W` script command?
///
/// `w FILE`, `s/x/y/w FILE`, `/re/w FILE`, `2w FILE` all write matched lines
/// to a file with no `-i` and no shell redirection — invisible to every other
/// check. `-f`/`--file` loads a script from a file whose content the checker
/// cannot see, so it is rejected on sight too.
fn sed_writes_file(segment: &str) -> bool {
    let toks: Vec<&str> = segment.split_whitespace().collect();
    if toks.iter().any(|t| *t == "-f" || *t == "--file" || t.starts_with("--file=")) {
        return true;
    }
    toks.iter().any(|t| {
        let script = if let Some(rest) = t.strip_prefix("--expression=") {
            rest // `--expression=SCRIPT` carries the script inline
        } else if t.starts_with('-') {
            return false; // an option flag, not a script
        } else {
            t
        };
        sed_script_has_w(script)
    })
}

/// Standalone `w`/`W` command detection inside one sed script token.
///
/// Only a `w` delimited LIKE a command counts: preceded by the token start, a
/// `/`, a digit (line-address `2w`), `;`, `}` or a quote, AND followed by the
/// token end, whitespace or a quote. A `w` delimited on BOTH sides — e.g. the
/// replacement text in `s/o/w/g` — is a literal, not the write command.
fn sed_script_has_w(script: &str) -> bool {
    let b = script.as_bytes();
    for (i, &c) in b.iter().enumerate() {
        if c != b'w' && c != b'W' {
            continue;
        }
        let prev_ok = i == 0
            || matches!(b[i - 1], b'/' | b';' | b'}' | b'\'' | b'"')
            || b[i - 1].is_ascii_digit();
        let next_ok = i + 1 == b.len() || matches!(b[i + 1], b' ' | b'\t' | b'\'' | b'"');
        if prev_ok && next_ok {
            return true;
        }
    }
    false
}

/// `sort -o FILE` / `--output=FILE` writes a file — a write without shell
/// redirection. Clustered short flags (`-ro FILE`) count too: no other `sort`
/// short option contains a bare `o`, so a single-dash token with an `o` is
/// treated as carrying `-o`.
fn sort_writes(segment: &str) -> bool {
    segment.split_whitespace().any(|t| {
        t == "--output"
            || t.starts_with("--output=")
            || t.starts_with("-o")
            || (t.starts_with('-') && !t.starts_with("--") && t.len() > 1 && t.contains('o'))
    })
}

/// Check whether a path may be read or written under the current policy.
pub fn check_path_allowed(path: &str, sec: &SecurityConfig) -> Result<()> {
    let normalized = normalize(path);

    // Denylist takes precedence and always applies.
    for denied in &sec.denied_paths {
        if normalized.starts_with(normalize(denied)) {
            bail!("Path denied by policy: {}", path);
        }
    }

    // Empty allow list means everything (not already denied) is permitted.
    if sec.allowed_paths.is_empty() {
        return Ok(());
    }
    for allowed in &sec.allowed_paths {
        if normalized.starts_with(normalize(allowed)) {
            return Ok(());
        }
    }
    bail!("Path not in allowed list: {}", path)
}

/// Lexically normalize a path: resolve `.`/`..` and make it absolute against
/// the current working directory WITHOUT touching the filesystem (so it works
/// for write targets that don't exist yet, and `..` can't escape the lists).
fn normalize(path: &str) -> PathBuf {
    let p = Path::new(path);
    let mut out = if p.is_absolute() {
        PathBuf::new()
    } else {
        std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/"))
    };

    for comp in p.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            Component::RootDir => out = PathBuf::from("/"),
            Component::Prefix(prefix) => out = PathBuf::from(prefix.as_os_str()),
            Component::Normal(c) => out.push(c),
        }
    }
    out
}

/// Enforce the configured maximum file size (0 = unlimited).
pub fn check_size(bytes: u64, sec: &SecurityConfig) -> Result<()> {
    if sec.max_file_size > 0 && bytes > sec.max_file_size {
        bail!(
            "File size {} bytes exceeds limit of {} bytes",
            bytes,
            sec.max_file_size
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sec() -> SecurityConfig {
        SecurityConfig::default()
    }

    #[test]
    fn plan_allows_readonly() {
        let s = sec();
        assert!(check_command_allowed("ls -la /tmp", AgentMode::Plan, &s).is_ok());
        assert!(check_command_allowed("cat foo.txt | grep bar", AgentMode::Plan, &s).is_ok());
        assert!(check_command_allowed("git status", AgentMode::Plan, &s).is_ok());
        assert!(check_command_allowed("LANG=C grep x f", AgentMode::Plan, &s).is_ok());
    }

    #[test]
    fn plan_blocks_writes() {
        let s = sec();
        assert!(check_command_allowed("rm file", AgentMode::Plan, &s).is_err());
        assert!(check_command_allowed("git commit -m x", AgentMode::Plan, &s).is_err());
        assert!(check_command_allowed("echo hi > f", AgentMode::Plan, &s).is_err());
        assert!(check_command_allowed("ls | rm -rf foo", AgentMode::Plan, &s).is_err());
    }

    #[test]
    fn plan_blocks_command_substitution() {
        // The outer program is whitelisted, but the shell evaluates the nested
        // command first — so these must be rejected in read-only mode.
        let s = sec();
        assert!(check_command_allowed("echo $(touch f)", AgentMode::Plan, &s).is_err());
        assert!(check_command_allowed("echo `touch f`", AgentMode::Plan, &s).is_err());
        assert!(check_command_allowed("cat <(touch f)", AgentMode::Plan, &s).is_err());
        // A normal variable expansion is still fine (not a command substitution).
        assert!(check_command_allowed("echo ${HOME}", AgentMode::Plan, &s).is_ok());
        // Edit/Bypass are unaffected by this read-only-only restriction.
        assert!(check_command_allowed("echo $(date)", AgentMode::Edit, &s).is_ok());
    }

    #[test]
    fn plan_blocks_write_capable_whitelisted_tools() {
        let s = sec();
        // find: read-only traversal is fine; write/exec actions are not.
        assert!(check_command_allowed("find . -name '*.rs'", AgentMode::Plan, &s).is_ok());
        assert!(check_command_allowed("find . -printf '%p\\n'", AgentMode::Plan, &s).is_ok());
        assert!(check_command_allowed("find /tmp -exec touch {} ;", AgentMode::Plan, &s).is_err());
        assert!(check_command_allowed("find /tmp -delete", AgentMode::Plan, &s).is_err());
        assert!(check_command_allowed("find . -fprint out", AgentMode::Plan, &s).is_err());

        // sed: stream edit to stdout ok; in-place is a write.
        assert!(check_command_allowed("sed 's/a/b/' f", AgentMode::Plan, &s).is_ok());
        assert!(check_command_allowed("sed -i 's/a/b/' f", AgentMode::Plan, &s).is_err());
        assert!(check_command_allowed("sed -i.bak 's/a/b/' f", AgentMode::Plan, &s).is_err());

        // awk: text processing ok; system() runs a command.
        assert!(check_command_allowed("awk '{print $1}' f", AgentMode::Plan, &s).is_ok());
        assert!(check_command_allowed("awk 'BEGIN{system(\"touch f\")}'", AgentMode::Plan, &s).is_err());

        // Edit mode is unaffected.
        assert!(check_command_allowed("find /tmp -delete", AgentMode::Edit, &s).is_ok());
    }

    #[test]
    fn plan_allows_git_readonly_forms() {
        let s = sec();
        for cmd in [
            "git status",
            "git log --oneline",
            "git diff HEAD~1",
            "git show",
            "git grep needle",
            "git branch",            // list
            "git branch -a",         // list (read flag)
            "git branch -v",
            "git tag",               // list
            "git tag -l",
            "git config user.name",  // read a single key
            "git config --get user.email",
            "git config -l",
            "git remote",            // list
            "git remote -v",
            "git remote show origin",
            "git reflog",
            "git reflog show",
        ] {
            assert!(
                check_command_allowed(cmd, AgentMode::Plan, &s).is_ok(),
                "Plan mode should ALLOW read-only git: {cmd}"
            );
        }
    }

    #[test]
    fn plan_blocks_git_dual_use_writes() {
        // These all mutate repo state despite living under a once-"read-only"
        // subcommand — Plan mode must reject them.
        let s = sec();
        for cmd in [
            "git branch newfeature",         // create branch
            "git branch -d old",             // delete branch
            "git branch -m a b",             // rename branch
            "git tag v1.0",                  // create tag
            "git tag -d v1.0",               // delete tag
            "git tag -a v1 -m msg",          // create annotated tag
            "git config user.email evil@x",  // set config
            "git config --global user.name Bad",
            "git config --unset user.name",
            "git remote add origin http://x",
            "git remote remove origin",
            "git remote set-url origin http://y",
            "git reflog delete HEAD@{0}",
            "git reflog expire --all",
        ] {
            assert!(
                check_command_allowed(cmd, AgentMode::Plan, &s).is_err(),
                "Plan mode should BLOCK git write: {cmd}"
            );
        }
        // Edit mode is unaffected by the read-only tightening.
        assert!(check_command_allowed("git branch newfeature", AgentMode::Edit, &s).is_ok());
        assert!(check_command_allowed("git tag v1.0", AgentMode::Edit, &s).is_ok());
    }

    #[test]
    fn hard_denylist_applies_even_in_bypass() {
        let s = sec();
        assert!(check_command_allowed("rm -rf /", AgentMode::Bypass, &s).is_err());
        assert!(check_command_allowed("anything goes", AgentMode::Bypass, &s).is_ok());
    }

    #[test]
    fn edit_allows_writes_but_not_catastrophe() {
        let s = sec();
        assert!(check_command_allowed("rm file", AgentMode::Edit, &s).is_ok());
        assert!(check_command_allowed("mkfs.ext4 /dev/sdb", AgentMode::Edit, &s).is_err());
    }

    #[test]
    fn plan_blocks_env_wrapper_exec() {
        let s = sec();
        // `env <prog>` EXECUTES <prog> — the whitelist must judge the inner
        // program, not the wrapper.
        assert!(check_command_allowed("env rm -rf data", AgentMode::Plan, &s).is_err());
        assert!(check_command_allowed("env -i rm x", AgentMode::Plan, &s).is_err());
        assert!(check_command_allowed("env -u FOO rm x", AgentMode::Plan, &s).is_err());
        assert!(check_command_allowed("env FOO=1 env rm x", AgentMode::Plan, &s).is_err());
        assert!(check_command_allowed("env rm", AgentMode::Plan, &s).is_err());
        // Unknown env flag — refuse to guess what it executes.
        assert!(check_command_allowed("env --split-strings rm x", AgentMode::Plan, &s).is_err());
        // The legitimate read-only forms still pass…
        assert!(check_command_allowed("env", AgentMode::Plan, &s).is_ok());
        assert!(check_command_allowed("env LANG=C grep x f", AgentMode::Plan, &s).is_ok());
        assert!(check_command_allowed("env -u FOO", AgentMode::Plan, &s).is_ok());
        assert!(check_command_allowed("env -i", AgentMode::Plan, &s).is_ok());
        // …and Edit is unaffected.
        assert!(check_command_allowed("env rm x", AgentMode::Edit, &s).is_ok());
    }

    #[test]
    fn plan_blocks_sort_output_write() {
        let s = sec();
        assert!(check_command_allowed("sort input -o ~/.bashrc", AgentMode::Plan, &s).is_err());
        assert!(check_command_allowed("sort --output out f", AgentMode::Plan, &s).is_err());
        assert!(check_command_allowed("sort -ro out f", AgentMode::Plan, &s).is_err());
        assert!(check_command_allowed("sort -ofile f", AgentMode::Plan, &s).is_err());
        // Pure reads still pass.
        assert!(check_command_allowed("sort -n f", AgentMode::Plan, &s).is_ok());
        assert!(check_command_allowed("sort f | head", AgentMode::Plan, &s).is_ok());
        assert!(check_command_allowed("sort -u f", AgentMode::Plan, &s).is_ok());
    }

    #[test]
    fn plan_blocks_sed_w_write() {
        let s = sec();
        // The `w` script command writes matched lines to a file.
        assert!(check_command_allowed("sed 's/a/b/w /tmp/x' f", AgentMode::Plan, &s).is_err());
        assert!(check_command_allowed("sed 'w /tmp/x' f", AgentMode::Plan, &s).is_err());
        assert!(check_command_allowed("sed '/re/w out' f", AgentMode::Plan, &s).is_err());
        assert!(check_command_allowed("sed '2w out' f", AgentMode::Plan, &s).is_err());
        assert!(check_command_allowed("sed 's/a/b/W out' f", AgentMode::Plan, &s).is_err());
        assert!(check_command_allowed("sed -e 'w out' f", AgentMode::Plan, &s).is_err());
        assert!(check_command_allowed("sed --expression='w out' f", AgentMode::Plan, &s).is_err());
        // A script from a file is content the checker cannot see — reject.
        assert!(check_command_allowed("sed -f script.sed f", AgentMode::Plan, &s).is_err());
        // A `w` delimited on both sides is replacement text, not the command.
        assert!(check_command_allowed("sed 's/o/w/g' f", AgentMode::Plan, &s).is_ok());
        assert!(check_command_allowed("sed 's/a/bw/' f", AgentMode::Plan, &s).is_ok());
        assert!(check_command_allowed("sed -n '/w/p' f", AgentMode::Plan, &s).is_ok());
        assert!(check_command_allowed("sed 'y/ab/wd/' f", AgentMode::Plan, &s).is_ok());
        // Edit is unaffected.
        assert!(check_command_allowed("sed 's/a/b/w out' f", AgentMode::Edit, &s).is_ok());
    }

    #[test]
    fn path_traversal_cannot_escape_denylist() {
        let mut s = sec();
        s.denied_paths = vec!["/etc".to_string()];
        assert!(check_path_allowed("/etc/shadow", &s).is_err());
        assert!(check_path_allowed("/var/../etc/passwd", &s).is_err());
        assert!(check_path_allowed("/var/log/syslog", &s).is_ok());
    }

    #[test]
    fn allowlist_restricts() {
        let mut s = sec();
        s.denied_paths.clear();
        s.allowed_paths = vec!["/home/me/project".to_string()];
        assert!(check_path_allowed("/home/me/project/src/main.rs", &s).is_ok());
        assert!(check_path_allowed("/home/me/project/../secret", &s).is_err());
        assert!(check_path_allowed("/etc/hosts", &s).is_err());
    }

    #[test]
    fn size_limit() {
        let mut s = sec();
        s.max_file_size = 100;
        assert!(check_size(50, &s).is_ok());
        assert!(check_size(200, &s).is_err());
        s.max_file_size = 0;
        assert!(check_size(u64::MAX, &s).is_ok());
    }
}
