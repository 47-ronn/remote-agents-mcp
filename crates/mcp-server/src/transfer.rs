//! Host↔host file transfer: the progress registry and the receiver-side write.
//!
//! The bytes ride the ordinary peer command path (`relay_controller`), which
//! prefers the direct UDP channel and falls back to the relay — so there is no
//! bespoke UDP file protocol here. The *sender* orchestration lives in
//! `relay_controller` (it needs the connection's send primitives); this module
//! holds the shared progress store, the receiver write, and the checksum.

use crate::config::SecurityConfig;
use crate::safety;
use anyhow::{bail, Context, Result};
use base64::Engine;
use futures::stream::{FuturesUnordered, StreamExt};
use remote_agents_shared::{TransferState, TransferVia, TransferStatus};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::io::{Read, Seek, SeekFrom, Write};
use std::sync::{Mutex, RwLock};

/// How many transfer slices may be in flight at once. Stop-and-wait (window 1)
/// caps throughput at slice/round-trip; a small window overlaps the per-slice
/// round-trips for a large speedup without bursting so many UDP fragments that
/// the socket buffers overflow. The final (eof) slice is always sent alone.
const TRANSFER_WINDOW: usize = 32;

/// How many files a folder sync streams concurrently. One at a time pays the
/// per-file eof round-trip (hash + ack) serially, which dominates when a tree
/// has many small files; a small bound overlaps those round-trips without
/// exploding the socket buffers or the receiver's write parallelism.
pub const SYNC_PARALLEL_FILES: usize = 4;

/// How many finished transfers stay queryable. A long-lived node never
/// removed a `Done`/`Failed` entry, so the registry grew with every transfer
/// it ever ran; the oldest finished ones are dropped past this bound (an
/// in-flight transfer is never evicted).
const MAX_FINISHED_TRANSFERS: usize = 256;

/// In-memory registry of host↔host transfers this node initiated, polled via
/// `TransferGet`. Cheap to clone (shared `Arc` in `AgentState`).
#[derive(Default)]
pub struct TransferStore {
    inner: RwLock<HashMap<String, TransferStatus>>,
    /// Terminal transfers in completion order, oldest first (see
    /// [`MAX_FINISHED_TRANSFERS`]).
    finished: Mutex<VecDeque<String>>,
}

impl TransferStore {
    /// Register a new transfer of `total` bytes in the `Queued` state.
    pub fn start(&self, id: &str, total: u64) {
        self.inner.write().unwrap().insert(
            id.to_string(),
            TransferStatus {
                id: id.to_string(),
                state: TransferState::Queued,
                bytes: 0,
                total,
                files_done: 0,
                files_total: 0,
                error: None,
                via: TransferVia::Unknown,
            },
        );
    }

    /// Record which transport the transfer actually uses (observability: a
    /// sync silently crawling through the relay is visible in `transfer_get`).
    pub fn set_via(&self, id: &str, via: TransferVia) {
        if let Some(t) = self.inner.write().unwrap().get_mut(id) {
            t.via = via;
        }
    }

    /// Record progress (and flip to `Running`).
    pub fn progress(&self, id: &str, bytes: u64) {
        if let Some(t) = self.inner.write().unwrap().get_mut(id) {
            t.state = TransferState::Running;
            t.bytes = bytes;
        }
    }

    /// Set the aggregate totals once a folder sync has diffed and knows how many
    /// files (and bytes) it will transfer.
    pub fn set_totals(&self, id: &str, total_bytes: u64, files_total: u32) {
        if let Some(t) = self.inner.write().unwrap().get_mut(id) {
            t.total = total_bytes;
            t.files_total = files_total;
        }
    }

    /// Mark one file of a folder sync complete and accumulate its bytes (so the
    /// byte counter keeps climbing across files rather than resetting per file).
    pub fn file_done(&self, id: &str, file_bytes: u64) {
        if let Some(t) = self.inner.write().unwrap().get_mut(id) {
            t.state = TransferState::Running;
            t.files_done += 1;
            t.bytes = t.bytes.saturating_add(file_bytes);
        }
    }

    /// Mark the transfer complete.
    pub fn done(&self, id: &str) {
        if let Some(t) = self.inner.write().unwrap().get_mut(id) {
            t.state = TransferState::Done;
            t.bytes = t.total;
        }
        self.retain_recent(id);
    }

    /// Bound the finished history: record `id` as finished and, past
    /// [`MAX_FINISHED_TRANSFERS`], evict the oldest. The two locks are taken in
    /// sequence, never nested.
    fn retain_recent(&self, id: &str) {
        let evict = {
            let mut finished = self.finished.lock().unwrap();
            finished.push_back(id.to_string());
            if finished.len() > MAX_FINISHED_TRANSFERS {
                finished.pop_front()
            } else {
                None
            }
        };
        if let Some(old) = evict {
            self.inner.write().unwrap().remove(&old);
        }
    }

    /// Mark the transfer failed with a reason.
    pub fn fail(&self, id: &str, error: impl Into<String>) {
        if let Some(t) = self.inner.write().unwrap().get_mut(id) {
            t.state = TransferState::Failed;
            t.error = Some(error.into());
        }
        self.retain_recent(id);
    }

    /// Look up a transfer's status.
    pub fn get(&self, id: &str) -> Option<TransferStatus> {
        self.inner.read().unwrap().get(id).cloned()
    }
}

/// Write one received slice to `dest_path` at `offset` (the destination side of
/// `SendFileTo`). At `offset == 0` the file is created/truncated; later slices
/// seek and overwrite in place. On `eof`, the whole file is hashed and compared
/// to `expected_sha256`. Path access is policy-gated; the caller enforces write
/// mode. Blocking — call from `spawn_blocking`.
pub fn receive_chunk(
    dest_path: &str,
    offset: u64,
    bytes_b64: &str,
    eof: bool,
    expected_sha256: Option<&str>,
    sec: &SecurityConfig,
) -> Result<()> {
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(bytes_b64)
        .context("decode transfer chunk")?;
    // This is the WS/relay slice path (a `FileRecv` command over the relay), so
    // it is the one bounded by `max_transfer_size` (0 = unlimited). The last
    // slice's end equals the whole-file size, so the per-slice check caps the
    // total. The direct UDP path calls `receive_chunk_raw` and stays uncapped.
    if sec.max_transfer_size > 0 {
        let end = offset
            .checked_add(bytes.len() as u64)
            .ok_or_else(|| anyhow::anyhow!("transfer chunk offset overflow ({offset} + {})", bytes.len()))?;
        if end > sec.max_transfer_size {
            bail!("transfer exceeds limit of {} bytes", sec.max_transfer_size);
        }
    }
    receive_chunk_raw(dest_path, offset, &bytes, eof, expected_sha256, sec)
}

/// Like [`receive_chunk`] but takes the slice bytes RAW (already decrypted, no
/// base64) — used by the binary UDP file path. Blocking — call from spawn_blocking.
pub fn receive_chunk_raw(
    dest_path: &str,
    offset: u64,
    bytes: &[u8],
    eof: bool,
    expected_sha256: Option<&str>,
    sec: &SecurityConfig,
) -> Result<()> {
    safety::check_path_allowed(dest_path, sec)?;

    // `offset` is peer-supplied; compute the end with checked arithmetic so a
    // near-`u64::MAX` offset can't wrap and then `seek` to a colossal position
    // (which would balloon a sparse file and make the eof sha256 read run
    // effectively forever). This overflow guard is a safety invariant and stays
    // on every path. The whole-file `max_transfer_size` cap, by contrast, bounds
    // only the WS/relay path and lives in the base64 wrapper [`receive_chunk`];
    // the direct UDP receive ([`receive_chunk_raw`]) is uncapped so big files
    // ride the direct channel unbounded.
    let end = offset
        .checked_add(bytes.len() as u64)
        .ok_or_else(|| anyhow::anyhow!("transfer chunk offset overflow ({offset} + {})", bytes.len()))?;

    // Create any missing parent directories so nested destination paths work
    // (folder sync writes whole subtrees; `send_file` to a new nested path too).
    if let Some(parent) = std::path::Path::new(dest_path).parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("create parent dirs for {dest_path}"))?;
        }
    }

    // Order-independent: pipelined transfers deliver slices out of order, so we
    // create-without-truncate and seek to the slice's offset rather than relying
    // on offset 0 arriving first. The final (eof) slice trims any stale tail with
    // `set_len`, so a pre-existing larger file at `dest_path` is corrected.
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false) // explicit: out-of-order slices must not clobber each other
        .open(dest_path)
        .with_context(|| format!("open {dest_path}"))?;
    f.seek(SeekFrom::Start(offset))?;
    f.write_all(bytes)?;

    if eof {
        f.flush()?;
        // The eof slice is the last byte region, so `end` is the final file size:
        // truncate to it to drop any leftover tail from a previous/larger file.
        f.set_len(end)?;
        drop(f);
        if let Some(expected) = expected_sha256 {
            let actual = sha256_file(dest_path)?;
            if !actual.eq_ignore_ascii_case(expected) {
                bail!("sha256 mismatch (got {actual}, expected {expected})");
            }
        }
    }
    Ok(())
}

/// Stream a local file to a peer as a sequence of `FileRecv` commands, updating
/// `store` as it goes. Transport-agnostic: `send_chunk` delivers one `FileRecv`
/// to the destination and returns its reply (the caller supplies the WS/UDP
/// peer-send for its connection type). Slice lengths come from the known `size`
/// (so the base64'd chunk needn't report its raw length); the whole-file SHA-256
/// rides the final slice for end-to-end verification.
#[allow(clippy::too_many_arguments)]
pub async fn stream_file<F, Fut>(
    store: &TransferStore,
    src_path: &str,
    transfer_id: &str,
    sec: &SecurityConfig,
    chunk: u64,
    size: u64,
    send_slice: F,
) -> Result<()>
where
    // (offset, raw slice bytes, eof, whole-file sha on eof) -> Ok once the peer
    // acked it. The closure picks the transport encoding: raw bytes over a direct
    // UDP channel (no base64), base64 in a FileRecv command over the WS relay.
    F: Fn(u64, Vec<u8>, bool, Option<String>) -> Fut,
    Fut: Future<Output = Result<()>>,
{
    let sha = {
        let sp = src_path.to_string();
        tokio::task::spawn_blocking(move || sha256_file(&sp))
            .await
            .map_err(|e| anyhow::anyhow!("hash failed: {e}"))??
    };
    let chunk = chunk.max(1);

    // Read one RAW slice off disk (off the async runtime) — no base64; the
    // transport closure encodes as needed.
    let read_slice = |offset: u64, want: u64| {
        let (sp, sec2) = (src_path.to_string(), sec.clone());
        async move {
            tokio::task::spawn_blocking(move || crate::files::read_chunk_raw(&sp, offset, want, &sec2))
                .await
                .map_err(|e| anyhow::anyhow!("read chunk failed: {e}"))?
                .map(|(data, _)| data)
        }
    };

    // Pipeline every NON-final slice (bounded window), draining replies as they
    // complete so up to TRANSFER_WINDOW are in flight at once. Slices are written
    // by offset on the receiver, so out-of-order completion is fine.
    let mut inflight = FuturesUnordered::new();
    let mut sent = 0u64;
    let mut offset = 0u64;
    while offset < size {
        let want = chunk.min(size - offset);
        if offset + want >= size {
            break; // the final slice is sent after the loop
        }
        let data = read_slice(offset, want).await?;
        let fut = send_slice(offset, data, false, None);
        inflight.push(async move { (want, fut.await) });
        offset += want;
        if inflight.len() >= TRANSFER_WINDOW {
            let (w, res) = inflight.next().await.expect("window non-empty");
            res?;
            sent += w;
            store.progress(transfer_id, sent);
        }
    }
    while let Some((w, res)) = inflight.next().await {
        res?;
        sent += w;
        store.progress(transfer_id, sent);
    }

    // Final (eof) slice: carries the whole-file SHA and is sent ONLY after every
    // other slice is acked, so the receiver hashes a fully-written file.
    let want = size - offset; // 0 for an empty file
    let data = read_slice(offset, want).await?;
    send_slice(offset, data, true, Some(sha)).await?;
    sent += want;
    store.progress(transfer_id, sent);
    Ok(())
}

/// One file of a folder-sync plan, resolved for both ends.
#[derive(Debug, Clone)]
pub struct TreeFile {
    /// Absolute path on THIS host (the sync source).
    pub src: String,
    /// Absolute path on the DESTINATION host (joined with `/`).
    pub dest: String,
    /// Manifest-relative path (for error messages).
    pub rel: String,
    /// Size in bytes.
    pub size: u64,
}

/// Stream several files (a folder-sync plan) to a peer with bounded
/// parallelism: a tree of many small files no longer pays the per-file eof
/// round-trip (hash + ack) serially. Each file reuses [`stream_file`] with a
/// throwaway per-file id (its byte-level `progress` stays a no-op on the
/// folder status); folder-level progress is bumped via
/// [`TransferStore::file_done`] as files complete. The first error fails the
/// sync — in-flight files are drained (bounded partial writes) and no further
/// files are started.
pub async fn stream_tree<F, Fut>(
    store: &TransferStore,
    transfer_id: &str,
    files: Vec<TreeFile>,
    chunk: u64,
    sec: &SecurityConfig,
    parallel: usize,
    send_slice: F,
) -> Result<()>
where
    // (file, offset, raw slice, eof, whole-file sha on eof) -> Ok once the peer
    // acked it. The closure picks the transport per call; it must be `Fn`
    // because several file futures call it concurrently.
    F: Fn(&TreeFile, u64, Vec<u8>, bool, Option<String>) -> Fut,
    Fut: Future<Output = Result<()>>,
{
    let parallel = parallel.max(1);
    let mut pending = files.into_iter();
    let mut inflight = FuturesUnordered::new();
    let mut first_err: Option<anyhow::Error> = None;

    loop {
        // Refill the window while there is room and nothing has failed yet.
        while first_err.is_none() && inflight.len() < parallel {
            let Some(f) = pending.next() else { break };
            let file_tid = uuid::Uuid::new_v4().to_string(); // throwaway, as in the serial loop
            let send = &send_slice;
            inflight.push(async move {
                let res = stream_file(
                    store,
                    &f.src,
                    &file_tid,
                    sec,
                    chunk,
                    f.size,
                    // The per-file closure carries this file's dest path.
                    |offset, raw, eof, sha| send(&f, offset, raw, eof, sha),
                )
                .await;
                (f, res)
            });
        }
        if inflight.is_empty() {
            break;
        }
        let (file, res) = inflight.next().await.expect("window non-empty");
        match res {
            Ok(()) => store.file_done(transfer_id, file.size),
            Err(e) => {
                if first_err.is_none() {
                    first_err = Some(e.context(format!("sync file {}", file.rel)));
                }
            }
        }
    }

    match first_err {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

/// Lowercase-hex SHA-256 of a whole file (streamed, constant memory).
pub fn sha256_file(path: &str) -> Result<String> {
    let mut f = std::fs::File::open(path).with_context(|| format!("open {path}"))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex(&hasher.finalize()))
}

fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sec() -> SecurityConfig {
        SecurityConfig::default()
    }

    fn b64(bytes: &[u8]) -> String {
        base64::engine::general_purpose::STANDARD.encode(bytes)
    }

    #[test]
    fn store_tracks_lifecycle() {
        let s = TransferStore::default();
        s.start("t1", 100);
        assert_eq!(s.get("t1").unwrap().state, TransferState::Queued);
        s.progress("t1", 40);
        let p = s.get("t1").unwrap();
        assert_eq!(p.state, TransferState::Running);
        assert_eq!(p.bytes, 40);
        s.done("t1");
        let d = s.get("t1").unwrap();
        assert_eq!(d.state, TransferState::Done);
        assert_eq!(d.bytes, 100);
        s.fail("t1", "boom");
        assert_eq!(s.get("t1").unwrap().state, TransferState::Failed);
    }

    #[test]
    fn receive_creates_missing_parent_dirs() {
        let dir = tempfile::tempdir().unwrap();
        // Nested destination whose parent dirs don't exist yet (folder sync).
        let dest = dir.path().join("a/b/c/file.bin");
        let dest_s = dest.to_string_lossy().into_owned();
        let data = b"nested write";
        receive_chunk_raw(&dest_s, 0, data, true, None, &sec()).unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), data);
    }

    #[test]
    fn file_done_accumulates_across_files() {
        let s = TransferStore::default();
        s.start("sync", 0);
        s.set_totals("sync", 300, 3);
        s.file_done("sync", 100);
        s.file_done("sync", 100);
        let p = s.get("sync").unwrap();
        assert_eq!(p.files_done, 2);
        assert_eq!(p.files_total, 3);
        assert_eq!(p.bytes, 200);
        assert_eq!(p.state, TransferState::Running);
    }

    #[test]
    fn receive_reassembles_chunks_and_verifies_sha() {
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("out.bin");
        let dp = dest.to_string_lossy().to_string();

        // Binary payload across two chunks.
        let data: Vec<u8> = (0u8..=255).cycle().take(700).collect();
        let sha = {
            let mut h = Sha256::new();
            h.update(&data);
            hex(&h.finalize())
        };

        receive_chunk(&dp, 0, &b64(&data[0..400]), false, None, &sec()).unwrap();
        receive_chunk(&dp, 400, &b64(&data[400..700]), true, Some(&sha), &sec()).unwrap();

        assert_eq!(std::fs::read(&dest).unwrap(), data);
    }

    #[test]
    fn receive_rejects_sha_mismatch() {
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("out.bin");
        let dp = dest.to_string_lossy().to_string();
        let r = receive_chunk(&dp, 0, &b64(b"hello"), true, Some("deadbeef"), &sec());
        assert!(r.is_err());
    }

    // A peer-supplied `offset` near u64::MAX must not wrap past the size guard.
    // Without checked arithmetic this would seek to a colossal position and
    // balloon a sparse file; here it must be rejected before any file is touched.
    #[test]
    fn receive_rejects_overflowing_offset() {
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("out.bin");
        let dp = dest.to_string_lossy().to_string();

        let r = receive_chunk(&dp, u64::MAX, &b64(b"x"), false, None, &sec());
        assert!(r.is_err(), "overflowing offset must be rejected");
        // The guard runs before any open/seek, so no file is created.
        assert!(!dest.exists(), "no file should be created on a rejected chunk");
    }

    // An in-range offset whose end exceeds the configured limit is rejected by
    // the size guard (the non-overflowing sibling of the case above).
    #[test]
    fn receive_rejects_over_limit_offset() {
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("out.bin");
        let dp = dest.to_string_lossy().to_string();

        let mut cfg = sec();
        cfg.max_transfer_size = 1024;
        let r = receive_chunk(&dp, 1024, &b64(b"x"), false, None, &cfg);
        assert!(r.is_err(), "offset past the limit must be rejected");
        assert!(!dest.exists());
    }

    // Pipe stream_file's FileRecv chunks straight into the receiver (the closure
    // stands in for the network), so the whole sender→receiver core is exercised
    // without a relay.
    async fn round_trip(data: &[u8], chunk: u64) -> Vec<u8> {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("src.bin");
        let dst = dir.path().join("dst.bin");
        std::fs::write(&src, data).unwrap();

        let mut cfg = sec();
        cfg.transfer_chunk_size = chunk;
        let store = TransferStore::default();
        store.start("t", data.len() as u64);

        // The closure writes each raw slice straight to the dest (stands in for
        // the binary UDP path), so it only needs the dest path + security config.
        let dst_s = dst.to_string_lossy().to_string();
        let cfg_recv = cfg.clone();
        let dst_recv = dst_s.clone();
        let send = move |offset: u64, raw: Vec<u8>, eof: bool, sha: Option<String>| {
            let (cfg, dst) = (cfg_recv.clone(), dst_recv.clone());
            async move {
                receive_chunk_raw(&dst, offset, &raw, eof, sha.as_deref(), &cfg)?;
                Ok(())
            }
        };

        stream_file(
            &store,
            &src.to_string_lossy(),
            "t",
            &cfg,
            chunk,
            data.len() as u64,
            send,
        )
        .await
        .unwrap();

        assert_eq!(
            store.get("t").unwrap().bytes,
            data.len() as u64,
            "progress should reach total"
        );
        std::fs::read(&dst).unwrap()
    }

    #[tokio::test]
    async fn stream_file_round_trips_binary_across_many_chunks() {
        // 5000 bytes of non-UTF8 data, 1 KiB chunks → 5 chunks.
        let data: Vec<u8> = (0u8..=255).cycle().take(5000).collect();
        assert_eq!(round_trip(&data, 1024).await, data);
    }

    #[tokio::test]
    async fn stream_file_round_trips_exact_multiple_and_empty() {
        // Size an exact multiple of the chunk (no short final slice).
        let data: Vec<u8> = (0u8..=255).cycle().take(2048).collect();
        assert_eq!(round_trip(&data, 1024).await, data);
        // Empty file → a single eof slice; receiver writes an empty file.
        assert_eq!(round_trip(b"", 1024).await, Vec::<u8>::new());
    }

    // Host↔host transfer (the direct-UDP raw path) is NOT bounded by
    // `max_transfer_size` — that cap applies only to the WS/relay base64 path.
    // A file far larger than the cap must round-trip cleanly. This is the
    // regression guard for the 1.9 GB `send_file` that failed at the source's
    // `read_chunk_raw` with "exceeds transfer limit".
    #[tokio::test]
    async fn stream_file_ignores_transfer_cap_on_raw_path() {
        // The receiver of `round_trip` uses `receive_chunk_raw` (the UDP path);
        // the sender reads via `read_chunk_raw`. Both are uncapped now.
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("big.bin");
        let dst = dir.path().join("big.out");
        // 4000 bytes, cap of 100 — nearly 40× over the limit.
        let data: Vec<u8> = (0u8..=255).cycle().take(4000).collect();
        std::fs::write(&src, &data).unwrap();

        let mut cfg = sec();
        cfg.max_transfer_size = 100;
        cfg.transfer_chunk_size = 512;
        let store = TransferStore::default();
        store.start("big", data.len() as u64);

        let (cfg_recv, dst_recv) = (cfg.clone(), dst.to_string_lossy().to_string());
        let send = move |offset: u64, raw: Vec<u8>, eof: bool, sha: Option<String>| {
            let (cfg, dst) = (cfg_recv.clone(), dst_recv.clone());
            async move {
                receive_chunk_raw(&dst, offset, &raw, eof, sha.as_deref(), &cfg)?;
                Ok(())
            }
        };
        stream_file(&store, &src.to_string_lossy(), "big", &cfg, 512, data.len() as u64, send)
            .await
            .expect("large host↔host transfer must ignore the WS cap");
        assert_eq!(std::fs::read(&dst).unwrap(), data);
    }

    // The base64 wrapper IS the WS path, so it still enforces the cap — a file
    // over `max_transfer_size` is rejected before any bytes are written.
    #[test]
    fn receive_chunk_base64_still_enforces_cap() {
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("capped.bin");
        let dp = dest.to_string_lossy().to_string();
        let mut cfg = sec();
        cfg.max_transfer_size = 8;
        // A slice whose end (offset 0 + 16 bytes) exceeds the 8-byte cap.
        let r = receive_chunk(&dp, 0, &b64(&[0u8; 16]), false, None, &cfg);
        assert!(r.is_err(), "WS base64 path must still honor max_transfer_size");
        assert!(!dest.exists());
    }

    // stream_tree: several files through the same in-memory pipeline with
    // bounded parallelism — every file must round-trip and the folder counters
    // must reflect each completed file.
    #[tokio::test]
    async fn stream_tree_round_trips_files_concurrently() {
        let dir = tempfile::tempdir().unwrap();
        let mut tree = Vec::new();
        let mut want = Vec::new();
        for i in 0..7usize {
            let data: Vec<u8> = (0..=255).cycle().take(1000 * i + 37).collect();
            let src = dir.path().join(format!("src-{i}.bin"));
            std::fs::write(&src, &data).unwrap();
            tree.push(TreeFile {
                src: src.to_string_lossy().into_owned(),
                dest: dir.path().join(format!("dst-{i}.bin")).to_string_lossy().into_owned(),
                rel: format!("{i}.bin"),
                size: data.len() as u64,
            });
            want.push(data);
        }

        let cfg = sec();
        let total: u64 = tree.iter().map(|f| f.size).sum();
        let store = TransferStore::default();
        store.start("t", total);
        store.set_totals("t", total, tree.len() as u32);

        // Stand-in for the network: each slice is written straight to its
        // file's own dest (the closure routes by the TreeFile it's handed).
        let cfg_recv = cfg.clone();
        let send = move |f: &TreeFile, offset: u64, raw: Vec<u8>, eof: bool, sha: Option<String>| {
            let (cfg, dest) = (cfg_recv.clone(), f.dest.clone());
            async move {
                receive_chunk_raw(&dest, offset, &raw, eof, sha.as_deref(), &cfg)?;
                Ok(())
            }
        };

        stream_tree(&store, "t", tree.clone(), 256, &cfg, 4, send)
            .await
            .expect("all files stream");

        for (f, data) in tree.iter().zip(&want) {
            assert_eq!(&std::fs::read(&f.dest).unwrap(), data, "file {} body", f.rel);
        }
        let st = store.get("t").unwrap();
        assert_eq!(st.files_done, tree.len() as u32);
        assert_eq!(st.bytes, total);
    }

    // A failing file surfaces the error; files already in flight still drain
    // (bounded partial writes) and no further files start.
    #[tokio::test]
    async fn stream_tree_fails_fast_but_drains_in_flight_files() {
        let dir = tempfile::tempdir().unwrap();
        let mut tree = Vec::new();
        for i in 0..6usize {
            let data: Vec<u8> = (0..=255).cycle().take(2048).collect();
            let src = dir.path().join(format!("s{i}.bin"));
            std::fs::write(&src, &data).unwrap();
            tree.push(TreeFile {
                src: src.to_string_lossy().into_owned(),
                dest: dir.path().join(format!("d{i}.bin")).to_string_lossy().into_owned(),
                rel: if i == 1 { "bad.bin".into() } else { format!("{i}.bin") },
                size: data.len() as u64,
            });
        }

        let cfg = sec();
        let store = TransferStore::default();
        store.start("t", 0);

        let cfg_recv = cfg.clone();
        let send = move |f: &TreeFile, offset: u64, raw: Vec<u8>, eof: bool, sha: Option<String>| {
            let (cfg, dest, rel) = (cfg_recv.clone(), f.dest.clone(), f.rel.clone());
            async move {
                if rel == "bad.bin" {
                    anyhow::bail!("simulated wire failure");
                }
                receive_chunk_raw(&dest, offset, &raw, eof, sha.as_deref(), &cfg)?;
                Ok(())
            }
        };

        let err = stream_tree(&store, "t", tree.clone(), 512, &cfg, 2, send)
            .await
            .expect_err("the bad file must fail the sync");
        assert!(err.to_string().contains("sync file bad.bin"), "got: {err}");

        let st = store.get("t").unwrap();
        assert!(
            (1..tree.len() as u32).contains(&st.files_done),
            "in-flight files drain, unstarted files never run: {} done",
            st.files_done
        );
        // The bad file's dest was never written.
        let bad = tree.iter().find(|f| f.rel == "bad.bin").unwrap();
        assert!(!std::path::Path::new(&bad.dest).exists());
    }

    /// A long-lived node keeps only the most recent finished transfers; an
    /// in-flight one is never evicted, and before the bound nothing is dropped.
    #[test]
    fn finished_history_is_bounded() {
        let store = TransferStore::default();
        for i in 0..MAX_FINISHED_TRANSFERS {
            let id = format!("t{i}");
            store.start(&id, 10);
            store.done(&id);
        }
        assert!(store.get("t0").is_some(), "at the bound exactly, nothing is evicted yet");

        // One still in flight while newer transfers finish…
        store.start("in-flight", 10);
        store.progress("in-flight", 5);
        // …and enough new finished ones to push the oldest entries out.
        for i in 0..50 {
            let id = format!("n{i}");
            store.start(&id, 10);
            store.fail(&id, "boom");
        }

        assert!(store.get("t0").is_none(), "the oldest finished transfer is evicted");
        assert!(store.get("t49").is_none());
        assert!(store.get("t50").is_some(), "the 50 newest of the first batch survive");
        assert!(store.get("n49").is_some());
        assert!(store.get("in-flight").is_some(), "an in-flight transfer is never evicted");
        assert!(matches!(store.get("in-flight").unwrap().state, TransferState::Running));
        let live = store.inner.read().unwrap().len();
        assert_eq!(live, MAX_FINISHED_TRANSFERS + 1, "bounded history + the in-flight one");
    }
}
