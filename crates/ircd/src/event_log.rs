//! Local append-only NDJSON event log for sidecars (see `docs/EVENT-LOG.md`).
//!
//! One record per accepted `PRIVMSG` / `NOTICE` / `TAGMSG`, plus `JOIN` / `PART` /
//! `KICK` membership records for SASL accounts. Sessions serialize a
//! record and hand the bytes to a dedicated writer thread over a bounded
//! channel (`try_send`), so no `Shared` lock is held across file I/O and no
//! blocking write runs on a Tokio worker. A full channel or a failed write
//! drops the record with a rate-limited warning; delivery never waits on it.

use std::collections::BTreeMap;
use std::fs;
use std::io::{ErrorKind, Write};
use std::os::unix::fs::{FileExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, SyncSender, TrySendError};
use std::thread::JoinHandle;

use anyhow::{bail, Context, Result};
use ircd_core::tags::{client_only_tag_payload, unescape_tag_value_lossy, unix_ms_to_rfc3339};
use serde::Serialize;
use tracing::warn;

use crate::fs_perms::{ensure_private_dir, is_world_or_group_accessible};

/// Record format version written in every line's `v` field.
pub const RECORD_VERSION: u8 = 1;

/// Records queued for the writer thread before new ones are dropped.
pub const QUEUE_CAP: usize = 4096;

/// Minimum spacing between repeated drop/failure warnings.
const WARN_INTERVAL_MS: i64 = 10_000;

/// One accepted message or membership change, borrowed from the session that
/// accepted it.
#[derive(Debug, Clone)]
pub struct EventRecord<'a> {
    pub ts_ms: i64,
    pub msgid: &'a str,
    pub command: &'a str,
    pub prefix: &'a str,
    pub account: Option<&'a str>,
    /// SASL account of the recipient connection for nick-target messages.
    pub target_account: Option<&'a str>,
    pub target: &'a str,
    pub text: &'a str,
    pub tags: &'a BTreeMap<String, String>,
}

#[derive(Serialize)]
struct WireRecord<'a> {
    v: u8,
    ts: String,
    msgid: &'a str,
    command: &'a str,
    prefix: &'a str,
    account: Option<&'a str>,
    target_account: Option<&'a str>,
    target: &'a str,
    text: &'a str,
    tags: &'a BTreeMap<String, String>,
}

impl EventRecord<'_> {
    /// Serialize to one NDJSON line including the trailing `\n`.
    pub fn to_line(&self) -> Vec<u8> {
        let wire = WireRecord {
            v: RECORD_VERSION,
            ts: unix_ms_to_rfc3339(self.ts_ms),
            msgid: self.msgid,
            command: self.command,
            prefix: self.prefix,
            account: self.account.filter(|a| !a.is_empty()),
            target_account: self.target_account.filter(|a| !a.is_empty()),
            target: self.target,
            text: self.text,
            tags: self.tags,
        };
        // Serializing plain strings / maps of strings cannot fail.
        let mut buf = serde_json::to_vec(&wire).unwrap_or_default();
        buf.push(b'\n');
        buf
    }
}

/// Client-only (`+`) tags from an inbound tag block as an object of unescaped
/// values. Missing / empty values become `""`; a repeated key keeps the last
/// value. Server tags (`msgid`, `label`, …) are not included.
pub fn client_tags_map(tags: Option<&str>) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let Some(block) = client_only_tag_payload(tags) else {
        return out;
    };
    for part in block.split(';') {
        let (key, raw) = part.split_once('=').unwrap_or((part, ""));
        // A lone trailing `\` is an invalid escape; IRCv3 says drop it.
        out.insert(key.to_string(), unescape_tag_value_lossy(raw));
    }
    out
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// True at most once per [`WARN_INTERVAL_MS`] per limiter.
fn warn_due(last: &AtomicI64, now: i64) -> bool {
    let prev = last.load(Ordering::Relaxed);
    if prev != i64::MIN && now.saturating_sub(prev) < WARN_INTERVAL_MS {
        return false;
    }
    last.compare_exchange(prev, now, Ordering::Relaxed, Ordering::Relaxed)
        .is_ok()
}

/// Handle to the running event-log writer. Shared by all sessions.
pub struct EventLog {
    tx: Option<SyncSender<Vec<u8>>>,
    thread: Option<JoinHandle<()>>,
    path: PathBuf,
    boot_ms: i64,
    seq: AtomicU64,
    dropped: AtomicU64,
    last_drop_warn: AtomicI64,
}

impl std::fmt::Debug for EventLog {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EventLog")
            .field("path", &self.path)
            .field("boot_ms", &self.boot_ms)
            .finish()
    }
}

impl EventLog {
    /// Open (or create `0600`) the log, take the single-writer lock, and start
    /// the writer thread. Fails, without chmod-ing anything into compliance, when
    /// the file is group/world-accessible, not a regular file, or locked.
    pub fn open(path: &Path) -> Result<Self> {
        let (file, torn_tail) = open_locked(path)?;
        Ok(Self::spawn(path, file, torn_tail))
    }

    fn spawn<W: Write + Send + 'static>(path: &Path, out: W, torn_tail: bool) -> Self {
        let (tx, rx) = sync_channel::<Vec<u8>>(QUEUE_CAP);
        let thread = std::thread::Builder::new()
            .name("event-log".into())
            .spawn(move || {
                let _ = run_writer(rx, out, torn_tail);
            })
            .ok();
        Self {
            tx: Some(tx),
            thread,
            path: path.to_path_buf(),
            boot_ms: now_ms(),
            seq: AtomicU64::new(0),
            dropped: AtomicU64::new(0),
            last_drop_warn: AtomicI64::new(i64::MIN),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Process start time (unix ms) used in `dse` msgids.
    pub fn boot_ms(&self) -> i64 {
        self.boot_ms
    }

    /// Records dropped because the writer queue was full or gone.
    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    /// Next `dse-{boot}-{seq}` msgid and the accept time in unix ms.
    pub fn next_dse(&self) -> (String, i64) {
        let seq = self.seq.fetch_add(1, Ordering::Relaxed) + 1;
        (format!("dse-{}-{seq}", self.boot_ms), now_ms())
    }

    /// Queue one record. Never blocks; drops (with a rate-limited warning) when
    /// the writer cannot keep up.
    pub fn write(&self, rec: &EventRecord<'_>) {
        self.send_line(rec.to_line());
    }

    fn send_line(&self, line: Vec<u8>) {
        let failed = match self.tx.as_ref() {
            Some(tx) => match tx.try_send(line) {
                Ok(()) => return,
                Err(TrySendError::Full(_)) => "queue full",
                Err(TrySendError::Disconnected(_)) => "writer gone",
            },
            None => "writer gone",
        };
        let total = self.dropped.fetch_add(1, Ordering::Relaxed) + 1;
        if warn_due(&self.last_drop_warn, now_ms()) {
            warn!(
                path = %self.path.display(),
                reason = failed,
                dropped_total = total,
                "event log record dropped"
            );
        }
    }
}

impl Drop for EventLog {
    fn drop(&mut self) {
        // Closing the channel lets the writer drain queued records and exit.
        self.tx.take();
        if let Some(h) = self.thread.take() {
            let _ = h.join();
        }
    }
}

/// Validate and open the log file. Returns the file and whether its current
/// content lacks a trailing `\n` (torn tail after a crash).
fn open_locked(path: &Path) -> Result<(fs::File, bool)> {
    if let Some(parent) = path.parent() {
        ensure_private_dir(parent)?;
    }
    match fs::symlink_metadata(path) {
        Ok(meta) => check_meta(path, &meta)?,
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(e).with_context(|| format!("stat {}", path.display())),
    }
    let file = fs::OpenOptions::new()
        .read(true)
        .append(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .with_context(|| format!("open event log {}", path.display()))?;
    // Re-check the opened descriptor (closes the stat/open race).
    let meta = file
        .metadata()
        .with_context(|| format!("fstat {}", path.display()))?;
    check_meta(path, &meta)?;
    lock_exclusive(&file, path)?;
    let len = meta.len();
    let torn_tail = if len == 0 {
        false
    } else {
        let mut last = [0u8; 1];
        file.read_exact_at(&mut last, len - 1)
            .with_context(|| format!("read tail {}", path.display()))?;
        last[0] != b'\n'
    };
    Ok((file, torn_tail))
}

fn check_meta(path: &Path, meta: &fs::Metadata) -> Result<()> {
    if !meta.file_type().is_file() {
        bail!(
            "event log {} is not a regular file; refuse to start",
            path.display()
        );
    }
    let mode = meta.permissions().mode() & 0o777;
    if is_world_or_group_accessible(mode) {
        bail!(
            "event log {} is group/world-accessible (mode {:o}); refuse to start (chmod 600 it)",
            path.display(),
            mode
        );
    }
    Ok(())
}

fn lock_exclusive(file: &fs::File, path: &Path) -> Result<()> {
    // SAFETY: `file` owns a valid open descriptor for the duration of the call;
    // flock does not retain the pointer-free fd argument beyond the call.
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        bail!(
            "event log {} is locked by another writer ({err}); refuse to start",
            path.display()
        );
    }
    Ok(())
}

/// Counters from one writer run (returned for tests).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct WriterStats {
    pub written: u64,
    pub failed: u64,
}

/// Writer loop: one `write` per record, lone `\n` before the first record when
/// the file had a torn tail. A failed write drops the record and warns
/// (rate-limited); a short write marks the tail torn so the next record starts
/// on a fresh line.
fn run_writer<W: Write>(rx: Receiver<Vec<u8>>, mut out: W, mut torn_tail: bool) -> WriterStats {
    let mut stats = WriterStats::default();
    let last_warn = AtomicI64::new(i64::MIN);
    while let Ok(line) = rx.recv() {
        let buf = if torn_tail {
            let mut b = Vec::with_capacity(line.len() + 1);
            b.push(b'\n');
            b.extend_from_slice(&line);
            b
        } else {
            line
        };
        let res = loop {
            match out.write(&buf) {
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                other => break other,
            }
        };
        let err = match res {
            Ok(n) if n == buf.len() => {
                torn_tail = false;
                stats.written += 1;
                continue;
            }
            Ok(n) => {
                if n > 0 {
                    torn_tail = true;
                }
                format!("short write ({n} of {} bytes)", buf.len())
            }
            Err(e) => e.to_string(),
        };
        stats.failed += 1;
        if warn_due(&last_warn, now_ms()) {
            warn!(
                error = %err,
                failed_total = stats.failed,
                "event log write failed; record dropped"
            );
        }
    }
    stats
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use tempfile::tempdir;

    fn rec<'a>(tags: &'a BTreeMap<String, String>, account: Option<&'a str>) -> EventRecord<'a> {
        EventRecord {
            ts_ms: 1_798_470_245_123,
            msgid: "dse-1-1",
            command: "PRIVMSG",
            prefix: "bob!bob@dsc.local",
            account,
            target_account: None,
            target: "alice",
            text: "got a \"minute\"?",
            tags,
        }
    }

    fn mode_of(p: &Path) -> u32 {
        fs::metadata(p).unwrap().permissions().mode() & 0o777
    }

    #[test]
    fn record_line_shape() {
        let tags = BTreeMap::new();
        let line = rec(&tags, None).to_line();
        assert_eq!(*line.last().unwrap(), b'\n');
        assert_eq!(line.iter().filter(|b| **b == b'\n').count(), 1);
        let v: serde_json::Value = serde_json::from_slice(&line).unwrap();
        assert_eq!(v["v"], 1);
        assert_eq!(v["ts"], unix_ms_to_rfc3339(1_798_470_245_123));
        assert_eq!(v["msgid"], "dse-1-1");
        assert_eq!(v["command"], "PRIVMSG");
        assert_eq!(v["prefix"], "bob!bob@dsc.local");
        assert!(v["account"].is_null());
        assert!(v["target_account"].is_null());
        assert_eq!(v["target"], "alice");
        assert_eq!(v["text"], "got a \"minute\"?");
        assert!(v["tags"].as_object().unwrap().is_empty());
        assert_eq!(v.as_object().unwrap().len(), 10);
    }

    #[test]
    fn record_account_and_empty_account() {
        let tags = BTreeMap::new();
        let v: serde_json::Value =
            serde_json::from_slice(&rec(&tags, Some("alice")).to_line()).unwrap();
        assert_eq!(v["account"], "alice");
        let v: serde_json::Value = serde_json::from_slice(&rec(&tags, Some("")).to_line()).unwrap();
        assert!(v["account"].is_null(), "never the empty string");
    }

    #[test]
    fn record_target_account_and_empty_target_account() {
        let tags = BTreeMap::new();
        let mut r = rec(&tags, Some("bob"));
        r.target_account = Some("alice");
        let v: serde_json::Value = serde_json::from_slice(&r.to_line()).unwrap();
        assert_eq!(v["target_account"], "alice");
        assert_eq!(v["v"], 1, "additive field keeps v = 1");
        r.target_account = Some("");
        let v: serde_json::Value = serde_json::from_slice(&r.to_line()).unwrap();
        assert!(v["target_account"].is_null(), "never the empty string");
    }

    #[test]
    fn tags_map_unescapes_and_filters() {
        let m = client_tags_map(Some(
            "+draft/reply=dsc42;label=x;msgid=evil;+draft/react=a\\sb\\:c;+flag;+empty=;+dup=1;+dup=2;+bad=x\\",
        ));
        assert_eq!(m.get("+draft/reply").map(String::as_str), Some("dsc42"));
        assert_eq!(m.get("+draft/react").map(String::as_str), Some("a b;c"));
        assert_eq!(m.get("+flag").map(String::as_str), Some(""));
        assert_eq!(m.get("+empty").map(String::as_str), Some(""));
        assert_eq!(m.get("+dup").map(String::as_str), Some("2"));
        assert_eq!(m.get("+bad").map(String::as_str), Some("x"));
        assert!(!m.contains_key("label"));
        assert!(!m.contains_key("msgid"));
        assert!(client_tags_map(None).is_empty());
        assert!(client_tags_map(Some("label=1;time=x")).is_empty());
    }

    #[test]
    fn open_creates_private_file_and_dir() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("data").join("events.ndjson");
        let log = EventLog::open(&path).unwrap();
        assert_eq!(log.path(), path.as_path());
        assert!(log.boot_ms() > 0);
        assert_eq!(mode_of(&path), 0o600);
        assert_eq!(mode_of(path.parent().unwrap()), 0o700);
        let (a, _) = log.next_dse();
        let (b, ts) = log.next_dse();
        assert_eq!(a, format!("dse-{}-1", log.boot_ms()));
        assert_eq!(b, format!("dse-{}-2", log.boot_ms()));
        assert!(ts > 0);
        let tags = BTreeMap::new();
        log.write(&rec(&tags, None));
        log.write(&rec(&tags, Some("alice")));
        assert!(format!("{log:?}").contains("EventLog"));
        drop(log);
        let body = fs::read_to_string(&path).unwrap();
        let lines: Vec<_> = body.lines().collect();
        assert_eq!(lines.len(), 2);
        assert!(body.ends_with('\n'));
        for l in lines {
            let v: serde_json::Value = serde_json::from_str(l).unwrap();
            assert_eq!(v["v"], 1);
        }
        assert_eq!(mode_of(&path), 0o600);
    }

    #[test]
    fn refuse_loose_modes_without_chmod() {
        for loose in [0o644, 0o666, 0o640, 0o604] {
            let dir = tempdir().unwrap();
            let path = dir.path().join("d").join("events.ndjson");
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, b"").unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(loose)).unwrap();
            let err = EventLog::open(&path).unwrap_err();
            assert!(format!("{err:#}").contains("group/world"), "{err:#}");
            assert_eq!(mode_of(&path), loose, "must not chmod into compliance");
        }
    }

    #[test]
    fn refuse_non_regular_and_symlink() {
        let dir = tempdir().unwrap();
        let as_dir = dir.path().join("p").join("events.ndjson");
        fs::create_dir_all(&as_dir).unwrap();
        fs::set_permissions(&as_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let err = EventLog::open(&as_dir).unwrap_err();
        assert!(format!("{err:#}").contains("regular file"), "{err:#}");

        let target = dir.path().join("p").join("real.ndjson");
        fs::write(&target, b"").unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).unwrap();
        let link = dir.path().join("p").join("link.ndjson");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let err = EventLog::open(&link).unwrap_err();
        assert!(format!("{err:#}").contains("regular file"), "{err:#}");
    }

    #[test]
    fn refuse_second_writer_while_locked() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("d").join("events.ndjson");
        let first = EventLog::open(&path).unwrap();
        let err = EventLog::open(&path).unwrap_err();
        assert!(format!("{err:#}").contains("locked"), "{err:#}");
        drop(first);
        EventLog::open(&path).unwrap();
    }

    #[test]
    fn torn_tail_gets_lone_newline_before_first_record() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("d").join("events.ndjson");
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, b"{\"v\":1}\n{\"v\":1,\"ts\":\"tor").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let log = EventLog::open(&path).unwrap();
        let tags = BTreeMap::new();
        log.write(&rec(&tags, None));
        log.write(&rec(&tags, None));
        drop(log);
        let body = fs::read_to_string(&path).unwrap();
        let lines: Vec<_> = body.lines().collect();
        assert_eq!(lines.len(), 4, "{body}");
        assert_eq!(lines[1], "{\"v\":1,\"ts\":\"tor");
        assert!(serde_json::from_str::<serde_json::Value>(lines[2]).is_ok());
        assert!(serde_json::from_str::<serde_json::Value>(lines[3]).is_ok());
        assert!(!body.contains("\n\n"), "no blank lines: {body:?}");
    }

    #[test]
    fn clean_tail_and_empty_file_get_no_extra_newline() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("d").join("events.ndjson");
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, b"{\"v\":1}\n").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let log = EventLog::open(&path).unwrap();
        let tags = BTreeMap::new();
        log.write(&rec(&tags, None));
        drop(log);
        let body = fs::read_to_string(&path).unwrap();
        assert_eq!(body.lines().count(), 2);
        assert!(!body.contains("\n\n"));
    }

    /// Scripted writer: each call pops the next behavior.
    #[derive(Clone)]
    struct Script {
        steps: Arc<Mutex<Vec<Step>>>,
        out: Arc<Mutex<Vec<u8>>>,
    }

    #[derive(Clone, Copy)]
    enum Step {
        Ok,
        Short(usize),
        Fail,
        Interrupt,
    }

    impl Write for Script {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            let step = {
                let mut s = self.steps.lock().unwrap();
                if s.is_empty() {
                    Step::Ok
                } else {
                    s.remove(0)
                }
            };
            match step {
                Step::Ok => {
                    self.out.lock().unwrap().extend_from_slice(buf);
                    Ok(buf.len())
                }
                Step::Short(n) => {
                    self.out.lock().unwrap().extend_from_slice(&buf[..n]);
                    Ok(n)
                }
                Step::Fail => Err(std::io::Error::other("disk full")),
                Step::Interrupt => Err(ErrorKind::Interrupted.into()),
            }
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn writer_failures_drop_record_and_recover() {
        let script = Script {
            steps: Arc::new(Mutex::new(vec![
                Step::Fail,
                Step::Interrupt,
                Step::Ok,
                Step::Short(3),
                Step::Short(0),
                Step::Ok,
            ])),
            out: Arc::new(Mutex::new(Vec::new())),
        };
        let (tx, rx) = sync_channel::<Vec<u8>>(8);
        for i in 0..5 {
            tx.send(format!("{{\"n\":{i}}}\n").into_bytes()).unwrap();
        }
        drop(tx);
        let stats = run_writer(rx, script.clone(), false);
        assert_eq!((stats.written, stats.failed), (2, 3));
        let out = String::from_utf8(script.out.lock().unwrap().clone()).unwrap();
        // n=0 failed; n=1 ok (after EINTR retry); n=2 short (torn);
        // n=3 wrote nothing; n=4 starts with the lone newline.
        assert_eq!(out, "{\"n\":1}\n{\"n\n{\"n\":4}\n");
    }

    #[test]
    fn send_after_writer_gone_counts_drop() {
        let (tx, rx) = sync_channel::<Vec<u8>>(1);
        drop(rx);
        let log = EventLog {
            tx: Some(tx),
            thread: None,
            path: PathBuf::from("x"),
            boot_ms: 1,
            seq: AtomicU64::new(0),
            dropped: AtomicU64::new(0),
            last_drop_warn: AtomicI64::new(i64::MIN),
        };
        let tags = BTreeMap::new();
        log.write(&rec(&tags, None));
        log.write(&rec(&tags, None));
        assert_eq!(log.dropped(), 2);
    }

    #[test]
    fn send_when_queue_full_counts_drop() {
        let (tx, _rx) = sync_channel::<Vec<u8>>(1);
        let mut log = EventLog {
            tx: Some(tx),
            thread: None,
            path: PathBuf::from("x"),
            boot_ms: 1,
            seq: AtomicU64::new(0),
            dropped: AtomicU64::new(0),
            last_drop_warn: AtomicI64::new(i64::MIN),
        };
        let tags = BTreeMap::new();
        log.write(&rec(&tags, None));
        log.write(&rec(&tags, None));
        assert_eq!(log.dropped(), 1);
        log.tx = None;
        log.write(&rec(&tags, None));
        assert_eq!(log.dropped(), 2);
    }

    #[test]
    fn spawn_generic_writer_drains_on_drop() {
        let script = Script {
            steps: Arc::new(Mutex::new(Vec::new())),
            out: Arc::new(Mutex::new(Vec::new())),
        };
        let log = EventLog::spawn(Path::new("mem"), script.clone(), true);
        let tags = BTreeMap::new();
        log.write(&rec(&tags, None));
        drop(log);
        let out = script.out.lock().unwrap().clone();
        assert_eq!(out[0], b'\n');
        assert_eq!(out.iter().filter(|b| **b == b'\n').count(), 2);
    }

    #[test]
    fn warn_limiter_spacing() {
        let last = AtomicI64::new(i64::MIN);
        assert!(warn_due(&last, 1_000));
        assert!(!warn_due(&last, 1_500));
        assert!(warn_due(&last, 1_000 + WARN_INTERVAL_MS));
    }
}
