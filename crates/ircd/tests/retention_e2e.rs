//! `[history] max_age_days`: rows older than the window are removed from
//! channel history by the startup sweep, so `CHATHISTORY` and JOIN replay no
//! longer serve them. Newer rows keep their msgids. `0` changes nothing.

mod common;

use std::path::Path;
use std::sync::Arc;

use common::{base_cfg, read_until, with_client};
use ircd::history::{ExpirySweeper, HistMsg, HistoryStore};
use ircd::state::Shared;
use tempfile::tempdir;
use tokio::io::{AsyncWriteExt, BufReader, DuplexStream, ReadHalf, WriteHalf};
use tokio::sync::Mutex;

type Writer = WriteHalf<DuplexStream>;
type Reader = BufReader<ReadHalf<DuplexStream>>;

const DAY_MS: i64 = 86_400_000;

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64
}

/// Rewrite rows' `ts_ms` through a second connection, as a restored or
/// long-running database would hold them.
fn backdate(path: &Path, ids: &[i64], ts_ms: i64) {
    let db = rusqlite::Connection::open(path).unwrap();
    for id in ids {
        let n = db
            .execute(
                "UPDATE channel_history SET ts_ms = ?1 WHERE id = ?2",
                rusqlite::params![ts_ms, id],
            )
            .unwrap();
        assert_eq!(n, 1, "row {id}");
    }
}

struct Seeded {
    store: Arc<HistoryStore>,
    old: Vec<HistMsg>,
    new: Vec<HistMsg>,
}

/// `#ret`: three rows three days old, then two fresh ones. `#gone`: one row
/// three days old and nothing newer.
fn seed(path: &Path) -> Seeded {
    let store = Arc::new(HistoryStore::open(path, 100).unwrap());
    let old: Vec<HistMsg> = (0..3)
        .map(|i| {
            store
                .append("#ret", "seed!s@h", &format!("old-{i}"))
                .unwrap()
        })
        .collect();
    let gone = store.append("#gone", "seed!s@h", "gone-0").unwrap();
    let new: Vec<HistMsg> = (0..2)
        .map(|i| {
            store
                .append("#ret", "seed!s@h", &format!("new-{i}"))
                .unwrap()
        })
        .collect();
    let mut stale: Vec<i64> = old.iter().map(|h| h.id).collect();
    stale.push(gone.id);
    backdate(path, &stale, now_ms() - 3 * DAY_MS);
    Seeded { store, old, new }
}

fn shared(path: &Path, store: Arc<HistoryStore>, max_age_days: u32) -> Arc<Mutex<Shared>> {
    let mut cfg = base_cfg(Some(path.to_path_buf()));
    cfg.history.max_age_days = max_age_days;
    Arc::new(Mutex::new(Shared::new(Arc::new(cfg), Some(store))))
}

async fn say(w: &mut Writer, r: &mut Reader, line: &str, needle: &str) -> Vec<String> {
    w.write_all(format!("{line}\r\n").as_bytes()).await.unwrap();
    read_until(r, |l| l.iter().any(|x| x.contains(needle))).await
}

/// Send `line`, then `PING :token`; return everything through the `PONG`.
async fn ask(w: &mut Writer, r: &mut Reader, line: &str, token: &str) -> Vec<String> {
    let both = format!("{line}\r\nPING :{token}");
    say(w, r, &both, &format!(":{token}")).await
}

fn has(lines: &[String], needle: &str) -> bool {
    lines.iter().any(|l| l.contains(needle))
}

/// Register without `draft/chathistory`, so JOIN replays history, but with
/// `message-tags` so replayed lines carry their msgids.
async fn register(w: &mut Writer, r: &mut Reader, nick: &str) {
    let reg = format!(
        "CAP LS 302\r\nCAP REQ :message-tags server-time\r\nNICK {nick}\r\nUSER {nick} 0 * :{nick}\r\nCAP END"
    );
    let got = say(w, r, &reg, &format!(" 001 {nick} ")).await;
    assert!(has(&got, &format!(" 001 {nick} ")), "registered: {got:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn startup_sweep_hides_expired_rows_from_chathistory_and_join_replay() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("h.sqlite3");
    let s = seed(&path);

    // What main() does before any listener binds.
    let mut sweeper = ExpirySweeper::new(Arc::clone(&s.store), 1).unwrap();
    assert_eq!(
        sweeper.sweep().await,
        4,
        "three #ret rows and the #gone row"
    );

    let shared = shared(&path, Arc::clone(&s.store), 1);
    let old = s.old.clone();
    let new = s.new.clone();
    with_client(shared, 41, |mut w, mut r| async move {
        register(&mut w, &mut r, "reader").await;

        // JOIN replay: only the fresh rows, with their original msgids.
        // Replay follows 366, so read through a PING after the JOIN.
        let joined = ask(&mut w, &mut r, "JOIN #ret", "t-join").await;
        assert!(has(&joined, " #ret :End of /NAMES"), "{joined:?}");
        for h in &new {
            assert!(
                has(&joined, &format!("msgid={}", h.msgid())) && has(&joined, &h.text),
                "replayed {}: {joined:?}",
                h.text
            );
        }
        for h in &old {
            assert!(!has(&joined, &h.text), "expired {} replayed: {joined:?}", h.text);
        }
        let joined = ask(&mut w, &mut r, "JOIN #gone", "t-join-gone").await;
        assert!(has(&joined, " #gone :End of /NAMES"), "{joined:?}");
        assert!(!has(&joined, "gone-0"), "{joined:?}");

        // LATEST
        let latest = ask(&mut w, &mut r, "CHATHISTORY LATEST #ret * 50", "t-latest").await;
        assert!(has(&latest, "new-0") && has(&latest, "new-1"), "{latest:?}");
        assert!(!has(&latest, "old-"), "{latest:?}");
        assert!(has(&latest, &format!("msgid={}", new[0].msgid())), "{latest:?}");

        // BEFORE the oldest survivor: nothing older is left.
        let line = format!("CHATHISTORY BEFORE #ret msgid={} 50", new[0].msgid());
        let before = ask(&mut w, &mut r, &line, "t-before").await;
        assert!(!has(&before, "old-") && !has(&before, "new-"), "{before:?}");

        // BEFORE an expired msgid still works as a bound and returns nothing.
        let line = format!("CHATHISTORY BEFORE #ret msgid={} 50", old[2].msgid());
        let before_x = ask(&mut w, &mut r, &line, "t-before-x").await;
        assert!(!has(&before_x, "old-"), "{before_x:?}");

        // AROUND an expired pivot: the survivors, without the pivot.
        let line = format!("CHATHISTORY AROUND #ret msgid={} 10", old[2].msgid());
        let around = ask(&mut w, &mut r, &line, "t-around").await;
        assert!(has(&around, "new-0") && has(&around, "new-1"), "{around:?}");
        assert!(!has(&around, "old-"), "{around:?}");

        // TARGETS: #ret listed, #gone (no surviving rows) not.
        let targets = ask(
            &mut w,
            &mut r,
            "CHATHISTORY TARGETS timestamp=1970-01-01T00:00:00.000Z timestamp=2999-01-01T00:00:00.000Z 50",
            "t-targets",
        )
        .await;
        assert!(has(&targets, "CHATHISTORY TARGETS #ret"), "{targets:?}");
        assert!(
            !has(&targets, "CHATHISTORY TARGETS #gone"),
            "no rows left: {targets:?}"
        );

        w.write_all(b"QUIT :done\r\n").await.unwrap();
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn zero_max_age_keeps_and_serves_every_row() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("h0.sqlite3");
    let s = seed(&path);

    // `0` = keep forever: no sweeper is built, nothing is removed.
    assert!(ExpirySweeper::new(Arc::clone(&s.store), 0).is_none());

    let shared = shared(&path, Arc::clone(&s.store), 0);
    let old = s.old.clone();
    with_client(shared, 42, |mut w, mut r| async move {
        register(&mut w, &mut r, "keeper").await;
        let joined = ask(&mut w, &mut r, "JOIN #ret", "t0-join").await;
        for h in &old {
            assert!(has(&joined, &h.text), "kept {}: {joined:?}", h.text);
        }
        let latest = ask(&mut w, &mut r, "CHATHISTORY LATEST #ret * 50", "t0").await;
        for t in ["old-0", "old-1", "old-2", "new-0", "new-1"] {
            assert!(has(&latest, t), "{t}: {latest:?}");
        }
        ask(&mut w, &mut r, "JOIN #gone", "t0-join-gone").await;
        let targets = ask(&mut w, &mut r, "CHATHISTORY TARGETS * * 50", "t0-targets").await;
        assert!(has(&targets, "CHATHISTORY TARGETS #gone"), "{targets:?}");
        w.write_all(b"QUIT :done\r\n").await.unwrap();
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn renamed_channel_rows_expire_by_their_own_ts_and_keep_msgids() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("hr.sqlite3");
    let store = Arc::new(HistoryStore::open(&path, 100).unwrap());
    let old = store
        .append("#before", "seed!s@h", "pre-rename-old")
        .unwrap();
    let kept = store
        .append("#before", "seed!s@h", "pre-rename-new")
        .unwrap();
    backdate(&path, &[old.id], now_ms() - 3 * DAY_MS);
    store.redirect("#before", "#after");
    assert_eq!(
        store
            .rename_async("#before".into(), "#after".into())
            .await
            .unwrap(),
        2
    );

    let mut sweeper = ExpirySweeper::new(Arc::clone(&store), 1).unwrap();
    assert_eq!(
        sweeper.sweep().await,
        1,
        "the rename did not restart the clock"
    );

    let shared = shared(&path, Arc::clone(&store), 1);
    with_client(shared, 43, |mut w, mut r| async move {
        register(&mut w, &mut r, "renamer").await;
        ask(&mut w, &mut r, "JOIN #after", "t-rn-join").await;
        let latest = ask(&mut w, &mut r, "CHATHISTORY LATEST #after * 50", "t-rn").await;
        assert!(!has(&latest, "pre-rename-old"), "{latest:?}");
        assert!(
            has(&latest, "pre-rename-new") && has(&latest, &format!("msgid={}", kept.msgid())),
            "{latest:?}"
        );
        w.write_all(b"QUIT :done\r\n").await.unwrap();
    })
    .await;
}
