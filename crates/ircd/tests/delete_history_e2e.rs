//! Org-mode deletes (`+dsc/delete`) applied to dsc-ircd's own channel
//! history: the author's delete blanks the row in place, and `CHATHISTORY` /
//! JOIN replay show `[message deleted]` with the same msgid and time. Refused
//! deletes change nothing, and the `TAGMSG` is relayed and logged exactly as
//! before. See docs/protocol.md § Edits and deletes.

mod common;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use common::{base_cfg, read_until, with_three_clients, with_two_clients};
use ircd::config::AccountSection;
use ircd::event_log::EventLog;
use ircd::history::{HistoryStore, DELETED_PLACEHOLDER};
use ircd::org::OrgStore;
use ircd::state::Shared;
use ircd_core::tags::unix_ms_to_rfc3339;
use serde_json::Value;
use tempfile::{tempdir, TempDir};
use tokio::io::{AsyncWriteExt, BufReader, DuplexStream, ReadHalf, WriteHalf};
use tokio::sync::Mutex;

type Writer = WriteHalf<DuplexStream>;
type Reader = BufReader<ReadHalf<DuplexStream>>;

/// SASL PLAIN `\0alice\0secret`, `\0bob\0hunter2`, `\0carol\0carolpw`.
const ALICE: &str = "AGFsaWNlAHNlY3JldA==";
const BOB: &str = "AGJvYgBodW50ZXIy";
const CAROL: &str = "AGNhcm9sAGNhcm9scHc=";

/// No `draft/chathistory`, so JOIN auto-replays history.
const TAGS: &str = "batch message-tags server-time";
/// Also `draft/multiline`: a stored multiline row would replay as a batch.
const MULTI: &str = "batch draft/multiline message-tags server-time";
const A: &str = ":alice!alice@dsc.local";

struct Fixture {
    _dir: TempDir,
    hist: Arc<HistoryStore>,
    log_path: PathBuf,
    shared: Arc<Mutex<Shared>>,
}

/// Org mode and history on; the event log too when `log`.
fn fixture(log: bool) -> Fixture {
    let dir = tempdir().unwrap();
    let data = dir.path().join("data");
    let hist_path = data.join("history.sqlite3");
    let log_path = data.join("events.ndjson");
    let mut cfg = base_cfg(Some(hist_path.clone()));
    cfg.org.enabled = true;
    cfg.org.path = data.join("org.sqlite3");
    cfg.event_log.enabled = log;
    cfg.event_log.path = log_path.clone();
    for (name, password) in [("bob", "hunter2"), ("carol", "carolpw")] {
        cfg.accounts.push(AccountSection {
            name: name.into(),
            password: password.into(),
        });
    }
    cfg.validate().unwrap();
    let cfg = Arc::new(cfg);
    let hist = Arc::new(HistoryStore::open(&hist_path, 100).unwrap());
    let event_log = log.then(|| Arc::new(EventLog::open(&log_path).unwrap()));
    let store = Arc::new(OrgStore::open(&cfg.org.path).unwrap());
    let mut state = Shared::new(Arc::clone(&cfg), Some(Arc::clone(&hist)));
    state.set_event_log(event_log);
    state.set_org_store(Some(store)).unwrap();
    Fixture {
        _dir: dir,
        hist,
        log_path,
        shared: Arc::new(Mutex::new(state)),
    }
}

/// CAP LS, NICK, USER, SASL PLAIN, CAP END; waits for `001`.
async fn login(w: &mut Writer, r: &mut Reader, nick: &str, plain: &str, caps: &str) {
    let reg =
        format!("CAP LS 302\r\nNICK {nick}\r\nUSER {nick} 0 * :{nick}\r\nCAP REQ :sasl {caps}\r\n");
    w.write_all(reg.as_bytes()).await.unwrap();
    let _ = read_until(r, |l| l.iter().any(|x| x.contains(" ACK "))).await;
    w.write_all(b"AUTHENTICATE PLAIN\r\n").await.unwrap();
    let _ = read_until(r, |l| l.iter().any(|x| x == "AUTHENTICATE +")).await;
    w.write_all(format!("AUTHENTICATE {plain}\r\nCAP END\r\n").as_bytes())
        .await
        .unwrap();
    let welcome = format!(" 001 {nick} ");
    let got = read_until(r, |l| l.iter().any(|x| x.contains(&welcome))).await;
    assert!(
        got.iter().any(|l| l.contains(&welcome)),
        "{nick} registered: {got:?}"
    );
}

async fn send(w: &mut Writer, line: &str) {
    w.write_all(format!("{line}\r\n").as_bytes()).await.unwrap();
}

/// JOIN `chan` and read through `366`.
async fn join(w: &mut Writer, r: &mut Reader, chan: &str) -> Vec<String> {
    send(w, &format!("JOIN {chan}")).await;
    until(r, &format!(" {chan} :End of /NAMES")).await
}

/// `PING :token` after whatever came before; read through its `PONG`. A
/// session handles lines in order, so a delete sent earlier has been applied
/// to history by then.
async fn sync(w: &mut Writer, r: &mut Reader, token: &str) -> Vec<String> {
    send(w, &format!("PING :{token}")).await;
    let want = format!("PONG cov.test :{token}");
    read_until(r, |l| l.iter().any(|x| x.ends_with(&want))).await
}

/// Send `line`, then read everything through a `PING` round trip.
async fn query(w: &mut Writer, r: &mut Reader, line: &str, token: &str) -> Vec<String> {
    send(w, line).await;
    sync(w, r, token).await
}

async fn quit(w: &mut Writer) {
    w.write_all(b"QUIT :bye\r\n").await.unwrap();
}

async fn until(r: &mut Reader, needle: &str) -> Vec<String> {
    read_until(r, |l| l.iter().any(|x| x.contains(needle))).await
}

fn wire_tag(line: &str, key: &str) -> Option<String> {
    let block = line.strip_prefix('@')?.split_once(' ')?.0;
    block.split(';').find_map(|part| {
        let (k, v) = part.split_once('=').unwrap_or((part, ""));
        (k == key).then(|| v.to_string())
    })
}

fn find<'a>(lines: &'a [String], needle: &str) -> &'a String {
    lines
        .iter()
        .find(|l| l.contains(needle))
        .unwrap_or_else(|| panic!("no line with {needle:?}: {lines:?}"))
}

fn count(lines: &[String], needle: &str) -> usize {
    lines.iter().filter(|l| l.contains(needle)).count()
}

/// Lines whose `+dsc/delete` tag is exactly `id`.
fn deletes_of<'a>(lines: &'a [String], id: &str) -> Vec<&'a String> {
    lines
        .iter()
        .filter(|l| wire_tag(l, "+dsc/delete").as_deref() == Some(id))
        .collect()
}

/// Read until a relayed delete of exactly `id` arrives.
async fn until_delete(r: &mut Reader, id: &str) -> Vec<String> {
    read_until(r, |l| !deletes_of(l, id).is_empty()).await
}

/// The msgid on the first line containing `needle`.
fn msgid_of(lines: &[String], needle: &str) -> String {
    wire_tag(find(lines, needle), "msgid").unwrap_or_else(|| panic!("no msgid: {needle:?}"))
}

/// Every line carrying `msgid=<id>`.
fn with_id<'a>(lines: &'a [String], id: &str) -> Vec<&'a String> {
    lines
        .iter()
        .filter(|l| wire_tag(l, "msgid").as_deref() == Some(id))
        .collect()
}

/// Exactly one line with `id`, and it is the placeholder `PRIVMSG` in `chan`.
fn placeholder<'a>(lines: &'a [String], id: &str, chan: &str) -> &'a String {
    let got = with_id(lines, id);
    assert_eq!(got.len(), 1, "one line for {id}: {lines:?}");
    let want = format!("{A} PRIVMSG {chan} :{DELETED_PLACEHOLDER}");
    assert!(got[0].ends_with(&want), "{}", got[0]);
    got[0]
}

async fn wait_records(path: &Path, n: usize) -> Vec<Value> {
    for _ in 0..250 {
        if let Ok(body) = std::fs::read_to_string(path) {
            if body.ends_with('\n') && body.lines().count() >= n {
                return body
                    .lines()
                    .map(|l| serde_json::from_str(l).unwrap())
                    .collect();
            }
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("event log {} never reached {n} records", path.display());
}

#[tokio::test(flavor = "multi_thread")]
async fn author_delete_blanks_history_and_replays_the_placeholder() {
    let fx = fixture(true);
    let (seen, relayed, latest, before, around, replay) = with_three_clients(
        Arc::clone(&fx.shared),
        |(mut w1, mut r1), (mut w2, mut r2), (mut w3, mut r3)| async move {
            login(&mut w1, &mut r1, "alice", ALICE, TAGS).await;
            login(&mut w2, &mut r2, "bob", BOB, TAGS).await;
            let _ = join(&mut w1, &mut r1, "#c").await;
            let _ = join(&mut w2, &mut r2, "#c").await;
            send(&mut w1, "PRIVMSG #c :first").await;
            send(&mut w1, "PRIVMSG #c :secret").await;
            send(&mut w1, "PRIVMSG #c :third").await;
            let seen = until(&mut r2, "PRIVMSG #c :third").await;
            let gone = msgid_of(&seen, "PRIVMSG #c :secret");
            let last = msgid_of(&seen, "PRIVMSG #c :third");

            send(&mut w1, &format!("@+dsc/delete={gone} TAGMSG #c")).await;
            let relayed = until(&mut r2, " TAGMSG #c").await;
            let _ = sync(&mut w1, &mut r1, "a0").await;

            let latest = query(&mut w1, &mut r1, "CHATHISTORY LATEST #c * 10", "l").await;
            let before = query(
                &mut w1,
                &mut r1,
                &format!("CHATHISTORY BEFORE #c msgid={last} 10"),
                "b",
            )
            .await;
            let around = query(
                &mut w1,
                &mut r1,
                &format!("CHATHISTORY AROUND #c msgid={gone} 3"),
                "r",
            )
            .await;
            // Carol did not negotiate draft/chathistory: JOIN replays.
            login(&mut w3, &mut r3, "carol", CAROL, TAGS).await;
            let mut replay = join(&mut w3, &mut r3, "#c").await;
            replay.extend(sync(&mut w3, &mut r3, "c").await);
            quit(&mut w1).await;
            quit(&mut w2).await;
            quit(&mut w3).await;
            (seen, relayed, latest, before, around, replay)
        },
    )
    .await;

    let first = msgid_of(&seen, "PRIVMSG #c :first");
    let gone = msgid_of(&seen, "PRIVMSG #c :secret");
    let original_time = wire_tag(find(&seen, "PRIVMSG #c :secret"), "time").unwrap();

    // Relayed as before, with the client tag.
    let tagmsg = find(&relayed, " TAGMSG #c");
    assert_eq!(
        wire_tag(tagmsg, "+dsc/delete").as_deref(),
        Some(gone.as_str())
    );

    // CHATHISTORY LATEST / BEFORE / AROUND: the placeholder, same msgid and time.
    for (name, lines) in [
        ("LATEST", &latest),
        ("BEFORE", &before),
        ("AROUND", &around),
    ] {
        let line = placeholder(lines, &gone, "#c");
        assert_eq!(
            wire_tag(line, "time"),
            Some(original_time.clone()),
            "{name}"
        );
        assert_eq!(count(lines, "secret"), 0, "{name}: {lines:?}");
        assert_eq!(with_id(lines, &first).len(), 1, "{name}: {lines:?}");
        find(lines, "PRIVMSG #c :first");
    }
    find(&latest, "PRIVMSG #c :third");
    find(&around, "PRIVMSG #c :third");

    // JOIN replay: the placeholder, not skipped for its empty stored text.
    placeholder(&replay, &gone, "#c");
    assert_eq!(count(&replay, "secret"), 0, "{replay:?}");
    find(&replay, "PRIVMSG #c :first");
    find(&replay, "PRIVMSG #c :third");

    // The row is kept, blanked, and marked; its id and time are unchanged.
    let rows = fx.hist.latest("#c", 10).unwrap();
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[1].msgid(), gone);
    assert!(rows[1].deleted);
    assert_eq!(rows[1].text, "");
    assert_eq!(unix_ms_to_rfc3339(rows[1].ts_ms), original_time);
    assert!(!rows[0].deleted && !rows[2].deleted);

    // The event log is append-only: the original keeps its text, and the
    // delete is one more TAGMSG record.
    let recs = wait_records(&fx.log_path, 7).await;
    let orig: Vec<&Value> = recs
        .iter()
        .filter(|r| r["msgid"] == gone.as_str())
        .collect();
    assert_eq!(orig.len(), 1, "{recs:?}");
    assert_eq!(orig[0]["command"], "PRIVMSG");
    assert_eq!(orig[0]["text"], "secret");
    let dels: Vec<&Value> = recs.iter().filter(|r| r["command"] == "TAGMSG").collect();
    assert_eq!(dels.len(), 1, "{recs:?}");
    assert_eq!(dels[0]["tags"]["+dsc/delete"], gone.as_str());
    assert_eq!(dels[0]["account"], "alice");
    assert_eq!(dels[0]["target"], "#c");
}

#[tokio::test(flavor = "multi_thread")]
async fn refused_deletes_leave_history_unchanged() {
    let fx = fixture(true);
    let (a, b, ids) = with_two_clients(
        Arc::clone(&fx.shared),
        |(mut w1, mut r1), (mut w2, mut r2)| async move {
            login(&mut w1, &mut r1, "alice", ALICE, TAGS).await;
            login(&mut w2, &mut r2, "bob", BOB, TAGS).await;
            for chan in ["#c", "#d"] {
                let _ = join(&mut w1, &mut r1, chan).await;
                let _ = join(&mut w2, &mut r2, chan).await;
            }
            send(&mut w1, "PRIVMSG #c :alice-c").await;
            send(&mut w1, "PRIVMSG #d :alice-d").await;
            let seen = until(&mut r2, "PRIVMSG #d :alice-d").await;
            let ac = msgid_of(&seen, "PRIVMSG #c :alice-c");
            let ad = msgid_of(&seen, "PRIVMSG #d :alice-d");
            send(&mut w2, "PRIVMSG #c :bob-c").await;
            let seen = until(&mut r1, "PRIVMSG #c :bob-c").await;
            let bc = msgid_of(&seen, "PRIVMSG #c :bob-c");

            // Not the author: bob deletes alice's row, alice deletes bob's.
            send(&mut w2, &format!("@+dsc/delete={ac} TAGMSG #c")).await;
            let mut a = until(&mut r1, " TAGMSG #c").await;
            send(&mut w1, &format!("@+dsc/delete={bc} TAGMSG #c")).await;
            // Alice's own row, but it is in #d and the delete names #c.
            send(&mut w1, &format!("@+dsc/delete={ad} TAGMSG #c")).await;
            let mut b = until_delete(&mut r2, &ad).await;
            // An event-log id (`dse…`): a real one (the TAGMSG just relayed),
            // and one with the same number as alice's history row.
            let dse = wire_tag(deletes_of(&b, &ad)[0], "msgid").unwrap();
            assert!(dse.starts_with("dse"), "{dse}");
            let dse_same = format!("dse{}", &ac[3..]);
            send(&mut w1, &format!("@+dsc/delete={dse} TAGMSG #c")).await;
            send(&mut w1, &format!("@+dsc/delete={dse_same} TAGMSG #c")).await;
            b.extend(until_delete(&mut r2, &dse_same).await);
            b.extend(sync(&mut w2, &mut r2, "b").await);
            a.extend(sync(&mut w1, &mut r1, "a").await);

            a.extend(query(&mut w1, &mut r1, "CHATHISTORY LATEST #c * 10", "lc").await);
            a.extend(query(&mut w1, &mut r1, "CHATHISTORY LATEST #d * 10", "ld").await);
            quit(&mut w1).await;
            quit(&mut w2).await;
            (a, b, (ac, ad, bc, dse, dse_same))
        },
    )
    .await;
    let (ac, ad, bc, dse, dse_same) = ids;

    // Every TAGMSG was still relayed.
    assert_eq!(deletes_of(&a, &ac).len(), 1, "{a:?}");
    for id in [&bc, &ad, &dse, &dse_same] {
        assert_eq!(deletes_of(&b, id).len(), 1, "{id}: {b:?}");
    }

    // History unchanged.
    let c_rows = fx.hist.latest("#c", 10).unwrap();
    let texts: Vec<&str> = c_rows.iter().map(|h| h.text.as_str()).collect();
    assert_eq!(texts, ["alice-c", "bob-c"]);
    let d_rows = fx.hist.latest("#d", 10).unwrap();
    assert_eq!(d_rows.len(), 1);
    assert_eq!(d_rows[0].text, "alice-d");
    assert!(c_rows.iter().chain(d_rows.iter()).all(|h| !h.deleted));

    // And replay shows the original text.
    assert_eq!(count(&a, DELETED_PLACEHOLDER), 0, "{a:?}");
    assert!(with_id(&a, &ac)
        .iter()
        .any(|l| l.ends_with(" PRIVMSG #c :alice-c")));
    assert!(with_id(&a, &bc)
        .iter()
        .any(|l| l.ends_with(" PRIVMSG #c :bob-c")));
    assert!(with_id(&a, &ad)
        .iter()
        .any(|l| l.ends_with(" PRIVMSG #d :alice-d")));

    // Five TAGMSG records logged, as before.
    let recs = wait_records(&fx.log_path, 4 + 3 + 5).await;
    assert_eq!(
        recs.iter().filter(|r| r["command"] == "TAGMSG").count(),
        5,
        "{recs:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn delete_after_rename_finds_the_row() {
    let fx = fixture(false);
    let (id, hist) = with_two_clients(
        Arc::clone(&fx.shared),
        |(mut w1, mut r1), (mut w2, mut r2)| async move {
            login(
                &mut w1,
                &mut r1,
                "alice",
                ALICE,
                "draft/channel-rename batch message-tags server-time",
            )
            .await;
            login(&mut w2, &mut r2, "bob", BOB, TAGS).await;
            let _ = join(&mut w1, &mut r1, "#old").await;
            let _ = join(&mut w2, &mut r2, "#old").await;
            send(&mut w1, "PRIVMSG #old :before rename").await;
            let seen = until(&mut r2, "PRIVMSG #old :before rename").await;
            let id = msgid_of(&seen, "PRIVMSG #old :before rename");
            send(&mut w1, "RENAME #old #new :tidy").await;
            let _ = until(&mut r1, " RENAME ").await;
            let _ = until(&mut r2, " #new :End of /NAMES list").await;

            send(&mut w1, &format!("@+dsc/delete={id} TAGMSG #new")).await;
            let _ = until(&mut r2, " TAGMSG #new").await;
            let _ = sync(&mut w1, &mut r1, "a").await;
            let hist = query(&mut w2, &mut r2, "CHATHISTORY LATEST #new * 10", "h").await;
            quit(&mut w1).await;
            quit(&mut w2).await;
            (id, hist)
        },
    )
    .await;

    placeholder(&hist, &id, "#new");
    assert_eq!(count(&hist, "before rename"), 0, "{hist:?}");
    let rows = fx.hist.latest("#new", 10).unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].msgid(), id);
    assert!(rows[0].deleted && rows[0].text.is_empty());
    assert!(fx.hist.latest("#old", 10).unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn deleted_multiline_row_replays_as_one_placeholder_line() {
    let fx = fixture(false);
    let (id, hist, replay) = with_three_clients(
        Arc::clone(&fx.shared),
        |(mut w1, mut r1), (mut w2, mut r2), (mut w3, mut r3)| async move {
            login(&mut w1, &mut r1, "alice", ALICE, MULTI).await;
            login(&mut w2, &mut r2, "bob", BOB, MULTI).await;
            let _ = join(&mut w1, &mut r1, "#lab").await;
            let _ = join(&mut w2, &mut r2, "#lab").await;
            w1.write_all(
                b"BATCH +m draft/multiline #lab\r\n\
                  @batch=m PRIVMSG #lab :line one\r\n\
                  @batch=m PRIVMSG #lab :line two\r\n\
                  BATCH -m\r\n",
            )
            .await
            .unwrap();
            let seen = until(&mut r2, " BATCH -ml").await;
            let head = seen
                .iter()
                .find(|l| l.contains(" BATCH +") && l.contains(" draft/multiline "))
                .unwrap_or_else(|| panic!("{seen:?}"));
            let id = wire_tag(head, "msgid").unwrap();
            assert!(id.starts_with("dsc"), "{head}");
            assert_eq!(
                count(&seen, " PRIVMSG #lab :line "),
                2,
                "delivered live as a batch first: {seen:?}"
            );

            send(&mut w1, &format!("@+dsc/delete={id} TAGMSG #lab")).await;
            let _ = sync(&mut w1, &mut r1, "a").await;
            // Bob is multiline-capable: an undeleted row would replay as a
            // nested draft/multiline batch.
            send(&mut w2, "CHATHISTORY LATEST #lab * 10").await;
            let hist = until(&mut r2, "BATCH -chathist").await;
            login(&mut w3, &mut r3, "carol", CAROL, MULTI).await;
            let mut replay = join(&mut w3, &mut r3, "#lab").await;
            replay.extend(sync(&mut w3, &mut r3, "c").await);
            quit(&mut w1).await;
            quit(&mut w2).await;
            quit(&mut w3).await;
            (id, hist, replay)
        },
    )
    .await;

    let start = hist
        .iter()
        .position(|l| l == ":cov.test BATCH +chathist draft/chathistory")
        .unwrap_or_else(|| panic!("{hist:?}"));
    let body = &hist[start..];
    assert_eq!(
        body.len(),
        3,
        "one line inside the chathistory batch: {body:?}"
    );
    let line = placeholder(body, &id, "#lab");
    assert!(line.starts_with("@batch=chathist;"), "{line}");
    assert_eq!(count(body, "draft/multiline"), 0, "{body:?}");
    assert_eq!(body[2], ":cov.test BATCH -chathist");

    placeholder(&replay, &id, "#lab");
    assert_eq!(count(&replay, " PRIVMSG #lab :"), 1, "{replay:?}");
    assert_eq!(count(&replay, "BATCH"), 0, "{replay:?}");
    assert_eq!(count(&replay, "line one"), 0, "{replay:?}");

    let rows = fx.hist.latest("#lab", 10).unwrap();
    assert_eq!(rows.len(), 1);
    assert!(rows[0].deleted && rows[0].text.is_empty());
}
