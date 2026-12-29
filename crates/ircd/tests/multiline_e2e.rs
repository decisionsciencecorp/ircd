//! IRCv3 `draft/multiline` in org mode: client batches, validation (`FAIL
//! BATCH`), delivery to capable and fallback clients, history and event-log
//! shape, replay, flood accounting, and routing (edit, offline DM, archive).
//! See docs/protocol.md § Multiline messages.

mod common;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use common::{base_cfg, read_until, with_three_clients, with_two_clients};
use ircd::config::{AccountSection, Config};
use ircd::event_log::EventLog;
use ircd::history::HistoryStore;
use ircd::org::OrgStore;
use ircd::state::Shared;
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

/// Sends and receives batches; alice also gets her own echo.
const FULL: &str = "batch draft/multiline message-tags server-time account-tag echo-message";
const CAPABLE: &str = "batch draft/multiline message-tags server-time account-tag";
/// No `draft/multiline`: gets the fallback lines.
const FALLBACK: &str = "batch message-tags server-time account-tag";

const CAP_TOKEN: &str = "draft/multiline=max-bytes=16384,max-lines=200";
const A: &str = ":alice!alice@dsc.local";

struct Fixture {
    _dir: TempDir,
    hist: Option<Arc<HistoryStore>>,
    log_path: PathBuf,
    shared: Arc<Mutex<Shared>>,
}

fn fixture(org: bool, history: bool, log: bool) -> Fixture {
    fixture_with(org, history, log, |_| {})
}

fn fixture_with(org: bool, history: bool, log: bool, tweak: impl FnOnce(&mut Config)) -> Fixture {
    let dir = tempdir().unwrap();
    let data = dir.path().join("data");
    let hist_path = data.join("history.sqlite3");
    let log_path = data.join("events.ndjson");
    let mut cfg = base_cfg(history.then(|| hist_path.clone()));
    cfg.org.enabled = org;
    cfg.org.path = data.join("org.sqlite3");
    cfg.event_log.enabled = log;
    cfg.event_log.path = log_path.clone();
    for (name, password) in [("bob", "hunter2"), ("carol", "carolpw")] {
        cfg.accounts.push(AccountSection {
            name: name.into(),
            password: password.into(),
        });
    }
    tweak(&mut cfg);
    cfg.validate().unwrap();
    let cfg = Arc::new(cfg);
    let hist = history.then(|| Arc::new(HistoryStore::open(&hist_path, 100).unwrap()));
    let event_log = log.then(|| Arc::new(EventLog::open(&log_path).unwrap()));
    let store = org.then(|| Arc::new(OrgStore::open(&cfg.org.path).unwrap()));
    let mut state = Shared::new(Arc::clone(&cfg), hist.clone());
    state.set_event_log(event_log);
    state.set_org_store(store).unwrap();
    Fixture {
        _dir: dir,
        hist,
        log_path,
        shared: Arc::new(Mutex::new(state)),
    }
}

/// CAP LS, NICK, USER, SASL PLAIN, CAP END (7 lines); waits for `001`.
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

/// JOIN `chan` and read through `366`.
async fn join(w: &mut Writer, r: &mut Reader, chan: &str) -> Vec<String> {
    w.write_all(format!("JOIN {chan}\r\n").as_bytes())
        .await
        .unwrap();
    let end = format!(" {chan} :End of /NAMES");
    read_until(r, |l| l.iter().any(|x| x.contains(&end))).await
}

/// `PING :token` after whatever came before; read through its `PONG`.
async fn sync(w: &mut Writer, r: &mut Reader, token: &str) -> Vec<String> {
    w.write_all(format!("PING :{token}\r\n").as_bytes())
        .await
        .unwrap();
    let want = format!("PONG cov.test :{token}");
    read_until(r, |l| l.iter().any(|x| x.ends_with(&want))).await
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

/// The first multiline batch in `lines`: (opening line, reference, lines
/// between the opening and the close).
fn ml_batch(lines: &[String]) -> (String, String, Vec<String>) {
    let start = lines
        .iter()
        .position(|l| l.contains(" BATCH +") && l.contains(" draft/multiline "))
        .unwrap_or_else(|| panic!("no multiline batch: {lines:?}"));
    let head = lines[start].clone();
    let reference = head
        .split(' ')
        .skip_while(|w| *w != "BATCH")
        .nth(1)
        .unwrap()
        .trim_start_matches('+')
        .to_string();
    let close = format!(" BATCH -{reference}");
    let end = lines[start..]
        .iter()
        .position(|l| l.ends_with(&close))
        .map(|e| e + start)
        .unwrap_or_else(|| panic!("batch {reference} not closed: {lines:?}"));
    (head, reference, lines[start + 1..end].to_vec())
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

const SPEC_BATCH: &str = concat!(
    "@+note=x BATCH +b1 draft/multiline #lab\r\n",
    "@batch=b1 PRIVMSG #lab :  hello  \r\n",
    "@batch=b1 PRIVMSG #lab :\r\n",
    "@batch=b1 PRIVMSG #lab :how is \r\n",
    "@batch=b1;draft/multiline-concat PRIVMSG #lab :everyone?\r\n",
    "BATCH -b1\r\n",
);
const SPEC_TEXT: &str = "  hello  \n\nhow is everyone?";

// --- advertisement -------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn multiline_is_advertised_and_handled_in_org_mode_only() {
    let fx = fixture(true, false, false);
    let ls = common::with_client(Arc::clone(&fx.shared), 41, |mut w, mut r| async move {
        w.write_all(b"CAP LS 302\r\n").await.unwrap();
        let ls = until(&mut r, " LS :").await;
        quit(&mut w).await;
        ls
    })
    .await;
    let ls = find(&ls, " LS :");
    assert!(ls.ends_with(&format!(" {CAP_TOKEN}")), "{ls}");

    // Org mode off: not advertised, REQ is NAKed, BATCH is unknown, and a
    // stray batch tag changes nothing.
    let fx = fixture(false, false, false);
    let (a, b) = with_two_clients(
        Arc::clone(&fx.shared),
        |(mut w1, mut r1), (mut w2, mut r2)| async move {
            w1.write_all(
                b"CAP LS 302\r\nCAP REQ :draft/multiline\r\nCAP END\r\nNICK a\r\nUSER a 0 * :A\r\n",
            )
            .await
            .unwrap();
            let _ = join(&mut w1, &mut r1, "#lab").await;
            w2.write_all(b"NICK b\r\nUSER b 0 * :B\r\n").await.unwrap();
            let _ = join(&mut w2, &mut r2, "#lab").await;
            w1.write_all(
                b"BATCH +x draft/multiline #lab\r\n@batch=x PRIVMSG #lab :still delivered\r\nBATCH -x\r\n",
            )
            .await
            .unwrap();
            let a = sync(&mut w1, &mut r1, "a").await;
            let b = until(&mut r2, "still delivered").await;
            quit(&mut w1).await;
            quit(&mut w2).await;
            (a, b)
        },
    )
    .await;
    let _ = a;
    assert_eq!(
        b.iter().filter(|l| l.contains("BATCH")).count(),
        0,
        "{b:?}"
    );
    find(&b, ":a!a@dsc.local PRIVMSG #lab :still delivered");
}

#[tokio::test(flavor = "multi_thread")]
async fn org_off_cap_list_and_batch_verb_are_unchanged() {
    let fx = fixture(false, false, false);
    let lines = common::with_client(Arc::clone(&fx.shared), 42, |mut w, mut r| async move {
        w.write_all(
            b"CAP LS 302\r\nCAP REQ :draft/multiline\r\nCAP END\r\nNICK a\r\nUSER a 0 * :A\r\n",
        )
        .await
        .unwrap();
        let _ = until(&mut r, " 001 a ").await;
        w.write_all(b"BATCH +x draft/multiline #lab\r\nBATCH -x\r\n")
            .await
            .unwrap();
        let lines = sync(&mut w, &mut r, "done").await;
        quit(&mut w).await;
        lines
    })
    .await;
    assert_eq!(count(&lines, " 421 a BATCH :Unknown command"), 2, "{lines:?}");
    assert_eq!(count(&lines, "FAIL"), 0, "{lines:?}");

    let caps = common::with_client(Arc::clone(&fx.shared), 43, |mut w, mut r| async move {
        w.write_all(b"CAP LS 302\r\nCAP REQ :draft/multiline\r\n")
            .await
            .unwrap();
        let caps = until(&mut r, " NAK ").await;
        quit(&mut w).await;
        caps
    })
    .await;
    assert!(!find(&caps, " LS :").contains("draft/multiline"), "{caps:?}");
    find(&caps, " NAK :draft/multiline");
}

// --- delivery ----------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn channel_batch_reaches_capable_and_fallback_clients_once_stored_and_logged() {
    let fx = fixture(true, true, true);
    let (a, b, c, b_hist, c_hist) = with_three_clients(
        Arc::clone(&fx.shared),
        |(mut w1, mut r1), (mut w2, mut r2), (mut w3, mut r3)| async move {
            login(&mut w1, &mut r1, "alice", ALICE, FULL).await;
            let _ = join(&mut w1, &mut r1, "#lab").await;
            login(&mut w2, &mut r2, "bob", BOB, CAPABLE).await;
            let _ = join(&mut w2, &mut r2, "#lab").await;
            login(&mut w3, &mut r3, "carol", CAROL, FALLBACK).await;
            let _ = join(&mut w3, &mut r3, "#lab").await;
            w1.write_all(SPEC_BATCH.as_bytes()).await.unwrap();
            let a = until(&mut r1, " BATCH -ml").await;
            let b = until(&mut r2, " BATCH -ml").await;
            let c = until(&mut r3, "everyone?").await;
            let c_rest = sync(&mut w3, &mut r3, "c").await;
            w2.write_all(b"CHATHISTORY LATEST #lab * 10\r\n")
                .await
                .unwrap();
            let b_hist = until(&mut r2, "BATCH -chathist").await;
            w3.write_all(b"CHATHISTORY LATEST #lab * 10\r\n")
                .await
                .unwrap();
            let c_hist = until(&mut r3, "BATCH -chathist").await;
            quit(&mut w1).await;
            quit(&mut w2).await;
            quit(&mut w3).await;
            let c = [c, c_rest].concat();
            (a, b, c, b_hist, c_hist)
        },
    )
    .await;

    // Capable recipient: the batch, tags on the opening line, lines as sent.
    let (head, r, inner) = ml_batch(&b);
    assert!(
        head.ends_with(&format!("{A} BATCH +{r} draft/multiline #lab")),
        "{head}"
    );
    let id = wire_tag(&head, "msgid").expect("msgid on the opening BATCH");
    assert!(id.starts_with("dsc"), "stored in history: {head}");
    let time = wire_tag(&head, "time").expect("time on the opening BATCH");
    assert_eq!(wire_tag(&head, "account").as_deref(), Some("alice"));
    assert_eq!(wire_tag(&head, "+note").as_deref(), Some("x"));
    assert_eq!(
        inner,
        vec![
            format!("@batch={r} {A} PRIVMSG #lab :  hello  "),
            format!("@batch={r} {A} PRIVMSG #lab :"),
            format!("@batch={r} {A} PRIVMSG #lab :how is "),
            format!("@batch={r};draft/multiline-concat {A} PRIVMSG #lab :everyone?"),
        ]
    );

    // Echo: the sender's copy is the same batch with the same msgid.
    let (echo_head, _, echo_inner) = ml_batch(&a);
    assert_eq!(wire_tag(&echo_head, "msgid"), Some(id.clone()));
    assert_eq!(echo_inner.len(), 4);

    // Fallback: no BATCH, no blank line, msgid and client tags on the first.
    assert_eq!(count(&c, "BATCH"), 0, "{c:?}");
    let got: Vec<&String> = c.iter().filter(|l| l.contains(" PRIVMSG #lab :")).collect();
    assert_eq!(
        got,
        vec![
            &format!("@+note=x;account=alice;msgid={id};time={time} {A} PRIVMSG #lab :  hello  "),
            &format!("@account=alice;time={time} {A} PRIVMSG #lab :how is "),
            &format!("@account=alice;time={time} {A} PRIVMSG #lab :everyone?"),
        ]
    );

    // One history row with the combined text.
    let rows = fx.hist.as_ref().unwrap().latest("#lab", 10).unwrap();
    let texts: Vec<&str> = rows.iter().map(|h| h.text.as_str()).collect();
    assert_eq!(texts, [SPEC_TEXT]);

    // One event-log record: combined text, the BATCH's client tags.
    let recs = wait_records(&fx.log_path, 4).await;
    let msgs: Vec<&Value> = recs.iter().filter(|r| r["command"] == "PRIVMSG").collect();
    assert_eq!(msgs.len(), 1, "{recs:?}");
    assert_eq!(msgs[0]["text"], SPEC_TEXT);
    assert_eq!(msgs[0]["msgid"], id.as_str());
    assert_eq!(msgs[0]["ts"], time.as_str());
    assert_eq!(msgs[0]["account"], "alice");
    assert_eq!(msgs[0]["target"], "#lab");
    assert_eq!(msgs[0]["tags"]["+note"], "x");

    // CHATHISTORY: a nested batch for bob, split lines (no blank) for carol.
    let start = b_hist
        .iter()
        .position(|l| l == ":cov.test BATCH +chathist draft/chathistory")
        .unwrap_or_else(|| panic!("{b_hist:?}"));
    let (hh, hr, hinner) = ml_batch(&b_hist[start..]);
    assert_eq!(
        hh,
        format!("@batch=chathist;msgid={id};time={time} {A} BATCH +{hr} draft/multiline #lab")
    );
    assert_eq!(
        hinner,
        vec![
            format!("@batch={hr} {A} PRIVMSG #lab :  hello  "),
            format!("@batch={hr} {A} PRIVMSG #lab :"),
            format!("@batch={hr} {A} PRIVMSG #lab :how is everyone?"),
        ]
    );
    assert_eq!(b_hist.last().unwrap(), ":cov.test BATCH -chathist");
    let start = c_hist
        .iter()
        .position(|l| l == ":cov.test BATCH +chathist draft/chathistory")
        .unwrap_or_else(|| panic!("{c_hist:?}"));
    assert_eq!(
        c_hist[start..].to_vec(),
        vec![
            ":cov.test BATCH +chathist draft/chathistory".to_string(),
            format!("@batch=chathist;msgid={id};time={time} {A} PRIVMSG #lab :  hello  "),
            format!("@batch=chathist;time={time} {A} PRIVMSG #lab :how is everyone?"),
            ":cov.test BATCH -chathist".to_string(),
        ]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn join_replay_splits_long_rows_without_raw_newlines() {
    let fx = fixture(true, true, false);
    let words = "word ".repeat(60);
    let text = "word ".repeat(180);
    let script = format!(
        "BATCH +j draft/multiline #long\r\n@batch=j PRIVMSG #long :{words}\r\n\
         @batch=j;draft/multiline-concat PRIVMSG #long :{words}\r\n\
         @batch=j;draft/multiline-concat PRIVMSG #long :{words}\r\nBATCH -j\r\n"
    );
    let (b, c) = with_three_clients(
        Arc::clone(&fx.shared),
        |(mut w1, mut r1), (mut w2, mut r2), (mut w3, mut r3)| async move {
            login(&mut w1, &mut r1, "alice", ALICE, FULL).await;
            let _ = join(&mut w1, &mut r1, "#long").await;
            w1.write_all(script.as_bytes()).await.unwrap();
            let _ = until(&mut r1, " BATCH -ml").await;
            // Neither negotiated draft/chathistory: JOIN replays history.
            login(&mut w2, &mut r2, "bob", BOB, CAPABLE).await;
            let _ = join(&mut w2, &mut r2, "#long").await;
            let b = until(&mut r2, " BATCH -ml").await;
            login(&mut w3, &mut r3, "carol", CAROL, FALLBACK).await;
            let _ = join(&mut w3, &mut r3, "#long").await;
            let c = sync(&mut w3, &mut r3, "c").await;
            quit(&mut w1).await;
            quit(&mut w2).await;
            quit(&mut w3).await;
            (b, c)
        },
    )
    .await;
    let rows = fx.hist.as_ref().unwrap().latest("#long", 10).unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].text, text);

    let marker = " PRIVMSG #long :";
    let (head, r, inner) = ml_batch(&b);
    assert!(wire_tag(&head, "msgid").unwrap().starts_with("dsc"), "{head}");
    assert_eq!(inner.len(), 3, "{inner:?}");
    assert!(inner[0].starts_with(&format!("@batch={r} ")));
    for l in &inner[1..] {
        assert!(
            l.starts_with(&format!("@batch={r};draft/multiline-concat ")),
            "{l}"
        );
    }
    let joined: String = inner.iter().map(|l| l.split_once(marker).unwrap().1).collect();
    assert_eq!(joined, text);
    for l in inner.iter().chain(c.iter()) {
        assert!(l.len() < 512, "{} bytes: {l}", l.len());
    }

    let replayed: Vec<&String> = c.iter().filter(|l| l.contains(marker)).collect();
    assert_eq!(replayed.len(), 3, "{c:?}");
    assert_eq!(count(&c, "BATCH"), 0, "{c:?}");
    assert!(wire_tag(replayed[0], "msgid").is_some());
    assert!(replayed[1..].iter().all(|l| wire_tag(l, "msgid").is_none()));
    let joined: String = replayed
        .iter()
        .map(|l| l.split_once(marker).unwrap().1)
        .collect();
    assert_eq!(joined, text);
}

// --- validation --------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn invalid_batches_fail_and_deliver_nothing() {
    let fx = fixture(true, false, false);
    let mut script = String::from(concat!(
        "BATCH +m1 draft/multiline #lab\r\n",
        "@batch=m1 PRIVMSG #lab :a\r\n",
        "@batch=m1 NOTICE #lab :b\r\n",
        "@batch=m1 PRIVMSG #lab :swallowed\r\n",
        "BATCH -m1\r\n",
        "BATCH +t1 draft/multiline #lab\r\n",
        "@batch=t1 PRIVMSG #other :a\r\n",
        "BATCH -t1\r\n",
        "BATCH +c1 draft/multiline #lab\r\n",
        "@batch=c1 PRIVMSG #lab :hello \r\n",
        "@batch=c1;draft/multiline-concat PRIVMSG #lab :\r\n",
        "BATCH -c1\r\n",
        "BATCH +k1 draft/multiline #lab\r\n",
        "@batch=k1 PRIVMSG #lab :\r\n",
        "@batch=k1 PRIVMSG #lab :\r\n",
        "BATCH -k1\r\n",
        "BATCH +e1 draft/multiline #lab\r\n",
        "BATCH -e1\r\n",
        "BATCH +g1 draft/multiline #lab\r\n",
        "@batch=g1;+note=x PRIVMSG #lab :tagged\r\n",
        "BATCH -g1\r\n",
        "BATCH +w1 chathistory #lab\r\n",
        "BATCH +n1 draft/multiline #lab\r\n",
        "BATCH +n2 draft/multiline #lab\r\n",
        "@batch=n2 PRIVMSG #lab :dropped\r\n",
        "@batch=n1 PRIVMSG #lab :kept\r\n",
        "BATCH -n2\r\n",
        "BATCH -n1\r\n",
        "BATCH +l1 draft/multiline #lab\r\n",
    ));
    for _ in 0..=200 {
        script.push_str("@batch=l1 PRIVMSG #lab :x\r\n");
    }
    script.push_str("BATCH -l1\r\nBATCH +x1 draft/multiline #lab\r\n");
    for _ in 0..3 {
        script.push_str(&format!("@batch=x1 PRIVMSG #lab :{}\r\n", "y".repeat(6000)));
    }
    // Exactly max-bytes (separators included) is accepted.
    script.push_str("BATCH -x1\r\nBATCH +ok draft/multiline #lab\r\n");
    for (ch, n) in [('a', 8000), ('b', 8000), ('c', 382)] {
        let body: String = std::iter::repeat(ch).take(n).collect();
        script.push_str(&format!("@batch=ok PRIVMSG #lab :{body}\r\n"));
    }
    script.push_str("BATCH -ok\r\n");

    let (a, b, c) = with_three_clients(
        Arc::clone(&fx.shared),
        |(mut w1, mut r1), (mut w2, mut r2), (mut w3, mut r3)| async move {
            login(&mut w1, &mut r1, "alice", ALICE, CAPABLE).await;
            let _ = join(&mut w1, &mut r1, "#lab").await;
            login(&mut w2, &mut r2, "bob", BOB, CAPABLE).await;
            let _ = join(&mut w2, &mut r2, "#lab").await;
            login(&mut w3, &mut r3, "carol", CAROL, FALLBACK).await;
            let _ = join(&mut w3, &mut r3, "#lab").await;
            w1.write_all(script.as_bytes()).await.unwrap();
            let a = sync(&mut w1, &mut r1, "a").await;
            // Without the cap a BATCH is refused and its lines are not sent alone.
            w3.write_all(
                b"BATCH +z draft/multiline #lab\r\n@batch=z PRIVMSG #lab :never\r\nBATCH -z\r\n",
            )
            .await
            .unwrap();
            let c = sync(&mut w3, &mut r3, "c").await;
            let b = sync(&mut w2, &mut r2, "b").await;
            quit(&mut w1).await;
            quit(&mut w2).await;
            quit(&mut w3).await;
            (a, b, c)
        },
    )
    .await;
    let fails: Vec<&String> = a.iter().filter(|l| l.contains(" FAIL ")).collect();
    let invalid = ":cov.test FAIL BATCH MULTILINE_INVALID :";
    assert_eq!(
        fails,
        vec![
            &format!("{invalid}Invalid multiline batch"),
            &":cov.test FAIL BATCH MULTILINE_INVALID_TARGET #lab #other :Invalid multiline target"
                .to_string(),
            &format!("{invalid}Invalid multiline batch with concatenated blank line"),
            &format!("{invalid}Invalid multiline batch with blank lines only"),
            &format!("{invalid}Invalid multiline batch with no lines"),
            &format!(
                "{invalid}Only batch and draft/multiline-concat tags are allowed inside a multiline batch"
            ),
            &format!("{invalid}Unsupported batch type"),
            &format!("{invalid}Another multiline batch is already open"),
            &":cov.test FAIL BATCH MULTILINE_MAX_LINES 200 :Multiline batch max-lines exceeded"
                .to_string(),
            &":cov.test FAIL BATCH MULTILINE_MAX_BYTES 16384 :Multiline batch max-bytes exceeded"
                .to_string(),
        ]
    );
    assert_eq!(
        find(&c, " FAIL "),
        &format!(
            "{invalid}Negotiate batch and draft/multiline before sending a multiline batch"
        )
    );

    // bob got exactly the two valid batches.
    assert_eq!(count(&b, " draft/multiline #lab"), 2, "{b:?}");
    for gone in ["swallowed", ":a", "tagged", "dropped", "never", ":x", "yyy"] {
        assert!(
            !b.iter()
                .any(|l| l.contains(" PRIVMSG ") && l.ends_with(gone)),
            "{gone} leaked: {b:?}"
        );
    }
    let (_, _, kept) = ml_batch(&b);
    assert_eq!(kept.len(), 1);
    assert!(kept[0].ends_with(" PRIVMSG #lab :kept"), "{kept:?}");
    let last = b
        .iter()
        .rposition(|l| l.contains(" BATCH +") && l.contains(" draft/multiline "))
        .unwrap();
    let (_, _, big) = ml_batch(&b[last..]);
    let sizes: Vec<usize> = big
        .iter()
        .map(|l| l.split_once(" PRIVMSG #lab :").unwrap().1.len())
        .collect();
    assert_eq!(sizes, [8000, 8000, 382]);
}

// --- flood control -------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn a_whole_batch_is_charged_as_one_line() {
    // 7 login lines + JOIN + BATCH + PING = 10 charged; 200 inner lines free.
    let fx = fixture_with(true, false, false, |cfg| {
        cfg.limits.flood_lines_per_window = 12;
    });
    let mut script = String::from("BATCH +f draft/multiline #lab\r\n");
    for i in 0..200 {
        script.push_str(&format!("@batch=f PRIVMSG #lab :line {i}\r\n"));
    }
    script.push_str("BATCH -f\r\n");
    let (a, a_flood, b) = with_two_clients(
        Arc::clone(&fx.shared),
        |(mut w1, mut r1), (mut w2, mut r2)| async move {
            login(&mut w1, &mut r1, "alice", ALICE, CAPABLE).await;
            let _ = join(&mut w1, &mut r1, "#lab").await;
            login(&mut w2, &mut r2, "bob", BOB, CAPABLE).await;
            let _ = join(&mut w2, &mut r2, "#lab").await;
            w1.write_all(script.as_bytes()).await.unwrap();
            let a = sync(&mut w1, &mut r1, "a").await;
            let b = until(&mut r2, " BATCH -ml").await;
            // Ordinary lines are still counted: three more pass the limit.
            w1.write_all(b"PRIVMSG #lab :1\r\nPRIVMSG #lab :2\r\nPRIVMSG #lab :3\r\n")
                .await
                .unwrap();
            let a_flood = until(&mut r1, "Excess Flood").await;
            quit(&mut w2).await;
            (a, a_flood, b)
        },
    )
    .await;
    assert!(a.iter().any(|l| l.ends_with("PONG cov.test :a")), "{a:?}");
    assert_eq!(count(&a, "ERROR"), 0, "{a:?}");
    let (_, _, inner) = ml_batch(&b);
    assert_eq!(inner.len(), 200);
    assert!(inner[199].ends_with(":line 199"));
    find(&a_flood, "Excess Flood");
}

// --- routing -------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn edits_offline_dms_notices_and_archived_channels_use_the_message_path() {
    let fx = fixture(true, true, true);
    let (a, b) = with_two_clients(
        Arc::clone(&fx.shared),
        |(mut w1, mut r1), (mut w2, mut r2)| async move {
            login(&mut w1, &mut r1, "alice", ALICE, FULL).await;
            let _ = join(&mut w1, &mut r1, "#lab").await;
            login(&mut w2, &mut r2, "bob", BOB, CAPABLE).await;
            let _ = join(&mut w2, &mut r2, "#lab").await;
            w1.write_all(b"PRIVMSG #lab :orig\r\n").await.unwrap();
            let orig = until(&mut r2, ":orig").await;
            let id = wire_tag(find(&orig, ":orig"), "msgid").unwrap();
            let script = format!(
                "@+dsc/edit={id} BATCH +e draft/multiline #lab\r\n\
                 @batch=e PRIVMSG #lab :fixed\r\n@batch=e PRIVMSG #lab :twice\r\nBATCH -e\r\n\
                 BATCH +d draft/multiline carol\r\n\
                 @batch=d PRIVMSG carol :are you\r\n@batch=d PRIVMSG carol :there?\r\nBATCH -d\r\n\
                 BATCH +n draft/multiline bob\r\n\
                 @batch=n NOTICE bob :n1\r\n@batch=n NOTICE bob :n2\r\nBATCH -n\r\n\
                 MODE #lab +A\r\n\
                 BATCH +x draft/multiline #lab\r\n@batch=x PRIVMSG #lab :archived\r\nBATCH -x\r\n"
            );
            w1.write_all(script.as_bytes()).await.unwrap();
            let a = sync(&mut w1, &mut r1, "a").await;
            let b = sync(&mut w2, &mut r2, "b").await;
            quit(&mut w1).await;
            quit(&mut w2).await;
            (a, [orig, b].concat())
        },
    )
    .await;
    let orig_id = wire_tag(find(&b, "PRIVMSG #lab :orig"), "msgid").unwrap();

    // Edit: relayed as a batch with the edit tag, a dse id, not stored.
    let (edit_head, _, edit_inner) = ml_batch(&b);
    assert_eq!(wire_tag(&edit_head, "+dsc/edit"), Some(orig_id.clone()));
    let edit_id = wire_tag(&edit_head, "msgid").unwrap();
    assert!(edit_id.starts_with("dse-"), "{edit_head}");
    assert_eq!(edit_inner.len(), 2);
    let rows = fx.hist.as_ref().unwrap().latest("#lab", 10).unwrap();
    let texts: Vec<&str> = rows.iter().map(|h| h.text.as_str()).collect();
    assert_eq!(texts, ["orig"], "edit not appended to history");

    // Offline DM: echoed to alice as a batch, delivered to no one else.
    let dm = a
        .iter()
        .position(|l| l.contains(" draft/multiline carol"))
        .unwrap_or_else(|| panic!("{a:?}"));
    let (_, _, dm_inner) = ml_batch(&a[dm..]);
    assert!(dm_inner[1].ends_with(" PRIVMSG carol :there?"), "{dm_inner:?}");

    // NOTICE batch to a nick.
    let n = b
        .iter()
        .position(|l| l.contains(" draft/multiline bob"))
        .unwrap_or_else(|| panic!("{b:?}"));
    let (_, nr, n_inner) = ml_batch(&b[n..]);
    assert_eq!(
        n_inner,
        vec![
            format!("@batch={nr} {A} NOTICE bob :n1"),
            format!("@batch={nr} {A} NOTICE bob :n2"),
        ]
    );

    // Archived channel: 404, nothing relayed.
    find(&a, " 404 alice #lab :Cannot send to channel");
    assert_eq!(count(&b, "archived"), 0, "{b:?}");

    // JOIN×2, orig, edit, offline DM, NOTICE, ARCHIVE.
    let recs = wait_records(&fx.log_path, 7).await;
    let by_text = |t: &str| {
        recs.iter()
            .find(|r| r["text"] == t)
            .unwrap_or_else(|| panic!("no record {t:?}: {recs:?}"))
    };
    let edit = by_text("fixed\ntwice");
    assert_eq!(edit["msgid"], edit_id.as_str());
    assert_eq!(edit["tags"]["+dsc/edit"], orig_id.as_str());
    let dm = by_text("are you\nthere?");
    assert_eq!(dm["target"], "carol");
    assert_eq!(dm["target_account"], "carol");
    let notice = by_text("n1\nn2");
    assert_eq!(notice["command"], "NOTICE");
    assert_eq!(notice["target_account"], "bob");
    assert!(recs.iter().all(|r| r["text"] != "archived"));
}

#[tokio::test(flavor = "multi_thread")]
async fn disconnect_mid_batch_discards_it() {
    let fx = fixture(true, true, true);
    let b = with_two_clients(
        Arc::clone(&fx.shared),
        |(mut w1, mut r1), (mut w2, mut r2)| async move {
            login(&mut w1, &mut r1, "alice", ALICE, CAPABLE).await;
            let _ = join(&mut w1, &mut r1, "#lab").await;
            login(&mut w2, &mut r2, "bob", BOB, CAPABLE).await;
            let _ = join(&mut w2, &mut r2, "#lab").await;
            w1.write_all(
                b"BATCH +q draft/multiline #lab\r\n@batch=q PRIVMSG #lab :half\r\nQUIT :gone\r\n",
            )
            .await
            .unwrap();
            let b = until(&mut r2, " QUIT :gone").await;
            let b2 = sync(&mut w2, &mut r2, "b").await;
            quit(&mut w2).await;
            [b, b2].concat()
        },
    )
    .await;
    assert_eq!(count(&b, "half"), 0, "{b:?}");
    assert_eq!(count(&b, "BATCH"), 0, "{b:?}");
    assert!(fx
        .hist
        .as_ref()
        .unwrap()
        .latest("#lab", 10)
        .unwrap()
        .is_empty());
    let recs = wait_records(&fx.log_path, 2).await;
    assert!(
        recs.iter().all(|r| r["command"] == "JOIN"),
        "only the joins: {recs:?}"
    );
}
