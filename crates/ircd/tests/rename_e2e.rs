//! IRCv3 `draft/channel-rename` in org mode: `RENAME`, its errors, delivery
//! to capable and fallback clients, the event-log record, reserved old names
//! (`FAIL JOIN CHANNEL_RENAMED` / `470` / `403`), and persistence across a
//! restart. See docs/protocol.md § Channel rename.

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

const RENAME_CAP: &str = "draft/channel-rename";
const A: &str = ":alice!alice@dsc.local";

struct Fixture {
    dir: TempDir,
    hist: Option<Arc<HistoryStore>>,
    store: Option<Arc<OrgStore>>,
    log_path: PathBuf,
    shared: Arc<Mutex<Shared>>,
}

fn config(dir: &Path, org: bool, history: bool, log: bool) -> Config {
    let data = dir.join("data");
    let mut cfg = base_cfg(history.then(|| data.join("history.sqlite3")));
    cfg.org.enabled = org;
    cfg.org.path = data.join("org.sqlite3");
    cfg.event_log.enabled = log;
    cfg.event_log.path = data.join("events.ndjson");
    for (name, password) in [("bob", "hunter2"), ("carol", "carolpw")] {
        cfg.accounts.push(AccountSection {
            name: name.into(),
            password: password.into(),
        });
    }
    cfg.validate().unwrap();
    cfg
}

/// Shared state over the files in `dir` (a fresh start or a restart).
fn open_state(
    dir: &Path,
    org: bool,
    history: bool,
    log: bool,
) -> (
    Arc<Mutex<Shared>>,
    Option<Arc<HistoryStore>>,
    Option<Arc<OrgStore>>,
) {
    let cfg = Arc::new(config(dir, org, history, log));
    let hist = history.then(|| Arc::new(HistoryStore::open(&cfg.history.path, 100).unwrap()));
    let event_log = log.then(|| Arc::new(EventLog::open(&cfg.event_log.path).unwrap()));
    let store = org.then(|| Arc::new(OrgStore::open(&cfg.org.path).unwrap()));
    let mut state = Shared::new(Arc::clone(&cfg), hist.clone());
    state.set_event_log(event_log);
    state.set_org_store(store.clone()).unwrap();
    (Arc::new(Mutex::new(state)), hist, store)
}

fn fixture(org: bool, history: bool, log: bool) -> Fixture {
    let dir = tempdir().unwrap();
    let (shared, hist, store) = open_state(dir.path(), org, history, log);
    let log_path = dir.path().join("data").join("events.ndjson");
    Fixture {
        dir,
        hist,
        store,
        log_path,
        shared,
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

/// Send `line` and read until a line contains `needle`.
async fn say(w: &mut Writer, r: &mut Reader, line: &str, needle: &str) -> Vec<String> {
    w.write_all(format!("{line}\r\n").as_bytes()).await.unwrap();
    until(r, needle).await
}

/// JOIN `chan` and read through `366`.
async fn join(w: &mut Writer, r: &mut Reader, chan: &str) -> Vec<String> {
    say(w, r, &format!("JOIN {chan}"), &format!(" {chan} :End of /NAMES")).await
}

/// `PING :token` after whatever came before; read through its `PONG`.
async fn sync(w: &mut Writer, r: &mut Reader, token: &str) -> Vec<String> {
    say(w, r, &format!("PING :{token}"), &format!("PONG cov.test :{token}")).await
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

// --- rename and delivery --------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn rename_keeps_state_history_and_renders_per_caps() {
    let fx = fixture(true, true, true);
    let (a, b, c) = with_three_clients(
        Arc::clone(&fx.shared),
        |(mut w1, mut r1), (mut w2, mut r2), (mut w3, mut r3)| async move {
            login(
                &mut w1,
                &mut r1,
                "alice",
                ALICE,
                "draft/channel-rename message-tags server-time",
            )
            .await;
            login(&mut w2, &mut r2, "bob", BOB, "").await;
            login(&mut w3, &mut r3, "carol", CAROL, RENAME_CAP).await;
            let _ = join(&mut w1, &mut r1, "#old").await;
            let _ = say(&mut w1, &mut r1, "TOPIC #old :plans", "TOPIC #old").await;
            let _ = say(&mut w1, &mut r1, "MODE #old +b spam!*@*", "MODE #old").await;
            let _ = join(&mut w2, &mut r2, "#old").await;
            let _ = join(&mut w3, &mut r3, "#old").await;
            w1.write_all(b"PRIVMSG #old :before\r\n").await.unwrap();
            let _ = until(&mut r2, "PRIVMSG #old :before").await;
            let _ = until(&mut r3, "PRIVMSG #old :before").await;

            let mut a = say(&mut w1, &mut r1, "RENAME #old #new :tidy", " RENAME ").await;
            let mut b = until(&mut r2, " #new :End of /NAMES list").await;
            let mut c = until(&mut r3, " RENAME ").await;

            // State kept: modes, bans, topic; the members' sessions follow.
            a.extend(say(&mut w1, &mut r1, "MODE #new", " 324 ").await);
            a.extend(say(&mut w1, &mut r1, "MODE #new b", " 368 ").await);
            b.extend(say(&mut w2, &mut r2, "TOPIC #new", " 332 ").await);
            w2.write_all(b"PRIVMSG #new :after\r\n").await.unwrap();
            b.extend(sync(&mut w2, &mut r2, "b").await);
            let _ = until(&mut r1, "PRIVMSG #new :after").await;
            c.extend(until(&mut r3, "PRIVMSG #new :after").await);
            // History rows moved before the line went out: the only
            // `#new :before` carol can see is the replayed row.
            w3.write_all(b"CHATHISTORY LATEST #new * 10\r\n").await.unwrap();
            c.extend(sync(&mut w3, &mut r3, "c").await);
            c.extend(say(&mut w3, &mut r3, "PRIVMSG #old :lost", " 404 ").await);
            b.extend(say(&mut w2, &mut r2, "PART #new :bye", "PART #new").await);
            quit(&mut w1).await;
            quit(&mut w2).await;
            quit(&mut w3).await;
            (a, b, c)
        },
    )
    .await;

    // Capable renamer: the RENAME line, with the event record's msgid.
    let echo = find(&a, " RENAME ");
    assert!(echo.ends_with(&format!("{A} RENAME #old #new :tidy")), "{echo}");
    let wire_msgid = wire_tag(echo, "msgid").expect("msgid with message-tags");
    assert!(wire_tag(echo, "time").is_some(), "{echo}");
    find(&a, " 324 alice #new :+nt");
    find(&a, " 367 alice #new :spam!*@*");
    assert_eq!(count(&a, " PART "), 0, "{a:?}");

    // Capable member without message-tags: the bare line.
    assert!(c.iter().any(|l| l == &format!("{A} RENAME #old #new :tidy")), "{c:?}");
    assert_eq!(count(&c, " JOIN "), 0, "{c:?}");
    find(&c, "PRIVMSG #new :before");
    find(&c, " 404 carol #old ");

    // Fallback: own PART with the reason, own JOIN, then the JOIN burst.
    let at = |needle: &str| {
        b.iter()
            .position(|l| l.contains(needle))
            .unwrap_or_else(|| panic!("{needle:?}: {b:?}"))
    };
    let part = at(":bob!bob@dsc.local PART #old :tidy");
    let join = at(":bob!bob@dsc.local JOIN :#new");
    let topic = at(":cov.test 332 bob #new :plans");
    let names = at(":cov.test 353 bob = #new :@alice bob carol");
    let end = at(":cov.test 366 bob #new :End of /NAMES list");
    assert!(part < join && join < topic && topic < names && names < end, "{b:?}");
    assert_eq!(count(&b, " RENAME "), 0, "{b:?}");
    find(&b, ":bob!bob@dsc.local PART #new :bye");
    assert_eq!(count(&b, " 442 "), 0, "session follows the rename: {b:?}");

    // History: same rows (same msgids) under the new name.
    let hist = fx.hist.as_ref().unwrap();
    assert!(hist.latest("#old", 10).unwrap().is_empty());
    let rows = hist.latest("#new", 10).unwrap();
    let texts: Vec<&str> = rows.iter().map(|h| h.text.as_str()).collect();
    assert_eq!(texts, ["before", "after"]);

    // Event log: one RENAME, between the messages, and no PART / JOIN for
    // the fallback.
    let recs = wait_records(&fx.log_path, 7).await;
    let cmds: Vec<&str> = recs.iter().map(|r| r["command"].as_str().unwrap()).collect();
    assert_eq!(
        cmds,
        ["JOIN", "JOIN", "JOIN", "PRIVMSG", "RENAME", "PRIVMSG", "PART"],
        "{recs:?}"
    );
    assert_eq!(recs[3]["target"], "#old");
    assert_eq!(recs[3]["msgid"], rows[0].msgid().as_str(), "history id kept");
    let rn = &recs[4];
    assert_eq!(rn["prefix"], "alice!alice@dsc.local");
    assert_eq!(rn["account"], "alice");
    assert!(rn["target_account"].is_null());
    assert_eq!(rn["target"], "#old");
    assert_eq!(rn["text"], "#new");
    assert!(rn["tags"].as_object().unwrap().is_empty());
    assert_eq!(rn["msgid"], wire_msgid.as_str());
    assert_eq!(recs[5]["target"], "#new");
    assert_eq!(recs[6]["target"], "#new");

    let g = fx.shared.lock().await;
    assert!(!g.has_channel("#old"));
    let ch = g.channel("#new").unwrap();
    assert!(ch.accounts.ops.contains("alice"));
    assert!(ch.accounts.members.contains("carol"));
    assert!(!ch.accounts.members.contains("bob"), "bob parted #new");
}

#[tokio::test(flavor = "multi_thread")]
async fn rename_errors_and_case_only_rename() {
    let fx = fixture(true, false, false);
    let (a, b) = with_two_clients(
        Arc::clone(&fx.shared),
        |(mut w1, mut r1), (mut w2, mut r2)| async move {
            login(&mut w1, &mut r1, "alice", ALICE, RENAME_CAP).await;
            login(&mut w2, &mut r2, "bob", BOB, "").await;
            for chan in ["#lab", "#taken", "#gdm-ab", "#arch", "#secret"] {
                let _ = join(&mut w1, &mut r1, chan).await;
            }
            let _ = say(&mut w1, &mut r1, "MODE #arch +A", "MODE #arch").await;
            let _ = say(&mut w1, &mut r1, "MODE #secret +i", "MODE #secret").await;
            let _ = join(&mut w2, &mut r2, "#lab").await;

            for line in [
                "RENAME #lab",
                "RENAME #nope #x",
                "RENAME #secret #x",
                "RENAME #taken #x",
                "RENAME #lab #x",
            ] {
                w2.write_all(format!("{line}\r\n").as_bytes()).await.unwrap();
            }
            let b = sync(&mut w2, &mut r2, "b").await;

            let long = "r".repeat(391);
            for line in [
                "RENAME #lab nohash".to_string(),
                "RENAME #gdm-ab #x".to_string(),
                "RENAME #lab #GDM-x".to_string(),
                "RENAME #arch #x".to_string(),
                "RENAME #lab #TAKEN".to_string(),
                "RENAME #lab #lab".to_string(),
                format!("RENAME #lab #x :{long}"),
            ] {
                w1.write_all(format!("{line}\r\n").as_bytes()).await.unwrap();
            }
            let mut a = sync(&mut w1, &mut r1, "a").await;

            // Case-only rename: allowed; bob (no cap) still learns the new
            // spelling, and the old one redirects.
            a.extend(say(&mut w1, &mut r1, "RENAME #lab #Lab :case", " RENAME ").await);
            let mut b2 = until(&mut r2, " #Lab :End of /NAMES list").await;
            b2.extend(say(&mut w2, &mut r2, "JOIN #lab", " 470 ").await);
            b2.extend(sync(&mut w2, &mut r2, "b2").await);
            quit(&mut w1).await;
            quit(&mut w2).await;
            (a, [b, b2].concat())
        },
    )
    .await;

    find(&b, ":cov.test 461 bob RENAME :Not enough parameters");
    find(&b, ":cov.test 403 bob #nope :No such channel");
    find(&b, ":cov.test 403 bob #secret :No such channel");
    find(&b, ":cov.test 442 bob #taken :You're not on that channel");
    find(&b, ":cov.test 482 bob #lab :You're not channel operator");

    for want in [
        ":cov.test FAIL RENAME CANNOT_RENAME #lab nohash :Invalid channel name",
        ":cov.test FAIL RENAME CANNOT_RENAME #gdm-ab #x :Group direct message channels cannot be renamed",
        ":cov.test FAIL RENAME CANNOT_RENAME #lab #GDM-x :Group direct message channels cannot be renamed",
        ":cov.test FAIL RENAME CANNOT_RENAME #arch #x :Archived channels cannot be renamed",
        ":cov.test FAIL RENAME CHANNEL_NAME_IN_USE #lab #TAKEN :The channel name is already taken",
        ":cov.test FAIL RENAME CANNOT_RENAME #lab #lab :The channel already has that name",
        ":cov.test FAIL RENAME CANNOT_RENAME #lab #x :Reason too long",
    ] {
        find(&a, want);
    }
    find(&a, &format!("{A} RENAME #lab #Lab :case"));

    find(&b, ":bob!bob@dsc.local PART #lab :case");
    find(&b, ":bob!bob@dsc.local JOIN :#Lab");
    find(
        &b,
        ":cov.test 470 bob #lab #Lab :The channel has been renamed",
    );
    assert_eq!(count(&b, " JOIN :#lab"), 0, "{b:?}");

    let g = fx.shared.lock().await;
    assert!(g.has_channel("#Lab") && !g.has_channel("#lab"));
    for chan in ["#taken", "#gdm-ab", "#arch", "#secret"] {
        assert!(g.has_channel(chan), "{chan} unchanged");
    }
    assert!(!g.has_channel("#x"));
}

#[tokio::test(flavor = "multi_thread")]
async fn org_off_rename_is_unknown_and_not_advertised() {
    let fx = fixture(false, false, false);
    let lines = common::with_client(Arc::clone(&fx.shared), 51, |mut w, mut r| async move {
        w.write_all(b"CAP LS 302\r\nCAP REQ :draft/channel-rename\r\n")
            .await
            .unwrap();
        let mut lines = until(&mut r, " NAK ").await;
        w.write_all(b"CAP END\r\nNICK a\r\nUSER a 0 * :A\r\n")
            .await
            .unwrap();
        lines.extend(until(&mut r, " 001 a ").await);
        lines.extend(join(&mut w, &mut r, "#a").await);
        lines.extend(say(&mut w, &mut r, "RENAME #a #b :x", " 421 ").await);
        quit(&mut w).await;
        lines
    })
    .await;
    assert!(!find(&lines, " LS :").contains(RENAME_CAP), "{lines:?}");
    find(&lines, " NAK :draft/channel-rename");
    find(&lines, ":cov.test 421 a RENAME :Unknown command");
    let g = fx.shared.lock().await;
    assert!(g.renamed_to("#a").is_none());
}

// --- reserved old names -----------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn join_old_name_redirects_only_who_may_see_it() {
    let fx = fixture(true, false, false);
    let (a, b, c) = with_three_clients(
        Arc::clone(&fx.shared),
        |(mut w1, mut r1), (mut w2, mut r2), (mut w3, mut r3)| async move {
            login(&mut w1, &mut r1, "alice", ALICE, RENAME_CAP).await;
            login(&mut w2, &mut r2, "bob", BOB, "").await;
            login(&mut w3, &mut r3, "carol", CAROL, RENAME_CAP).await;
            let _ = join(&mut w1, &mut r1, "#old").await;
            let mut a = say(&mut w1, &mut r1, "RENAME #old #new", " RENAME ").await;
            a.extend(say(&mut w1, &mut r1, "MODE #new +i", "MODE #new").await);

            // Hidden from both until invited: 403, cap or not.
            let mut b = say(&mut w2, &mut r2, "JOIN #old", " 403 ").await;
            let mut c = say(&mut w3, &mut r3, "JOIN #OLD", " 403 ").await;

            let _ = say(&mut w1, &mut r1, "INVITE bob #new", " 341 ").await;
            let _ = say(&mut w1, &mut r1, "INVITE carol #new", " 341 ").await;
            let _ = until(&mut r2, " INVITE ").await;
            let _ = until(&mut r3, " INVITE ").await;
            // Without the cap: 470, then joined to the new name.
            b.extend(say(&mut w2, &mut r2, "JOIN #old", " #new :End of /NAMES").await);
            // With it: FAIL only; the client joins the new name itself.
            c.extend(say(&mut w3, &mut r3, "JOIN #old", "FAIL JOIN").await);
            c.extend(sync(&mut w3, &mut r3, "c").await);
            quit(&mut w1).await;
            quit(&mut w2).await;
            quit(&mut w3).await;
            (a, b, c)
        },
    )
    .await;
    find(&a, &format!("{A} RENAME #old #new :"));
    find(&b, ":cov.test 403 bob #old :No such channel");
    find(&c, ":cov.test 403 carol #OLD :No such channel");
    find(&b, ":cov.test 470 bob #old #new :The channel has been renamed");
    find(&b, ":bob!bob@dsc.local JOIN :#new");
    find(
        &c,
        ":cov.test FAIL JOIN CHANNEL_RENAMED #old #new :The channel has been renamed",
    );
    assert_eq!(count(&c, " JOIN :"), 0, "{c:?}");
    assert_eq!(count(&b, " JOIN :#old"), 0, "{b:?}");

    let g = fx.shared.lock().await;
    assert!(!g.has_channel("#old") && !g.has_channel("#OLD"), "never created");
    assert!(g.channel("#new").unwrap().accounts.members.contains("bob"));
}

#[tokio::test(flavor = "multi_thread")]
async fn rename_back_is_allowed_and_reserved_names_are_refused() {
    let fx = fixture(true, false, false);
    let lines = common::with_client(Arc::clone(&fx.shared), 52, |mut w, mut r| async move {
        login(&mut w, &mut r, "alice", ALICE, RENAME_CAP).await;
        let _ = join(&mut w, &mut r, "#a").await;
        let _ = join(&mut w, &mut r, "#other").await;
        let mut lines = say(&mut w, &mut r, "RENAME #a #b", " RENAME ").await;
        for line in ["RENAME #other #a", "RENAME #other #A"] {
            w.write_all(format!("{line}\r\n").as_bytes()).await.unwrap();
        }
        lines.extend(sync(&mut w, &mut r, "1").await);
        lines.extend(say(&mut w, &mut r, "RENAME #b #a :back", " RENAME #b ").await);
        lines.extend(say(&mut w, &mut r, "RENAME #other #b", "FAIL").await);
        // The renamer's own session follows: it can still part the channel.
        lines.extend(say(&mut w, &mut r, "PART #a", "PART #a").await);
        quit(&mut w).await;
        lines
    })
    .await;
    find(&lines, &format!("{A} RENAME #a #b :"));
    find(
        &lines,
        ":cov.test FAIL RENAME CHANNEL_NAME_IN_USE #other #a :The channel name is already taken",
    );
    find(
        &lines,
        ":cov.test FAIL RENAME CHANNEL_NAME_IN_USE #other #A :The channel name is already taken",
    );
    find(&lines, &format!("{A} RENAME #b #a :back"));
    find(
        &lines,
        ":cov.test FAIL RENAME CHANNEL_NAME_IN_USE #other #b :The channel name is already taken",
    );
    find(&lines, &format!("{A} PART #a"));
    assert_eq!(count(&lines, " 442 "), 0, "{lines:?}");

    let g = fx.shared.lock().await;
    assert!(g.has_channel("#a") && g.has_channel("#other") && !g.has_channel("#b"));
    assert_eq!(g.renamed_to("#b"), Some("#a"));
    assert_eq!(g.renamed_to("#a"), None, "back to it: no longer reserved");
}

// --- restart ----------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn rename_survives_restart() {
    let fx = fixture(true, true, true);
    let _ = common::with_client(Arc::clone(&fx.shared), 53, |mut w, mut r| async move {
        login(&mut w, &mut r, "alice", ALICE, RENAME_CAP).await;
        let _ = join(&mut w, &mut r, "#old").await;
        let _ = say(&mut w, &mut r, "TOPIC #old :kept", "TOPIC #old").await;
        let _ = say(&mut w, &mut r, "MODE #old +i", "MODE #old").await;
        let _ = say(&mut w, &mut r, "INVITE carol #old", " 341 ").await;
        w.write_all(b"PRIVMSG #old :before\r\n").await.unwrap();
        let _ = say(&mut w, &mut r, "RENAME #old #new :moved", " RENAME ").await;
        quit(&mut w).await;
    })
    .await;
    let before = fx.hist.as_ref().unwrap().latest("#new", 10).unwrap();
    assert_eq!(before.len(), 1);
    // Flush the writer thread, then check the file directly.
    let store = fx.store.as_ref().unwrap();
    let names: Vec<String> = store.load().unwrap().into_iter().map(|c| c.name).collect();
    assert_eq!(names, ["#new"]);
    assert_eq!(
        store.load_aliases().unwrap(),
        vec![("#old".to_string(), "#new".to_string())]
    );

    // Restart over the same files (event log off: the first writer still
    // holds its lock).
    let (shared, hist, _store) = open_state(fx.dir.path(), true, true, false);
    {
        let g = shared.lock().await;
        assert!(!g.has_channel("#old"));
        let ch = g.channel("#new").unwrap();
        assert_eq!(ch.topic.as_deref(), Some("kept"));
        assert!(ch.mode_i);
        assert!(ch.accounts.ops.contains("alice"));
        assert!(ch.accounts.invites.contains("carol"));
        assert_eq!(g.renamed_to("#old"), Some("#new"));
    }
    let after = hist.unwrap().latest("#new", 10).unwrap();
    assert_eq!(after.len(), 1);
    assert_eq!(after[0].msgid(), before[0].msgid());

    let lines = common::with_client(Arc::clone(&shared), 54, |mut w, mut r| async move {
        login(&mut w, &mut r, "carol", CAROL, RENAME_CAP).await;
        let mut lines = say(&mut w, &mut r, "JOIN #old", "FAIL JOIN").await;
        lines.extend(join(&mut w, &mut r, "#new").await);
        // JOIN auto-replay follows `366`.
        lines.extend(sync(&mut w, &mut r, "r").await);
        quit(&mut w).await;
        lines
    })
    .await;
    find(
        &lines,
        ":cov.test FAIL JOIN CHANNEL_RENAMED #old #new :The channel has been renamed",
    );
    find(&lines, ":carol!carol@dsc.local JOIN :#new");
    find(&lines, ":cov.test 332 carol #new :kept");
    find(&lines, "PRIVMSG #new :before");
}
