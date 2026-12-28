//! IRCv3 `echo-message` (always available) and opt-in `[org]` mode:
//! SASL-only registration, nick bound to account, persistent channels with
//! account membership, offline DMs, and `+dsc/edit` routing.
//! See docs/protocol.md § Org mode and docs/EVENT-LOG.md.

mod common;

use std::collections::BTreeSet;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use common::{base_cfg, read_until, with_client, with_three_clients, with_two_clients};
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

struct Fixture {
    _dir: TempDir,
    cfg: Arc<Config>,
    org: Option<Arc<OrgStore>>,
    hist: Option<Arc<HistoryStore>>,
    log_path: PathBuf,
    shared: Arc<Mutex<Shared>>,
}

fn build_shared(
    cfg: &Arc<Config>,
    hist: Option<Arc<HistoryStore>>,
    log: Option<Arc<EventLog>>,
    org: Option<Arc<OrgStore>>,
) -> Arc<Mutex<Shared>> {
    let mut state = Shared::new(Arc::clone(cfg), hist);
    state.set_event_log(log);
    state.set_org_store(org).unwrap();
    Arc::new(Mutex::new(state))
}

fn fixture(org: bool, history: bool, log: bool) -> Fixture {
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
    cfg.validate().unwrap();
    let cfg = Arc::new(cfg);
    let hist = history.then(|| Arc::new(HistoryStore::open(&hist_path, 100).unwrap()));
    let event_log = log.then(|| Arc::new(EventLog::open(&log_path).unwrap()));
    let store = org.then(|| Arc::new(OrgStore::open(&cfg.org.path).unwrap()));
    let shared = build_shared(&cfg, hist.clone(), event_log, store.clone());
    Fixture {
        _dir: dir,
        cfg,
        org: store,
        hist,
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

/// JOIN `chan` and read through `366`.
async fn join(w: &mut Writer, r: &mut Reader, chan: &str) -> Vec<String> {
    w.write_all(format!("JOIN {chan}\r\n").as_bytes())
        .await
        .unwrap();
    let end = format!(" {chan} :End of /NAMES");
    read_until(r, |l| l.iter().any(|x| x.contains(&end))).await
}

/// Send `PING :token` after whatever came before and read through its `PONG`.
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

fn set(items: &[&str]) -> BTreeSet<String> {
    items.iter().map(|s| s.to_string()).collect()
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

// --- echo-message ----------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn echo_message_copies_accepted_messages_to_sender_only_with_cap() {
    let fx = fixture(false, false, true);
    let (a, b, b_own, a_from_b) = with_two_clients(
        Arc::clone(&fx.shared),
        |(mut w1, mut r1), (mut w2, mut r2)| async move {
            w1.write_all(
                b"CAP REQ :message-tags server-time echo-message\r\nCAP END\r\nNICK a\r\nUSER a 0 * :A\r\n",
            )
            .await
            .unwrap();
            let _ = join(&mut w1, &mut r1, "#lab").await;
            w2.write_all(b"CAP REQ :message-tags server-time\r\nCAP END\r\nNICK b\r\nUSER b 0 * :B\r\n")
                .await
                .unwrap();
            let _ = join(&mut w2, &mut r2, "#lab").await;
            let script = concat!(
                "@+note=x PRIVMSG #lab :chan hello\r\n",
                "PRIVMSG b :dm hello\r\n",
                "@+typing=active TAGMSG #lab\r\n",
                "@+draft/react=y TAGMSG b\r\n",
                "NOTICE #lab :chan notice\r\n",
                "NOTICE b :dm notice\r\n",
                "PRIVMSG a :note to self\r\n",
            );
            w1.write_all(script.as_bytes()).await.unwrap();
            let a = sync(&mut w1, &mut r1, "a-done").await;
            let b = read_until(&mut r2, |l| l.iter().any(|x| x.contains("NOTICE b :dm notice"))).await;
            // b did not enable echo-message: no copy of its own message.
            w2.write_all(b"PRIVMSG #lab :from b\r\nPRIVMSG b :b to self\r\n")
                .await
                .unwrap();
            let b_own = sync(&mut w2, &mut r2, "b-done").await;
            let a_from_b = read_until(&mut r1, |l| l.iter().any(|x| x.contains("from b"))).await;
            quit(&mut w1).await;
            quit(&mut w2).await;
            (a, b, b_own, a_from_b)
        },
    )
    .await;

    for needle in [
        " PRIVMSG #lab :chan hello",
        " PRIVMSG b :dm hello",
        " TAGMSG #lab",
        " TAGMSG b",
        " NOTICE #lab :chan notice",
        " NOTICE b :dm notice",
    ] {
        let echo = find(&a, needle);
        assert!(echo.contains(":a!a@dsc.local"), "{echo}");
        let copy = find(&b, needle);
        // Same tags as the recipient: msgid / time (event log on), client tags.
        let id = wire_tag(echo, "msgid").expect("echo carries msgid");
        assert_eq!(Some(id), wire_tag(copy, "msgid"), "{echo} vs {copy}");
        assert_eq!(wire_tag(echo, "time"), wire_tag(copy, "time"));
    }
    let echo = find(&a, "chan hello");
    assert_eq!(wire_tag(echo, "+note").as_deref(), Some("x"), "{echo}");
    assert_eq!(
        wire_tag(find(&a, " TAGMSG b"), "+draft/react").as_deref(),
        Some("y")
    );
    assert_eq!(count(&a, "note to self"), 1, "self-message once: {a:?}");

    assert_eq!(count(&b_own, "from b"), 0, "no echo without cap: {b_own:?}");
    assert_eq!(
        count(&b_own, "b to self"),
        1,
        "self-message still delivered"
    );
    assert!(a_from_b.iter().any(|l| l.contains("PRIVMSG #lab :from b")));
}

// --- registration ------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn org_mode_requires_sasl() {
    let fx = fixture(true, false, false);
    for (port, script) in [
        (11, "NICK alice\r\nUSER alice 0 * :A\r\n"),
        (
            12,
            "CAP LS 302\r\nNICK alice\r\nUSER alice 0 * :A\r\nCAP END\r\n",
        ),
    ] {
        let lines = with_client(Arc::clone(&fx.shared), port, |mut w, mut r| async move {
            w.write_all(script.as_bytes()).await.unwrap();
            read_until(&mut r, |l| l.iter().any(|x| x.starts_with("ERROR "))).await
        })
        .await;
        let err = find(&lines, "ERROR ");
        assert!(err.contains("SASL authentication required"), "{err}");
        assert_eq!(count(&lines, " 001 "), 0, "{lines:?}");
    }
    assert!(fx.shared.lock().await.nick_id("alice").is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn org_mode_binds_nick_to_account() {
    let fx = fixture(true, false, false);
    let (refused, welcome, renamed) =
        with_client(Arc::clone(&fx.shared), 13, |mut w, mut r| async move {
            w.write_all(b"CAP LS 302\r\nNICK bob\r\nUSER x 0 * :X\r\nCAP REQ :sasl\r\n")
                .await
                .unwrap();
            let _ = read_until(&mut r, |l| l.iter().any(|x| x.contains(" ACK "))).await;
            w.write_all(b"AUTHENTICATE PLAIN\r\n").await.unwrap();
            let _ = read_until(&mut r, |l| l.iter().any(|x| x == "AUTHENTICATE +")).await;
            // Logged in as alice: NICK carol is refused now, NICK bob at CAP END.
            let fin = format!("AUTHENTICATE {ALICE}\r\nNICK carol\r\nCAP END\r\n");
            w.write_all(fin.as_bytes()).await.unwrap();
            let refused = read_until(&mut r, |l| count(l, " 432 ") >= 2).await;
            w.write_all(b"NICK ALICE\r\n").await.unwrap();
            let welcome = read_until(&mut r, |l| l.iter().any(|x| x.contains(" 001 ALICE "))).await;
            w.write_all(b"NICK alice\r\nNICK zed\r\n").await.unwrap();
            let renamed = read_until(&mut r, |l| l.iter().any(|x| x.contains(" 432 "))).await;
            quit(&mut w).await;
            (refused, welcome, renamed)
        })
        .await;
    assert_eq!(count(&refused, " 001 "), 0, "{refused:?}");
    for line in refused.iter().filter(|l| l.contains(" 432 ")) {
        assert!(line.contains("account name (alice)"), "{line}");
    }
    assert!(
        refused.iter().any(|l| l.contains(" 432 bob carol ")),
        "{refused:?}"
    );
    assert!(
        refused
            .iter()
            .any(|l| l.contains(" bob :Nickname must match")),
        "{refused:?}"
    );
    assert!(
        welcome.iter().any(|l| l.contains(" 001 ALICE ")),
        "{welcome:?}"
    );
    assert!(
        renamed.iter().any(|l| l.contains("NICK :alice")),
        "case change allowed: {renamed:?}"
    );
    assert!(
        renamed.iter().any(|l| l.contains(" 432 alice zed ")),
        "{renamed:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn same_account_reconnect_replaces_stale_connection() {
    let fx = fixture(true, false, false);
    let (old, bob_seen, names) = with_three_clients(
        Arc::clone(&fx.shared),
        |(mut w1, mut r1), (mut w2, mut r2), (mut w3, mut r3)| async move {
            login(&mut w1, &mut r1, "alice", ALICE, "").await;
            let _ = join(&mut w1, &mut r1, "#lab").await;
            login(&mut w3, &mut r3, "bob", BOB, "").await;
            let _ = join(&mut w3, &mut r3, "#lab").await;

            // Browser reload: a second alice logs in while the first is open.
            login(&mut w2, &mut r2, "alice", ALICE, "").await;
            // The old session gets ERROR and is closed (read to EOF).
            let old = read_until(&mut r1, |_| false).await;
            let names = join(&mut w2, &mut r2, "#lab").await;
            let mut bob_seen = read_until(&mut r3, |l| {
                l.iter()
                    .any(|x| x.contains("JOIN") && x.starts_with(":alice!"))
            })
            .await;
            bob_seen.extend(sync(&mut w3, &mut r3, "after").await);
            quit(&mut w2).await;
            quit(&mut w3).await;
            (old, bob_seen, names)
        },
    )
    .await;
    let err = find(&old, "ERROR ");
    assert!(
        err.contains("Session replaced by a new connection"),
        "{err}"
    );
    assert_eq!(
        count(&bob_seen, "QUIT :Session replaced"),
        1,
        "one QUIT for the replaced connection: {bob_seen:?}"
    );
    assert!(
        bob_seen.iter().position(|l| l.contains(" QUIT ")).unwrap()
            < bob_seen.iter().position(|l| l.contains(" JOIN ")).unwrap(),
        "QUIT before the new JOIN: {bob_seen:?}"
    );
    let names_line = find(&names, " 353 ");
    assert!(
        names_line.contains("@alice"),
        "creator keeps op: {names_line}"
    );
    let g = fx.shared.lock().await;
    let lab = g.channel("#lab").unwrap();
    assert_eq!(
        lab.accounts.members,
        set(&["alice", "bob"]),
        "QUIT keeps accounts"
    );
    assert!(lab.members.is_empty(), "every connection is gone");
}

// --- persistent channels ------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn channels_persist_across_restart_with_ops_and_modes() {
    let fx = fixture(true, false, false);
    with_two_clients(
        Arc::clone(&fx.shared),
        |(mut w1, mut r1), (mut w2, mut r2)| async move {
            login(&mut w1, &mut r1, "alice", ALICE, "").await;
            let _ = join(&mut w1, &mut r1, "#lab").await;
            let _ = join(&mut w1, &mut r1, "#open").await;
            login(&mut w2, &mut r2, "bob", BOB, "").await;
            let _ = join(&mut w2, &mut r2, "#lab").await;
            w1.write_all(
                b"TOPIC #lab :roadmap\r\nMODE #lab +i\r\nMODE #lab +b spam!*@*\r\nMODE #lab +o bob\r\n",
            )
            .await
            .unwrap();
            let lines = sync(&mut w1, &mut r1, "modes").await;
            assert!(lines.iter().any(|l| l.contains("MODE #lab +o bob")), "{lines:?}");
            quit(&mut w1).await;
            quit(&mut w2).await;
        },
    )
    .await;
    {
        let g = fx.shared.lock().await;
        let open = g.channel("#open").expect("empty channel kept");
        assert!(open.members.is_empty());
    }
    let store = fx.org.clone().unwrap();
    let mode = std::fs::metadata(store.path())
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600);

    // "Restart": a fresh Shared loaded from the same store.
    let shared2 = build_shared(&fx.cfg, None, None, Some(store));
    {
        let g = shared2.lock().await;
        let lab = g.channel("#lab").expect("#lab persisted");
        assert_eq!(lab.topic.as_deref(), Some("roadmap"));
        assert!(
            lab.mode_n && lab.mode_t && lab.mode_i,
            "{}",
            lab.mode_chars()
        );
        assert!(lab.bans.contains("spam!*@*"));
        assert!(lab.members.is_empty() && lab.ops.is_empty());
        assert_eq!(lab.accounts.members, set(&["alice", "bob"]));
        assert_eq!(lab.accounts.ops, set(&["alice", "bob"]));
        let open = g.channel("#open").expect("#open persisted");
        assert_eq!(open.accounts.members, set(&["alice"]));
        assert_eq!(open.accounts.ops, set(&["alice"]));
    }

    let (carol_open, carol_lab, bob_lab) = with_two_clients(
        Arc::clone(&shared2),
        |(mut w1, mut r1), (mut w2, mut r2)| async move {
            login(&mut w1, &mut r1, "carol", CAROL, "").await;
            // Empty existing channel: a non-operator account is not opped.
            let carol_open = join(&mut w1, &mut r1, "#open").await;
            w1.write_all(b"JOIN #lab\r\n").await.unwrap();
            let carol_lab = read_until(&mut r1, |l| l.iter().any(|x| x.contains(" 473 "))).await;
            login(&mut w2, &mut r2, "bob", BOB, "").await;
            let bob_lab = join(&mut w2, &mut r2, "#lab").await;
            quit(&mut w1).await;
            quit(&mut w2).await;
            (carol_open, carol_lab, bob_lab)
        },
    )
    .await;
    let names = find(&carol_open, " 353 ");
    assert!(names.ends_with(":carol"), "carol not opped: {names}");
    assert!(
        carol_lab.iter().any(|l| l.contains(" 473 carol #lab ")),
        "{carol_lab:?}"
    );
    assert!(
        bob_lab.iter().any(|l| l.contains(" 332 bob #lab :roadmap")),
        "{bob_lab:?}"
    );
    let names = find(&bob_lab, " 353 ");
    assert!(names.contains("@bob"), "op account re-opped: {names}");
}

#[tokio::test(flavor = "multi_thread")]
async fn invite_only_admits_members_after_disconnect_and_offline_invites() {
    let fx = fixture(true, false, false);
    let shared = &fx.shared;
    let alice = with_client(Arc::clone(shared), 21, |mut w, mut r| async move {
        login(&mut w, &mut r, "alice", ALICE, "").await;
        let _ = join(&mut w, &mut r, "#priv").await;
        // bob is offline: the invite is recorded on his account.
        w.write_all(b"MODE #priv +i\r\nINVITE bob #priv\r\nINVITE ghost #priv\r\n")
            .await
            .unwrap();
        let lines = sync(&mut w, &mut r, "invited").await;
        quit(&mut w).await;
        lines
    })
    .await;
    assert!(
        alice.iter().any(|l| l.contains(" 341 alice bob :#priv")),
        "{alice:?}"
    );
    assert!(
        alice.iter().any(|l| l.contains(" 401 alice ghost ")),
        "{alice:?}"
    );
    assert!(fx
        .shared
        .lock()
        .await
        .channel("#priv")
        .unwrap()
        .accounts
        .invites
        .contains("bob"));

    // Invited: bob joins, then disconnects without parting.
    let first = with_client(Arc::clone(shared), 22, |mut w, mut r| async move {
        login(&mut w, &mut r, "bob", BOB, "").await;
        let lines = join(&mut w, &mut r, "#priv").await;
        quit(&mut w).await;
        lines
    })
    .await;
    assert!(
        first.iter().any(|l| l.contains(" 366 bob #priv ")),
        "{first:?}"
    );
    {
        let g = fx.shared.lock().await;
        let ch = g.channel("#priv").unwrap();
        assert!(ch.accounts.invites.is_empty(), "invite used up");
        assert!(ch.accounts.members.contains("bob"), "QUIT keeps membership");
    }

    // Member after reconnect: admitted past +i. After PART: refused.
    let again = with_client(Arc::clone(shared), 23, |mut w, mut r| async move {
        login(&mut w, &mut r, "bob", BOB, "").await;
        let rejoin = join(&mut w, &mut r, "#priv").await;
        w.write_all(b"PART #priv\r\nJOIN #priv\r\n").await.unwrap();
        let parted = read_until(&mut r, |l| l.iter().any(|x| x.contains(" 473 "))).await;
        quit(&mut w).await;
        (rejoin, parted)
    })
    .await;
    assert!(
        again.0.iter().any(|l| l.contains(" 366 bob #priv ")),
        "{again:?}"
    );
    assert!(
        again.1.iter().any(|l| l.contains(" 473 bob #priv ")),
        "{again:?}"
    );

    let carol = with_client(Arc::clone(shared), 24, |mut w, mut r| async move {
        login(&mut w, &mut r, "carol", CAROL, "").await;
        w.write_all(b"JOIN #priv\r\n").await.unwrap();
        let lines = read_until(&mut r, |l| l.iter().any(|x| x.contains(" 473 "))).await;
        quit(&mut w).await;
        lines
    })
    .await;
    assert!(
        carol.iter().any(|l| l.contains(" 473 carol #priv ")),
        "{carol:?}"
    );
    let g = fx.shared.lock().await;
    assert_eq!(
        g.channel("#priv").unwrap().accounts.members,
        set(&["alice"])
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn list_and_chathistory_targets_hide_invite_only_channels() {
    let fx = fixture(true, true, false);
    let shared = &fx.shared;
    let alice = with_client(Arc::clone(shared), 31, |mut w, mut r| async move {
        login(&mut w, &mut r, "alice", ALICE, "").await;
        let _ = join(&mut w, &mut r, "#secret").await;
        let _ = join(&mut w, &mut r, "#public").await;
        w.write_all(
            b"MODE #secret +i\r\nPRIVMSG #secret :s1\r\nPRIVMSG #public :p1\r\nINVITE bob #secret\r\nLIST\r\n",
        )
        .await
        .unwrap();
        let lines = read_until(&mut r, |l| l.iter().any(|x| x.contains(" 323 "))).await;
        quit(&mut w).await;
        lines
    })
    .await;
    assert_eq!(count(&alice, " 322 alice #secret "), 1, "{alice:?}");
    assert_eq!(count(&alice, " 322 alice #public "), 1, "{alice:?}");

    let carol = with_client(Arc::clone(shared), 32, |mut w, mut r| async move {
        login(&mut w, &mut r, "carol", CAROL, "").await;
        w.write_all(b"LIST\r\n").await.unwrap();
        let list = read_until(&mut r, |l| l.iter().any(|x| x.contains(" 323 "))).await;
        let _ = join(&mut w, &mut r, "#public").await;
        w.write_all(b"CHATHISTORY TARGETS * 50\r\n").await.unwrap();
        let targets = sync(&mut w, &mut r, "targets").await;
        quit(&mut w).await;
        (list, targets)
    })
    .await;
    assert_eq!(count(&carol.0, " 322 carol #public "), 1, "{carol:?}");
    assert_eq!(
        count(&carol.0, "#secret"),
        0,
        "hidden from outsider: {carol:?}"
    );
    assert_eq!(
        count(&carol.1, "CHATHISTORY TARGETS #public"),
        1,
        "{carol:?}"
    );
    assert_eq!(count(&carol.1, "#secret"), 0, "{carol:?}");

    let bob = with_client(Arc::clone(shared), 33, |mut w, mut r| async move {
        login(&mut w, &mut r, "bob", BOB, "").await;
        w.write_all(b"LIST\r\n").await.unwrap();
        let lines = read_until(&mut r, |l| l.iter().any(|x| x.contains(" 323 "))).await;
        quit(&mut w).await;
        lines
    })
    .await;
    assert_eq!(
        count(&bob, " 322 bob #secret "),
        1,
        "invited sees it: {bob:?}"
    );

    // Reconnected member, not joined yet: TARGETS lists the account's channels.
    let alice = with_client(Arc::clone(shared), 34, |mut w, mut r| async move {
        login(&mut w, &mut r, "alice", ALICE, "").await;
        w.write_all(b"CHATHISTORY TARGETS * 50\r\n").await.unwrap();
        let lines = sync(&mut w, &mut r, "targets").await;
        quit(&mut w).await;
        lines
    })
    .await;
    assert_eq!(count(&alice, "CHATHISTORY TARGETS #secret"), 1, "{alice:?}");
    assert_eq!(count(&alice, "CHATHISTORY TARGETS #public"), 1, "{alice:?}");
}

// --- offline DMs and edits ---------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn offline_dm_is_logged_with_target_account() {
    let fx = fixture(true, false, true);
    let lines = with_client(Arc::clone(&fx.shared), 41, |mut w, mut r| async move {
        login(
            &mut w,
            &mut r,
            "alice",
            ALICE,
            "message-tags server-time echo-message",
        )
        .await;
        let script = concat!(
            "PRIVMSG Bob :are you there\r\n",
            "@+draft/react=x TAGMSG bob\r\n",
            "NOTICE bob :notices are not stored\r\n",
            "PRIVMSG ghost :nobody\r\n",
        );
        w.write_all(script.as_bytes()).await.unwrap();
        let lines = sync(&mut w, &mut r, "dm").await;
        quit(&mut w).await;
        lines
    })
    .await;
    assert_eq!(count(&lines, " 401 "), 1, "{lines:?}");
    assert!(find(&lines, " 401 ").contains(" ghost "), "{lines:?}");
    let echo = find(&lines, "PRIVMSG Bob :are you there");
    let react = find(&lines, " TAGMSG bob");
    assert_eq!(count(&lines, "notices are not stored"), 0, "{lines:?}");

    let recs = wait_records(&fx.log_path, 2).await;
    assert_eq!(recs.len(), 2, "NOTICE to offline is dropped: {recs:?}");
    for (rec, (cmd, target, line)) in recs
        .iter()
        .zip([("PRIVMSG", "Bob", echo), ("TAGMSG", "bob", react)])
    {
        assert_eq!(rec["command"], cmd, "{rec}");
        assert_eq!(rec["target"], target, "{rec}");
        assert_eq!(rec["account"], "alice", "{rec}");
        assert_eq!(rec["target_account"], "bob", "{rec}");
        let id = rec["msgid"].as_str().unwrap();
        assert!(id.starts_with("dse-"), "{rec}");
        assert_eq!(
            wire_tag(line, "msgid").as_deref(),
            Some(id),
            "echo = log: {line}"
        );
    }
    assert_eq!(recs[1]["tags"]["+draft/react"], "x");
}

#[tokio::test(flavor = "multi_thread")]
async fn offline_dm_needs_org_mode_and_event_log() {
    for (org, log) in [(false, true), (true, false)] {
        let fx = fixture(org, false, log);
        let lines = with_client(Arc::clone(&fx.shared), 42, |mut w, mut r| async move {
            login(&mut w, &mut r, "alice", ALICE, "message-tags").await;
            w.write_all(b"PRIVMSG bob :hello\r\n@+x TAGMSG bob\r\n")
                .await
                .unwrap();
            let lines = sync(&mut w, &mut r, "dm").await;
            quit(&mut w).await;
            lines
        })
        .await;
        assert_eq!(
            count(&lines, " 401 alice bob "),
            2,
            "org={org} log={log}: {lines:?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn edit_is_relayed_and_logged_but_not_stored_in_history() {
    let fx = fixture(true, true, true);
    let (orig, edit) = with_two_clients(
        Arc::clone(&fx.shared),
        |(mut w1, mut r1), (mut w2, mut r2)| async move {
            login(&mut w1, &mut r1, "alice", ALICE, "message-tags").await;
            let _ = join(&mut w1, &mut r1, "#lab").await;
            login(&mut w2, &mut r2, "bob", BOB, "message-tags").await;
            let _ = join(&mut w2, &mut r2, "#lab").await;
            w1.write_all(b"PRIVMSG #lab :orig\r\n").await.unwrap();
            let orig = read_until(&mut r2, |l| l.iter().any(|x| x.contains(":orig"))).await;
            let id = wire_tag(find(&orig, ":orig"), "msgid").unwrap();
            let script =
                format!("@+dsc/edit={id} PRIVMSG #lab :fixed\r\n@+dsc/delete={id} TAGMSG #lab\r\n");
            w1.write_all(script.as_bytes()).await.unwrap();
            let edit = read_until(&mut r2, |l| l.iter().any(|x| x.contains("TAGMSG #lab"))).await;
            quit(&mut w1).await;
            quit(&mut w2).await;
            (orig, edit)
        },
    )
    .await;
    let orig_id = wire_tag(find(&orig, ":orig"), "msgid").unwrap();
    assert!(orig_id.starts_with("dsc"), "{orig_id}");
    let fixed = find(&edit, ":fixed");
    assert_eq!(
        wire_tag(fixed, "+dsc/edit"),
        Some(orig_id.clone()),
        "{fixed}"
    );
    let fixed_id = wire_tag(fixed, "msgid").unwrap();
    assert!(fixed_id.starts_with("dse-"), "edit gets a dse id: {fixed}");
    let delete = find(&edit, "TAGMSG #lab");
    assert_eq!(
        wire_tag(delete, "+dsc/delete"),
        Some(orig_id.clone()),
        "{delete}"
    );

    let rows = fx.hist.as_ref().unwrap().latest("#lab", 10).unwrap();
    let texts: Vec<&str> = rows.iter().map(|h| h.text.as_str()).collect();
    assert_eq!(texts, ["orig"], "edit not appended to history");

    // JOIN alice, JOIN bob, PRIVMSG orig, PRIVMSG fixed, TAGMSG delete.
    let recs = wait_records(&fx.log_path, 5).await;
    let edit_rec = recs
        .iter()
        .find(|r| r["text"] == "fixed")
        .unwrap_or_else(|| panic!("{recs:?}"));
    assert_eq!(edit_rec["msgid"], fixed_id.as_str());
    assert_eq!(edit_rec["tags"]["+dsc/edit"], orig_id.as_str());
    let del_rec = recs
        .iter()
        .find(|r| r["command"] == "TAGMSG")
        .unwrap_or_else(|| panic!("{recs:?}"));
    assert_eq!(del_rec["tags"]["+dsc/delete"], orig_id.as_str());
}

#[tokio::test(flavor = "multi_thread")]
async fn edit_tag_is_ordinary_history_when_org_mode_is_off() {
    let fx = fixture(false, true, false);
    with_client(Arc::clone(&fx.shared), 51, |mut w, mut r| async move {
        w.write_all(b"CAP REQ :message-tags\r\nCAP END\r\nNICK a\r\nUSER a 0 * :A\r\n")
            .await
            .unwrap();
        let _ = join(&mut w, &mut r, "#h").await;
        w.write_all(b"@+dsc/edit=dsc1 PRIVMSG #h :edited\r\n")
            .await
            .unwrap();
        let _ = sync(&mut w, &mut r, "stored").await;
        quit(&mut w).await;
    })
    .await;
    let rows = fx.hist.as_ref().unwrap().latest("#h", 10).unwrap();
    assert!(rows.iter().any(|h| h.text == "edited"), "{rows:?}");
    // Legacy channel lifetime: removed once empty.
    assert!(!fx.shared.lock().await.has_channel("#h"));
}
