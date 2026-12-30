//! IRCv3 `echo-message` (always available) and opt-in `[org]` mode:
//! SASL-only registration, nick bound to account, persistent channels with
//! account membership, offline kick, archived (`+A`) channels, offline DMs,
//! and `+dsc/edit` routing.
//! See docs/protocol.md § Org mode and docs/EVENT-LOG.md.

mod common;

use std::collections::BTreeSet;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use common::{base_cfg, read_until, with_client, with_three_clients, with_two_clients};
use ircd::config::{AccountSection, Config};
use ircd::event_log::EventLog;
use ircd::history::HistoryStore;
use ircd::org::{nonce_path, unix_now, OrgStore, SessionKey};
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
    fixture_with(org, history, log, |_, _| {})
}

/// [`fixture`] with a hook that may edit the config (given the temp dir)
/// before it is validated.
fn fixture_with(
    org: bool,
    history: bool,
    log: bool,
    tweak: impl FnOnce(&mut Config, &Path),
) -> Fixture {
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
    tweak(&mut cfg, dir.path());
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

// --- offline kick ------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn offline_kick_removes_member_account_and_op() {
    let fx = fixture(true, false, true);
    // alice creates #lab (operator account) and ops bob; both disconnect.
    with_two_clients(
        Arc::clone(&fx.shared),
        |(mut w1, mut r1), (mut w2, mut r2)| async move {
            login(&mut w1, &mut r1, "alice", ALICE, "").await;
            let _ = join(&mut w1, &mut r1, "#lab").await;
            login(&mut w2, &mut r2, "bob", BOB, "").await;
            let _ = join(&mut w2, &mut r2, "#lab").await;
            w1.write_all(b"MODE #lab +o bob\r\n").await.unwrap();
            let _ = sync(&mut w1, &mut r1, "opped").await;
            quit(&mut w1).await;
            quit(&mut w2).await;
        },
    )
    .await;
    {
        let g = fx.shared.lock().await;
        let lab = g.channel("#lab").unwrap();
        assert_eq!(lab.accounts.members, set(&["alice", "bob"]));
        assert_eq!(lab.accounts.ops, set(&["alice", "bob"]));
    }

    let (alice, carol) = with_two_clients(
        Arc::clone(&fx.shared),
        |(mut w1, mut r1), (mut w2, mut r2)| async move {
            login(&mut w1, &mut r1, "alice", ALICE, "").await;
            let _ = join(&mut w1, &mut r1, "#lab").await;
            login(&mut w2, &mut r2, "carol", CAROL, "").await;
            let _ = join(&mut w2, &mut r2, "#lab").await;
            // carol is not an operator: offline member → 482, unknown → 441.
            w2.write_all(b"KICK #lab bob\r\nKICK #lab ghost\r\n")
                .await
                .unwrap();
            let mut carol = sync(&mut w2, &mut r2, "carol-kick").await;
            w1.write_all(b"KICK #lab ghost\r\nKICK #lab Bob :cleanup\r\nKICK #lab bob :again\r\n")
                .await
                .unwrap();
            let alice = sync(&mut w1, &mut r1, "alice-kick").await;
            carol.extend(read_until(&mut r2, |l| l.iter().any(|x| x.contains(" KICK "))).await);
            quit(&mut w1).await;
            quit(&mut w2).await;
            (alice, carol)
        },
    )
    .await;
    assert!(
        carol.iter().any(|l| l.contains(" 482 carol #lab ")),
        "{carol:?}"
    );
    assert!(
        carol.iter().any(|l| l.contains(" 441 carol ghost #lab ")),
        "{carol:?}"
    );
    assert!(
        alice.iter().any(|l| l.contains(" 441 alice ghost #lab ")),
        "{alice:?}"
    );
    // Target on the wire is the canonical account name.
    let kick = find(&alice, " KICK #lab bob :cleanup");
    assert!(kick.starts_with(":alice!alice@dsc.local "), "{kick}");
    assert_eq!(count(&alice, " KICK "), 1, "{alice:?}");
    assert!(
        alice.iter().any(|l| l.contains(" 441 alice bob #lab ")),
        "second kick: no longer a member: {alice:?}"
    );
    assert_eq!(
        find(&carol, " KICK "),
        kick,
        "channel members see the same line"
    );

    {
        let g = fx.shared.lock().await;
        let lab = g.channel("#lab").unwrap();
        assert_eq!(lab.accounts.members, set(&["alice", "carol"]));
        assert_eq!(lab.accounts.ops, set(&["alice"]), "op account removed");
        assert!(lab.bans.is_empty(), "kick does not ban");
    }
    let persisted = fx.org.as_ref().unwrap().load().unwrap();
    let lab = persisted.iter().find(|c| c.name == "#lab").unwrap();
    assert_eq!(lab.accounts.members, set(&["alice", "carol"]));
    assert_eq!(lab.accounts.ops, set(&["alice"]));

    // JOIN alice, JOIN bob, OP bob, JOIN alice, JOIN carol (repeats), KICK bob.
    let recs = wait_records(&fx.log_path, 6).await;
    let kicks: Vec<&Value> = recs.iter().filter(|r| r["command"] == "KICK").collect();
    assert_eq!(kicks.len(), 1, "{recs:?}");
    let rec = kicks[0];
    assert_eq!(rec["account"], "bob", "kicked account: {rec}");
    assert!(rec["target_account"].is_null(), "{rec}");
    assert_eq!(rec["target"], "#lab");
    assert!(
        rec["prefix"].as_str().unwrap().starts_with("alice!"),
        "{rec}"
    );

    // bob may rejoin the open channel, but is no longer opped.
    let names = with_client(Arc::clone(&fx.shared), 81, |mut w, mut r| async move {
        login(&mut w, &mut r, "bob", BOB, "").await;
        let names = join(&mut w, &mut r, "#lab").await;
        quit(&mut w).await;
        names
    })
    .await;
    let line = find(&names, " 353 ");
    assert!(!line.contains("@bob"), "{line}");
}

#[tokio::test(flavor = "multi_thread")]
async fn offline_kick_is_441_when_org_mode_is_off() {
    let fx = fixture(false, false, true);
    let alice = with_two_clients(
        Arc::clone(&fx.shared),
        |(mut w1, mut r1), (mut w2, mut r2)| async move {
            login(&mut w1, &mut r1, "alice", ALICE, "").await;
            let _ = join(&mut w1, &mut r1, "#lab").await;
            login(&mut w2, &mut r2, "bob", BOB, "").await;
            let _ = join(&mut w2, &mut r2, "#lab").await;
            quit(&mut w2).await;
            let _ = read_until(&mut r1, |l| l.iter().any(|x| x.contains(" QUIT "))).await;
            w1.write_all(b"KICK #lab bob\r\nKICK #lab carol\r\n")
                .await
                .unwrap();
            let lines = sync(&mut w1, &mut r1, "kick").await;
            quit(&mut w1).await;
            lines
        },
    )
    .await;
    assert_eq!(count(&alice, " 441 alice "), 2, "{alice:?}");
    assert_eq!(count(&alice, " KICK "), 0, "{alice:?}");
    let recs = wait_records(&fx.log_path, 2).await;
    assert!(
        recs.iter().all(|r| r["command"] != "KICK"),
        "no KICK record: {recs:?}"
    );
}

// --- archived (read-only) channels -------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn archive_blocks_sends_keeps_history_and_persists() {
    let fx = fixture(true, true, true);
    let (alice, bob) = with_two_clients(
        Arc::clone(&fx.shared),
        |(mut w1, mut r1), (mut w2, mut r2)| async move {
            login(&mut w1, &mut r1, "alice", ALICE, "message-tags").await;
            let mut alice = sync(&mut w1, &mut r1, "welcome").await;
            let _ = join(&mut w1, &mut r1, "#lab").await;
            w1.write_all(b"PRIVMSG #lab :before\r\n").await.unwrap();
            // bob is a raw client: no message-tags, no echo.
            login(&mut w2, &mut r2, "bob", BOB, "").await;
            let _ = join(&mut w2, &mut r2, "#lab").await;
            w1.write_all(b"MODE #lab +A\r\nMODE #lab\r\n").await.unwrap();
            alice.extend(read_until(&mut r1, |l| l.iter().any(|x| x.contains(" 324 "))).await);
            let mut bob =
                read_until(&mut r2, |l| l.iter().any(|x| x.contains("MODE #lab +A"))).await;
            w2.write_all(b"PRIVMSG #lab :blocked1\r\nNOTICE #lab :blocked2\r\n")
                .await
                .unwrap();
            bob.extend(sync(&mut w2, &mut r2, "b1").await);
            // Operators are read-only too; TAGMSG (edits, deletes, reactions) is refused.
            w1.write_all(
                b"@+draft/react=x TAGMSG #lab\r\nPRIVMSG #lab :blocked3\r\nCHATHISTORY LATEST #lab * 10\r\n",
            )
            .await
            .unwrap();
            alice.extend(sync(&mut w1, &mut r1, "a1").await);
            bob.extend(sync(&mut w2, &mut r2, "b2").await);
            quit(&mut w1).await;
            quit(&mut w2).await;
            (alice, bob)
        },
    )
    .await;
    let chanmodes = find(&alice, "CHANMODES=");
    assert!(chanmodes.contains("CHANMODES=b,,,ntiA "), "{chanmodes}");
    assert!(
        alice.iter().any(|l| l.ends_with(" 324 alice #lab :+ntA")),
        "{alice:?}"
    );
    assert_eq!(
        count(&bob, " 404 bob #lab "),
        2,
        "PRIVMSG + NOTICE: {bob:?}"
    );
    assert_eq!(
        count(&alice, " 404 alice #lab "),
        2,
        "TAGMSG + PRIVMSG: {alice:?}"
    );
    assert_eq!(count(&alice, "blocked"), 0, "{alice:?}");
    assert_eq!(count(&bob, "blocked3"), 0, "{bob:?}");
    assert_eq!(count(&bob, "TAGMSG"), 0, "{bob:?}");
    assert!(
        alice.iter().any(|l| l.contains("PRIVMSG #lab :before")),
        "CHATHISTORY still readable: {alice:?}"
    );
    let rows = fx.hist.as_ref().unwrap().latest("#lab", 10).unwrap();
    let texts: Vec<&str> = rows.iter().map(|h| h.text.as_str()).collect();
    assert_eq!(texts, ["before"]);
    // JOIN, PRIVMSG before, JOIN, ARCHIVE: no records for refused sends.
    let recs = wait_records(&fx.log_path, 4).await;
    assert!(
        recs.iter()
            .all(|r| !r["text"].as_str().unwrap().contains("blocked")),
        "{recs:?}"
    );
    let archive = recs
        .iter()
        .find(|r| r["command"] == "ARCHIVE")
        .unwrap_or_else(|| panic!("{recs:?}"));
    assert_eq!(archive["account"], "alice");
    assert_eq!(archive["target"], "#lab");
    assert!(archive["target_account"].is_null());

    // Restart: the flag is persisted.
    let store = fx.org.clone().unwrap();
    assert!(store
        .load()
        .unwrap()
        .iter()
        .any(|c| c.name == "#lab" && c.archived));
    let shared2 = build_shared(&fx.cfg, fx.hist.clone(), None, Some(Arc::clone(&store)));
    assert!(shared2.lock().await.channel("#lab").unwrap().archived);
    let (alice, bob) = with_two_clients(
        Arc::clone(&shared2),
        |(mut w1, mut r1), (mut w2, mut r2)| async move {
            login(&mut w1, &mut r1, "alice", ALICE, "").await;
            let _ = join(&mut w1, &mut r1, "#lab").await;
            login(&mut w2, &mut r2, "bob", BOB, "").await;
            let _ = join(&mut w2, &mut r2, "#lab").await;
            w2.write_all(b"PRIVMSG #lab :still blocked\r\n")
                .await
                .unwrap();
            let mut bob = sync(&mut w2, &mut r2, "b3").await;
            // Non-operator cannot unarchive.
            w2.write_all(b"MODE #lab -A\r\n").await.unwrap();
            bob.extend(sync(&mut w2, &mut r2, "not-op").await);
            w1.write_all(b"MODE #lab -A\r\nMODE #lab\r\n")
                .await
                .unwrap();
            let mut alice = read_until(&mut r1, |l| l.iter().any(|x| x.contains(" 324 "))).await;
            bob.extend(read_until(&mut r2, |l| l.iter().any(|x| x.contains("MODE #lab -A"))).await);
            w2.write_all(b"PRIVMSG #lab :after\r\n").await.unwrap();
            bob.extend(sync(&mut w2, &mut r2, "sent").await);
            alice.extend(read_until(&mut r1, |l| l.iter().any(|x| x.contains(":after"))).await);
            quit(&mut w1).await;
            quit(&mut w2).await;
            (alice, bob)
        },
    )
    .await;
    assert_eq!(count(&bob, " 404 bob #lab "), 1, "{bob:?}");
    assert!(bob.iter().any(|l| l.contains(" 482 bob #lab ")), "{bob:?}");
    assert!(
        alice.iter().any(|l| l.ends_with(" 324 alice #lab :+nt")),
        "{alice:?}"
    );
    assert_eq!(count(&alice, "still blocked"), 0, "{alice:?}");
    assert!(
        alice.iter().any(|l| l.contains("PRIVMSG #lab :after")),
        "unarchive restores sending: {alice:?}"
    );
    assert!(!store.load().unwrap().iter().any(|c| c.archived));
}

#[tokio::test(flavor = "multi_thread")]
async fn archive_mode_is_unknown_when_org_mode_is_off() {
    let fx = fixture(false, false, false);
    let (a, b) = with_two_clients(
        Arc::clone(&fx.shared),
        |(mut w1, mut r1), (mut w2, mut r2)| async move {
            w1.write_all(b"NICK a\r\nUSER a 0 * :A\r\n").await.unwrap();
            let mut a = read_until(&mut r1, |l| l.iter().any(|x| x.contains("CHANMODES="))).await;
            let _ = join(&mut w1, &mut r1, "#lab").await;
            w2.write_all(b"NICK b\r\nUSER b 0 * :B\r\n").await.unwrap();
            let _ = join(&mut w2, &mut r2, "#lab").await;
            w1.write_all(b"MODE #lab +A\r\nMODE #lab\r\nPRIVMSG #lab :open\r\n")
                .await
                .unwrap();
            a.extend(sync(&mut w1, &mut r1, "a-done").await);
            let b = read_until(&mut r2, |l| l.iter().any(|x| x.contains(":open"))).await;
            quit(&mut w1).await;
            quit(&mut w2).await;
            (a, b)
        },
    )
    .await;
    let chanmodes = find(&a, "CHANMODES=");
    assert!(chanmodes.contains("CHANMODES=b,,,nti "), "{chanmodes}");
    assert!(
        a.iter().any(|l| l.contains(" 472 a A ")),
        "unknown mode: {a:?}"
    );
    assert_eq!(count(&a, "MODE #lab +A"), 0, "{a:?}");
    assert!(a.iter().any(|l| l.ends_with(" 324 a #lab :+nt")), "{a:?}");
    assert_eq!(count(&a, " 404 "), 0, "{a:?}");
    assert!(b.iter().any(|l| l.contains("PRIVMSG #lab :open")), "{b:?}");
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
    assert_eq!(rows.len(), 1, "edit not appended to history");
    // The author's delete in the same script blanks that original row.
    assert!(rows[0].deleted, "author delete blanks the original row");
    assert_eq!(rows[0].text, "");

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

// --- session tickets ---------------------------------------------------------

/// Test-only placeholder secret, written to a temp dir per test.
const TICKET_SECRET: &[u8] = b"org-e2e-placeholder-secret-not-a-real-key";

fn write_private(path: &Path, body: &[u8]) {
    std::fs::write(path, body).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

/// Fixture whose `[org] session_secret_file` holds [`TICKET_SECRET`], plus a
/// `.nonce` file when `nonce` is given. Loaded the way startup loads it.
fn ticket_fixture(org: bool, nonce: Option<&str>) -> Fixture {
    let nonce = nonce.map(str::to_string);
    fixture_with(org, false, false, move |cfg, dir| {
        let secret = dir.join("session.key");
        write_private(&secret, TICKET_SECRET);
        if let Some(n) = &nonce {
            write_private(&nonce_path(&secret), format!("{n}\n").as_bytes());
        }
        cfg.org.session_secret_file = Some(secret);
        cfg.load_org_session_key().unwrap();
    })
}

/// Sidecar side: mint a ticket from the shared secret.
fn mint(account: &str, exp: u64, nonce: Option<&str>) -> String {
    SessionKey::new(TICKET_SECRET, nonce.map(str::as_bytes))
        .unwrap()
        .sign(account, exp)
}

/// Base64 SASL PLAIN payload `\0authcid\0password`.
fn plain(authcid: &str, password: &str) -> String {
    base64::engine::general_purpose::STANDARD.encode(format!("\0{authcid}\0{password}"))
}

fn in_an_hour() -> u64 {
    unix_now() + 3600
}

/// NICK/USER, `CAP REQ sasl`, one SASL PLAIN exchange; lines through `903`/`904`.
async fn sasl_try(w: &mut Writer, r: &mut Reader, nick: &str, payload: &str) -> Vec<String> {
    let reg = format!("CAP LS 302\r\nNICK {nick}\r\nUSER {nick} 0 * :{nick}\r\nCAP REQ :sasl\r\n");
    w.write_all(reg.as_bytes()).await.unwrap();
    let _ = read_until(r, |l| l.iter().any(|x| x.contains(" ACK "))).await;
    w.write_all(b"AUTHENTICATE PLAIN\r\n").await.unwrap();
    let _ = read_until(r, |l| l.iter().any(|x| x == "AUTHENTICATE +")).await;
    w.write_all(format!("AUTHENTICATE {payload}\r\n").as_bytes())
        .await
        .unwrap();
    read_until(r, |l| {
        l.iter().any(|x| x.contains(" 903 ") || x.contains(" 904 "))
    })
    .await
}

/// `CAP END` after SASL; lines through `001` or `ERROR`.
async fn finish(w: &mut Writer, r: &mut Reader) -> Vec<String> {
    w.write_all(b"CAP END\r\n").await.unwrap();
    read_until(r, |l| {
        l.iter()
            .any(|x| x.contains(" 001 ") || x.starts_with("ERROR "))
    })
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn session_ticket_signs_in_and_password_still_works() {
    let fx = ticket_fixture(true, None);
    assert!(fx.cfg.org.session_key().is_some());

    let ticket = mint("alice", in_an_hour(), None);
    let (auth, welcome) = with_client(Arc::clone(&fx.shared), 61, move |mut w, mut r| async move {
        let auth = sasl_try(&mut w, &mut r, "alice", &plain("alice", &ticket)).await;
        let welcome = finish(&mut w, &mut r).await;
        quit(&mut w).await;
        (auth, welcome)
    })
    .await;
    assert!(
        auth.iter()
            .any(|l| l.contains("You are now logged in as alice")),
        "{auth:?}"
    );
    assert_eq!(count(&auth, " 903 "), 1, "{auth:?}");
    assert_eq!(count(&auth, " 904 "), 0, "{auth:?}");
    assert!(
        welcome.iter().any(|l| l.contains(" 001 alice ")),
        "{welcome:?}"
    );

    // The account password keeps working next to tickets.
    let (auth, welcome) = with_client(Arc::clone(&fx.shared), 62, |mut w, mut r| async move {
        let auth = sasl_try(&mut w, &mut r, "bob", BOB).await;
        let welcome = finish(&mut w, &mut r).await;
        quit(&mut w).await;
        (auth, welcome)
    })
    .await;
    assert_eq!(count(&auth, " 903 "), 1, "{auth:?}");
    assert!(
        welcome.iter().any(|l| l.contains(" 001 bob ")),
        "{welcome:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn session_ticket_refused_when_forged_expired_or_misdirected() {
    let fx = ticket_fixture(true, None);
    let good = mint("alice", in_an_hour(), None);
    let mut bad_sig = good.clone();
    let last = bad_sig.pop().unwrap();
    bad_sig.push(if last == '0' { '1' } else { '0' });
    let expired = mint("alice", unix_now() - 1, None);
    let other_key = SessionKey::new(&[0x42u8; 32], None)
        .unwrap()
        .sign("alice", in_an_hour());
    let cases = [
        (63, "alice", plain("alice", &bad_sig), "bad signature"),
        (64, "alice", plain("alice", &expired), "expired"),
        (
            65,
            "bob",
            plain("bob", &good),
            "ticket names another account",
        ),
        (
            66,
            "alice",
            plain("alice", &other_key),
            "signed with another secret",
        ),
        (
            67,
            "ghost",
            plain("ghost", &mint("ghost", in_an_hour(), None)),
            "unconfigured account",
        ),
    ];
    for (port, nick, payload, why) in cases {
        let (auth, end) = with_client(
            Arc::clone(&fx.shared),
            port,
            move |mut w, mut r| async move {
                let auth = sasl_try(&mut w, &mut r, nick, &payload).await;
                let end = finish(&mut w, &mut r).await;
                (auth, end)
            },
        )
        .await;
        assert_eq!(count(&auth, " 904 "), 1, "{why}: {auth:?}");
        assert_eq!(count(&auth, " 903 "), 0, "{why}: {auth:?}");
        // Org mode still demands a login: the connection is refused.
        let err = find(&end, "ERROR ");
        assert!(err.contains("SASL authentication required"), "{why}: {err}");
        assert_eq!(count(&end, " 001 "), 0, "{why}: {end:?}");
    }
    assert!(fx.shared.lock().await.nick_id("alice").is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn session_ticket_login_still_binds_nick_to_account() {
    let fx = ticket_fixture(true, None);
    let ticket = mint("alice", in_an_hour(), None);
    let (auth, refused, welcome) =
        with_client(Arc::clone(&fx.shared), 68, move |mut w, mut r| async move {
            let auth = sasl_try(&mut w, &mut r, "bob", &plain("alice", &ticket)).await;
            w.write_all(b"CAP END\r\n").await.unwrap();
            let refused = read_until(&mut r, |l| l.iter().any(|x| x.contains(" 432 "))).await;
            w.write_all(b"NICK alice\r\n").await.unwrap();
            let welcome = read_until(&mut r, |l| l.iter().any(|x| x.contains(" 001 alice "))).await;
            quit(&mut w).await;
            (auth, refused, welcome)
        })
        .await;
    assert_eq!(count(&auth, " 903 "), 1, "{auth:?}");
    assert_eq!(count(&refused, " 001 "), 0, "{refused:?}");
    assert!(
        find(&refused, " 432 ").contains("account name (alice)"),
        "{refused:?}"
    );
    assert!(
        welcome.iter().any(|l| l.contains(" 001 alice ")),
        "{welcome:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn session_ticket_ignored_when_org_mode_is_off() {
    // Same secret file configured, org off: never loaded, tickets are just
    // wrong passwords, and password SASL is unchanged.
    let fx = ticket_fixture(false, None);
    assert!(fx.cfg.org.session_key.is_none());
    assert!(fx.cfg.org.session_key().is_none());
    let ticket = mint("alice", in_an_hour(), None);
    let auth = with_client(Arc::clone(&fx.shared), 71, move |mut w, mut r| async move {
        let auth = sasl_try(&mut w, &mut r, "alice", &plain("alice", &ticket)).await;
        quit(&mut w).await;
        auth
    })
    .await;
    assert_eq!(count(&auth, " 904 "), 1, "{auth:?}");
    assert_eq!(count(&auth, " 903 "), 0, "{auth:?}");

    let auth = with_client(Arc::clone(&fx.shared), 72, |mut w, mut r| async move {
        let auth = sasl_try(&mut w, &mut r, "alice", ALICE).await;
        quit(&mut w).await;
        auth
    })
    .await;
    assert_eq!(count(&auth, " 903 "), 1, "{auth:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn revocation_nonce_invalidates_tickets_minted_without_it() {
    let fx = ticket_fixture(true, Some("epoch-2"));
    assert!(fx.cfg.org.session_key().unwrap().has_nonce());
    let stale = mint("alice", in_an_hour(), None);
    let stale_epoch = mint("alice", in_an_hour(), Some("epoch-1"));
    let current = mint("alice", in_an_hour(), Some("epoch-2"));
    for (port, ticket) in [(73, stale), (74, stale_epoch)] {
        let auth = with_client(
            Arc::clone(&fx.shared),
            port,
            move |mut w, mut r| async move {
                let auth = sasl_try(&mut w, &mut r, "alice", &plain("alice", &ticket)).await;
                let _ = finish(&mut w, &mut r).await;
                auth
            },
        )
        .await;
        assert_eq!(count(&auth, " 904 "), 1, "{auth:?}");
    }
    let (auth, welcome) = with_client(Arc::clone(&fx.shared), 75, move |mut w, mut r| async move {
        let auth = sasl_try(&mut w, &mut r, "alice", &plain("alice", &current)).await;
        let welcome = finish(&mut w, &mut r).await;
        quit(&mut w).await;
        (auth, welcome)
    })
    .await;
    assert_eq!(count(&auth, " 903 "), 1, "{auth:?}");
    assert!(
        welcome.iter().any(|l| l.contains(" 001 alice ")),
        "{welcome:?}"
    );
}

#[test]
fn startup_refuses_missing_or_loose_session_secret() {
    let dir = tempdir().unwrap();
    let secret = dir.path().join("session.key");
    let conf = dir.path().join("ircd.toml");
    std::fs::write(
        &conf,
        format!(
            "[server]\nname = \"t\"\n\n[[accounts]]\nname = \"alice\"\npassword = \"pw\"\n\n\
             [org]\nenabled = true\npath = {:?}\nsession_secret_file = {secret:?}\n",
            dir.path().join("org.sqlite3")
        ),
    )
    .unwrap();
    let err = |c: &Path| format!("{:#}", Config::load_file(c).unwrap_err());

    assert!(err(&conf).contains("session_secret_file"), "missing");
    write_private(&secret, TICKET_SECRET);
    std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(err(&conf).contains("group/world"), "world-readable");
    std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert!(Config::load_file(&conf)
        .unwrap()
        .org
        .session_key()
        .is_some());

    let nonce = nonce_path(&secret);
    std::fs::write(&nonce, b"epoch-2\n").unwrap();
    std::fs::set_permissions(&nonce, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(err(&conf).contains("group/world"), "loose nonce");
}
