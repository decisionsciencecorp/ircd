//! Sidecar event log (docs/EVENT-LOG.md): one NDJSON record per accepted
//! PRIVMSG / NOTICE / TAGMSG, channel and nick, written on the sender session,
//! plus JOIN / PART / KICK membership records for SASL accounts, and (org
//! mode) ARCHIVE / UNARCHIVE channel records.

mod common;

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use common::{base_cfg, read_until, with_client, with_three_clients, with_two_clients};
use ircd::config::AccountSection;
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

/// SASL PLAIN `\0alice\0secret` and `\0bob\0hunter2`.
const ALICE_PLAIN: &str = "AGFsaWNlAHNlY3JldA==";
const BOB_PLAIN: &str = "AGJvYgBodW50ZXIy";

struct Fixture {
    dir: TempDir,
    log_path: PathBuf,
    store: Option<Arc<HistoryStore>>,
    shared: Arc<Mutex<Shared>>,
}

fn fixture(with_history: bool, with_log: bool) -> Fixture {
    fixture_with(with_history, with_log, false)
}

/// [`fixture`], optionally with `[org]` on (store in the same `data` dir).
fn fixture_with(with_history: bool, with_log: bool, org: bool) -> Fixture {
    let dir = tempdir().unwrap();
    let hist_path = dir.path().join("data").join("history.sqlite3");
    let log_path = dir.path().join("data").join("events.ndjson");
    let mut cfg = base_cfg(with_history.then(|| hist_path.clone()));
    cfg.event_log.enabled = with_log;
    cfg.event_log.path = log_path.clone();
    cfg.accounts.push(AccountSection {
        name: "bob".into(),
        password: "hunter2".into(),
    });
    cfg.org.enabled = org;
    cfg.org.path = dir.path().join("data").join("org.sqlite3");
    let store = with_history.then(|| Arc::new(HistoryStore::open(&hist_path, 100).unwrap()));
    let log = with_log.then(|| Arc::new(EventLog::open(&log_path).unwrap()));
    let org_store = org.then(|| Arc::new(OrgStore::open(&cfg.org.path).unwrap()));
    let mut state = Shared::new(Arc::new(cfg), store.clone());
    state.set_event_log(log);
    state.set_org_store(org_store).unwrap();
    Fixture {
        dir,
        log_path,
        store,
        shared: Arc::new(Mutex::new(state)),
    }
}

/// Poll until the log holds at least `n` complete lines, then parse them all.
async fn wait_records(path: &Path, n: usize) -> Vec<Value> {
    for _ in 0..250 {
        if let Ok(body) = std::fs::read_to_string(path) {
            if body.ends_with('\n') && body.lines().count() >= n {
                return body
                    .lines()
                    .map(|l| serde_json::from_str(l).expect("each line is one JSON object"))
                    .collect();
            }
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("event log {} never reached {n} records", path.display());
}

/// Register `nick` with SASL PLAIN (`message-tags` on) and wait for `001`.
async fn sasl_login(w: &mut Writer, r: &mut Reader, nick: &str, plain_b64: &str) {
    let reg = format!(
        "CAP LS\r\nNICK {nick}\r\nUSER {nick} 0 * :{nick}\r\nCAP REQ :sasl message-tags\r\n"
    );
    w.write_all(reg.as_bytes()).await.unwrap();
    let _ = read_until(r, |l| l.iter().any(|x| x.contains("ACK"))).await;
    w.write_all(b"AUTHENTICATE PLAIN\r\n").await.unwrap();
    let _ = read_until(r, |l| l.iter().any(|x| x == "AUTHENTICATE +")).await;
    let fin = format!("AUTHENTICATE {plain_b64}\r\nCAP END\r\n");
    w.write_all(fin.as_bytes()).await.unwrap();
    let welcome = format!("001 {nick}");
    let got = read_until(r, |l| l.iter().any(|x| x.contains(&welcome))).await;
    assert!(got.iter().any(|l| l.contains(" 903 ")), "SASL ok: {got:?}");
}

/// Value of tag `key` on a received wire line, if present.
fn wire_tag(line: &str, key: &str) -> Option<String> {
    let block = line.strip_prefix('@')?.split_once(' ')?.0;
    block.split(';').find_map(|part| {
        let (k, v) = part.split_once('=')?;
        (k == key).then(|| v.to_string())
    })
}

fn assert_v1_shape(rec: &Value) {
    let obj = rec.as_object().expect("record is an object");
    for key in [
        "v",
        "ts",
        "msgid",
        "command",
        "prefix",
        "account",
        "target_account",
        "target",
        "text",
        "tags",
    ] {
        assert!(obj.contains_key(key), "missing {key}: {rec}");
    }
    assert_eq!(rec["v"], 1);
    assert!(rec["ts"].as_str().unwrap().ends_with('Z'), "{rec}");
    assert!(rec["tags"].is_object(), "{rec}");
}

const REG_A: &[u8] =
    b"CAP REQ :message-tags server-time\r\nCAP END\r\nNICK a\r\nUSER a 0 * :A\r\nJOIN #lab\r\n";
const REG_B: &[u8] =
    b"CAP REQ :message-tags server-time\r\nCAP END\r\nNICK b\r\nUSER b 0 * :B\r\nJOIN #lab\r\n";

const REG_HA: &[u8] = b"CAP REQ :message-tags\r\nCAP END\r\nNICK a\r\nUSER a 0 * :A\r\nJOIN #h\r\n";
const REG_HB: &[u8] = b"CAP REQ :message-tags\r\nCAP END\r\nNICK b\r\nUSER b 0 * :B\r\nJOIN #h\r\n";

#[tokio::test(flavor = "multi_thread")]
async fn log_off_keeps_history_and_dm_live_only() {
    let fx = fixture(true, false);
    let received = with_two_clients(
        Arc::clone(&fx.shared),
        |(mut w1, mut r1), (mut w2, mut r2)| async move {
            w1.write_all(REG_HA).await.unwrap();
            let _ = read_until(&mut r1, |l| l.iter().any(|x| x.contains("366"))).await;
            w2.write_all(REG_HB).await.unwrap();
            let _ = read_until(&mut r2, |l| l.iter().any(|x| x.contains("366"))).await;
            w1.write_all(b"PRIVMSG #h :chan hello\r\n").await.unwrap();
            let chan = read_until(&mut r2, |l| l.iter().any(|x| x.contains("chan hello"))).await;
            w2.write_all(b"PRIVMSG a :dm secret\r\nNOTICE a :dm notice\r\n")
                .await
                .unwrap();
            let dm = read_until(&mut r1, |l| l.iter().any(|x| x.contains("dm notice"))).await;
            w1.write_all(b"QUIT :x\r\n").await.unwrap();
            w2.write_all(b"QUIT :x\r\n").await.unwrap();
            (chan, dm)
        },
    )
    .await;
    let (chan, dm) = received;
    let chan_line = chan.iter().find(|l| l.contains("chan hello")).unwrap();
    assert!(
        wire_tag(chan_line, "msgid").unwrap().starts_with("dsc"),
        "history msgid unchanged: {chan_line}"
    );
    for text in ["dm secret", "dm notice"] {
        let line = dm.iter().find(|l| l.contains(text)).unwrap();
        assert!(
            wire_tag(line, "msgid").is_none(),
            "log off: no msgid {line}"
        );
        assert!(wire_tag(line, "time").is_none(), "log off: no time {line}");
    }
    assert!(!fx.log_path.exists(), "log off: no event file");
    let rows = fx.store.as_ref().unwrap().latest("#h", 10).unwrap();
    assert!(rows.iter().any(|m| m.text == "chan hello"));
    // Nothing on disk holds the DM text.
    for entry in std::fs::read_dir(fx.dir.path().join("data")).unwrap() {
        let bytes = std::fs::read(entry.unwrap().path()).unwrap();
        let hay = String::from_utf8_lossy(&bytes);
        assert!(!hay.contains("dm secret"), "DM persisted with log off");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn log_on_channel_privmsg_reuses_history_msgid() {
    let fx = fixture(true, true);
    let got = with_two_clients(
        Arc::clone(&fx.shared),
        |(mut w1, mut r1), (mut w2, mut r2)| async move {
            w1.write_all(REG_A).await.unwrap();
            let _ = read_until(&mut r1, |l| l.iter().any(|x| x.contains("366"))).await;
            w2.write_all(REG_B).await.unwrap();
            let _ = read_until(&mut r2, |l| l.iter().any(|x| x.contains("366"))).await;
            w1.write_all(b"@+draft/reply=dsc1 PRIVMSG #lab :build is green\r\n")
                .await
                .unwrap();
            let got = read_until(&mut r2, |l| l.iter().any(|x| x.contains("build is green"))).await;
            w1.write_all(b"QUIT :x\r\n").await.unwrap();
            w2.write_all(b"QUIT :x\r\n").await.unwrap();
            got
        },
    )
    .await;
    let line = got.iter().find(|l| l.contains("build is green")).unwrap();
    let recs = wait_records(&fx.log_path, 1).await;
    assert_eq!(recs.len(), 1, "{recs:?}");
    let rec = &recs[0];
    assert_v1_shape(rec);
    let row = &fx.store.as_ref().unwrap().latest("#lab", 1).unwrap()[0];
    assert_eq!(rec["msgid"], row.msgid());
    assert_eq!(rec["ts"], ircd_core::tags::unix_ms_to_rfc3339(row.ts_ms));
    assert_eq!(rec["msgid"].as_str(), wire_tag(line, "msgid").as_deref());
    assert_eq!(rec["ts"].as_str(), wire_tag(line, "time").as_deref());
    assert_eq!(rec["command"], "PRIVMSG");
    assert_eq!(rec["prefix"], "a!a@dsc.local");
    assert!(rec["account"].is_null());
    assert_eq!(rec["target"], "#lab");
    assert_eq!(rec["text"], "build is green");
    assert_eq!(rec["tags"]["+draft/reply"], "dsc1");
    let mode = std::fs::metadata(&fx.log_path)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600);
}

#[tokio::test(flavor = "multi_thread")]
async fn log_on_every_command_and_target_including_dm() {
    let fx = fixture(false, true);
    let got = with_two_clients(
        Arc::clone(&fx.shared),
        |(mut w1, mut r1), (mut w2, mut r2)| async move {
            w1.write_all(REG_A).await.unwrap();
            let _ = read_until(&mut r1, |l| l.iter().any(|x| x.contains("366"))).await;
            w2.write_all(REG_B).await.unwrap();
            let _ = read_until(&mut r2, |l| l.iter().any(|x| x.contains("366"))).await;
            let script = concat!(
                "PRIVMSG #lab :chan text\r\n",
                "PRIVMSG B :dm text\r\n",
                "NOTICE #lab :chan notice\r\n",
                "NOTICE b :dm notice\r\n",
                "@+typing=active TAGMSG #lab\r\n",
                "@+draft/react=\u{1F44D};+draft/reply=dsc9;+note=a\\sb\\:c;label=x TAGMSG b :ignored\r\n",
            );
            w1.write_all(script.as_bytes()).await.unwrap();
            let got = read_until(&mut r2, |l| l.iter().any(|x| x.contains("TAGMSG b"))).await;
            w1.write_all(b"QUIT :x\r\n").await.unwrap();
            w2.write_all(b"QUIT :x\r\n").await.unwrap();
            got
        },
    )
    .await;
    let recs = wait_records(&fx.log_path, 6).await;
    assert_eq!(recs.len(), 6, "{recs:?}");
    let want = [
        ("PRIVMSG", "#lab", "chan text"),
        ("PRIVMSG", "B", "dm text"),
        ("NOTICE", "#lab", "chan notice"),
        ("NOTICE", "b", "dm notice"),
        ("TAGMSG", "#lab", ""),
        ("TAGMSG", "b", ""),
    ];
    for (rec, (cmd, target, text)) in recs.iter().zip(want) {
        assert_v1_shape(rec);
        assert_eq!(rec["command"], cmd, "{rec}");
        assert_eq!(rec["target"], target, "target as written: {rec}");
        assert_eq!(rec["text"], text, "{rec}");
        assert_eq!(rec["prefix"], "a!a@dsc.local");
        assert!(rec["account"].is_null());
        assert!(
            rec["target_account"].is_null(),
            "channel or unauthenticated recipient: {rec}"
        );
        let id = rec["msgid"].as_str().unwrap();
        assert!(id.starts_with("dse-"), "history off → dse: {id}");
        // Recipient saw the same msgid and time the log recorded.
        let line = got
            .iter()
            .find(|l| wire_tag(l, "msgid").as_deref() == Some(id))
            .unwrap_or_else(|| panic!("no wire line with msgid {id}: {got:?}"));
        assert_eq!(rec["ts"].as_str(), wire_tag(line, "time").as_deref());
        assert!(line.contains(cmd), "{line}");
    }
    let seqs: Vec<u64> = recs
        .iter()
        .map(|r| {
            let id = r["msgid"].as_str().unwrap();
            id.rsplit('-').next().unwrap().parse().unwrap()
        })
        .collect();
    assert!(seqs.windows(2).all(|w| w[1] == w[0] + 1), "{seqs:?}");
    assert!(recs[0]["tags"].as_object().unwrap().is_empty());
    assert_eq!(recs[4]["tags"]["+typing"], "active");
    let tags = recs[5]["tags"].as_object().unwrap();
    assert_eq!(tags["+draft/react"], "\u{1F44D}");
    assert_eq!(tags["+draft/reply"], "dsc9");
    assert_eq!(tags["+note"], "a b;c", "values unescaped");
    assert!(!tags.contains_key("label"), "only + tags: {tags:?}");
    // Relayed once-escaped (#9020), so the wire value unescapes to the log value.
    let id = recs[5]["msgid"].as_str().unwrap();
    let line = got
        .iter()
        .find(|l| wire_tag(l, "msgid").as_deref() == Some(id))
        .unwrap();
    assert_eq!(
        wire_tag(line, "+note").as_deref(),
        Some("a\\sb\\:c"),
        "{line}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn log_records_account_or_null() {
    let fx = fixture(false, true);
    with_two_clients(
        Arc::clone(&fx.shared),
        |(mut w1, mut r1), (mut w2, mut r2)| async move {
            w1.write_all(b"CAP LS\r\nNICK alice\r\nUSER a 0 * :A\r\nCAP REQ :sasl\r\n")
                .await
                .unwrap();
            let _ = read_until(&mut r1, |l| l.iter().any(|x| x.contains("ACK"))).await;
            w1.write_all(b"AUTHENTICATE PLAIN\r\n").await.unwrap();
            let _ = read_until(&mut r1, |l| l.iter().any(|x| x == "AUTHENTICATE +")).await;
            w1.write_all(b"AUTHENTICATE AGFsaWNlAHNlY3JldA==\r\nCAP END\r\n")
                .await
                .unwrap();
            let _ = read_until(&mut r1, |l| l.iter().any(|x| x.contains("001 alice"))).await;
            w2.write_all(b"NICK bob\r\nUSER b 0 * :B\r\n")
                .await
                .unwrap();
            let _ = read_until(&mut r2, |l| l.iter().any(|x| x.contains("001 bob"))).await;
            w1.write_all(b"NOTICE bob :from alice\r\n").await.unwrap();
            let _ = read_until(&mut r2, |l| l.iter().any(|x| x.contains("from alice"))).await;
            w2.write_all(b"PRIVMSG alice :from bob\r\n").await.unwrap();
            let _ = read_until(&mut r1, |l| l.iter().any(|x| x.contains("from bob"))).await;
            w1.write_all(b"QUIT :x\r\n").await.unwrap();
            w2.write_all(b"QUIT :x\r\n").await.unwrap();
        },
    )
    .await;
    let recs = wait_records(&fx.log_path, 2).await;
    assert_eq!(
        recs.len(),
        2,
        "no membership records without channels: {recs:?}"
    );
    assert_eq!(recs[0]["command"], "NOTICE");
    assert_eq!(recs[0]["account"], "alice", "NOTICE still records account");
    assert!(recs[0]["target_account"].is_null(), "bob is not logged in");
    assert_eq!(recs[1]["text"], "from bob");
    assert!(recs[1]["account"].is_null(), "unauthenticated → null");
    assert_eq!(recs[1]["target_account"], "alice", "recipient's account");
}

/// DMs record the recipient connection's SASL account; channel targets and
/// unauthenticated recipients give `null` (#9019).
#[tokio::test(flavor = "multi_thread")]
async fn target_account_for_nick_targets_only() {
    let fx = fixture(false, true);
    with_three_clients(
        Arc::clone(&fx.shared),
        |(mut w1, mut r1), (mut w2, mut r2), (mut w3, mut r3)| async move {
            sasl_login(&mut w1, &mut r1, "alice", ALICE_PLAIN).await;
            sasl_login(&mut w2, &mut r2, "bob", BOB_PLAIN).await;
            w3.write_all(b"NICK carol\r\nUSER c 0 * :C\r\nJOIN #room\r\n")
                .await
                .unwrap();
            let _ = read_until(&mut r3, |l| l.iter().any(|x| x.contains("366"))).await;
            let script = concat!(
                "PRIVMSG Bob :dm to bob\r\n",
                "NOTICE bob :notice to bob\r\n",
                "@+draft/react=x TAGMSG bob\r\n",
                "PRIVMSG carol :dm to carol\r\n",
            );
            w1.write_all(script.as_bytes()).await.unwrap();
            let _ = read_until(&mut r2, |l| l.iter().any(|x| x.contains("TAGMSG bob"))).await;
            let _ = read_until(&mut r3, |l| l.iter().any(|x| x.contains("dm to carol"))).await;
            w3.write_all(b"PRIVMSG #room :chan text\r\nPRIVMSG alice :dm to alice\r\n")
                .await
                .unwrap();
            let _ = read_until(&mut r1, |l| l.iter().any(|x| x.contains("dm to alice"))).await;
            for w in [&mut w1, &mut w2, &mut w3] {
                w.write_all(b"QUIT :x\r\n").await.unwrap();
            }
        },
    )
    .await;
    let recs = wait_records(&fx.log_path, 6).await;
    assert_eq!(
        recs.len(),
        6,
        "unauthenticated JOIN writes nothing: {recs:?}"
    );
    let want: [(&str, &str, Option<&str>, Option<&str>); 6] = [
        ("PRIVMSG", "Bob", Some("alice"), Some("bob")),
        ("NOTICE", "bob", Some("alice"), Some("bob")),
        ("TAGMSG", "bob", Some("alice"), Some("bob")),
        ("PRIVMSG", "carol", Some("alice"), None),
        ("PRIVMSG", "#room", None, None),
        ("PRIVMSG", "alice", None, Some("alice")),
    ];
    for (rec, (cmd, target, acct, target_acct)) in recs.iter().zip(want) {
        assert_v1_shape(rec);
        assert_eq!(rec["command"], cmd, "{rec}");
        assert_eq!(rec["target"], target, "{rec}");
        assert_eq!(rec["account"].as_str(), acct, "{rec}");
        assert_eq!(rec["target_account"].as_str(), target_acct, "{rec}");
        if target_acct.is_none() {
            assert!(rec["target_account"].is_null(), "null, not \"\": {rec}");
        }
    }
}

/// JOIN / PART / KICK of SASL accounts are logged; unauthenticated members,
/// failed attempts, repeat JOINs, and QUIT are not (#9019).
#[tokio::test(flavor = "multi_thread")]
async fn membership_records_for_authenticated_clients() {
    let fx = fixture(false, true);
    let wire = with_three_clients(
        Arc::clone(&fx.shared),
        |(mut w1, mut r1), (mut w2, mut r2), (mut w3, mut r3)| async move {
            sasl_login(&mut w1, &mut r1, "alice", ALICE_PLAIN).await;
            sasl_login(&mut w2, &mut r2, "bob", BOB_PLAIN).await;
            w3.write_all(b"NICK carol\r\nUSER c 0 * :C\r\n")
                .await
                .unwrap();
            let _ = read_until(&mut r3, |l| l.iter().any(|x| x.contains("001 carol"))).await;

            // alice creates #m (op); bob and carol join.
            w1.write_all(b"JOIN #m\r\n").await.unwrap();
            let _ = read_until(&mut r1, |l| l.iter().any(|x| x.contains("366"))).await;
            w2.write_all(b"JOIN #m\r\n").await.unwrap();
            let _ = read_until(&mut r2, |l| l.iter().any(|x| x.contains("366"))).await;
            w3.write_all(b"JOIN #m\r\n").await.unwrap();
            let _ = read_until(&mut r3, |l| l.iter().any(|x| x.contains("366"))).await;

            // Failed / no-op attempts by an authenticated client.
            w2.write_all(b"JOIN #m\r\nJOIN nochan\r\nPART #elsewhere\r\n")
                .await
                .unwrap();
            let _ = read_until(&mut r2, |l| l.iter().any(|x| x.contains(" 442 "))).await;

            // Kick the unauthenticated member (no record), then bob (record).
            w1.write_all(b"KICK #m carol :bye\r\nKICK #m bob :out\r\n")
                .await
                .unwrap();
            let _ = read_until(&mut r2, |l| l.iter().any(|x| x.contains("KICK #m bob"))).await;

            // +i: bob's JOIN fails (473, no record); -i: bob rejoins, then parts.
            w1.write_all(b"MODE #m +i\r\n").await.unwrap();
            let _ = read_until(&mut r1, |l| l.iter().any(|x| x.contains("MODE #m +i"))).await;
            w2.write_all(b"JOIN #m\r\n").await.unwrap();
            let _ = read_until(&mut r2, |l| l.iter().any(|x| x.contains(" 473 "))).await;
            w1.write_all(b"MODE #m -i\r\n").await.unwrap();
            let _ = read_until(&mut r1, |l| l.iter().any(|x| x.contains("MODE #m -i"))).await;
            w2.write_all(b"JOIN #m\r\nPART #m :later\r\nJOIN #m\r\n")
                .await
                .unwrap();
            let _ = read_until(&mut r1, |l| {
                l.iter()
                    .filter(|x| x.contains("JOIN") && x.contains("bob!"))
                    .count()
                    >= 2
            })
            .await;

            // QUIT of an authenticated member writes nothing.
            w2.write_all(b"QUIT :gone\r\n").await.unwrap();
            let seen = read_until(&mut r1, |l| l.iter().any(|x| x.contains("QUIT :gone"))).await;
            w1.write_all(b"PRIVMSG #m :marker\r\nQUIT :x\r\n")
                .await
                .unwrap();
            w3.write_all(b"QUIT :x\r\n").await.unwrap();
            seen
        },
    )
    .await;
    assert!(
        wire.iter().any(|l| l.contains("QUIT :gone")),
        "bob's QUIT reached alice: {wire:?}"
    );
    let recs = wait_records(&fx.log_path, 7).await;
    let got: Vec<(String, String, String)> = recs
        .iter()
        .map(|r| {
            assert_v1_shape(r);
            (
                r["command"].as_str().unwrap().to_string(),
                r["account"].as_str().unwrap_or("null").to_string(),
                r["prefix"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    let want: Vec<(String, String, String)> = [
        ("JOIN", "alice", "alice!alice@dsc.local"),
        ("JOIN", "bob", "bob!bob@dsc.local"),
        ("KICK", "bob", "alice!alice@dsc.local"),
        ("JOIN", "bob", "bob!bob@dsc.local"),
        ("PART", "bob", "bob!bob@dsc.local"),
        ("JOIN", "bob", "bob!bob@dsc.local"),
        ("PRIVMSG", "alice", "alice!alice@dsc.local"),
    ]
    .iter()
    .map(|(c, a, p)| (c.to_string(), a.to_string(), p.to_string()))
    .collect();
    assert_eq!(got, want, "{recs:?}");
    for rec in &recs[..6] {
        assert_eq!(rec["target"], "#m", "{rec}");
        assert_eq!(rec["text"], "", "{rec}");
        assert!(rec["tags"].as_object().unwrap().is_empty(), "{rec}");
        assert!(rec["target_account"].is_null(), "{rec}");
        assert!(rec["msgid"].as_str().unwrap().starts_with("dse-"), "{rec}");
    }
    assert_eq!(recs[6]["text"], "marker");
}

/// SASL after JOIN: one JOIN record per channel already held (#9019).
#[tokio::test(flavor = "multi_thread")]
async fn sasl_after_join_records_existing_channels() {
    let fx = fixture(false, true);
    with_client(Arc::clone(&fx.shared), 41, |mut w, mut r| async move {
        w.write_all(b"NICK late\r\nUSER late 0 * :L\r\nJOIN #b\r\nJOIN #a\r\n")
            .await
            .unwrap();
        let _ = read_until(&mut r, |l| {
            l.iter().filter(|x| x.contains("366")).count() >= 2
        })
        .await;
        w.write_all(b"CAP REQ :sasl\r\nAUTHENTICATE PLAIN\r\n")
            .await
            .unwrap();
        let _ = read_until(&mut r, |l| l.iter().any(|x| x == "AUTHENTICATE +")).await;
        let fin = format!("AUTHENTICATE {BOB_PLAIN}\r\n");
        w.write_all(fin.as_bytes()).await.unwrap();
        let _ = read_until(&mut r, |l| l.iter().any(|x| x.contains(" 903 "))).await;
        // A second, failed AUTHENTICATE writes nothing more.
        w.write_all(b"AUTHENTICATE PLAIN\r\nJOIN #c\r\nPRIVMSG #c :marker\r\n")
            .await
            .unwrap();
        let _ = read_until(&mut r, |l| l.iter().any(|x| x.contains("366"))).await;
        w.write_all(b"QUIT :x\r\n").await.unwrap();
    })
    .await;
    let recs = wait_records(&fx.log_path, 4).await;
    let got: Vec<(&str, &str)> = recs
        .iter()
        .map(|r| {
            (
                r["command"].as_str().unwrap(),
                r["target"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        got,
        [
            ("JOIN", "#a"),
            ("JOIN", "#b"),
            ("JOIN", "#c"),
            ("PRIVMSG", "#c"),
        ],
        "{recs:?}"
    );
    for rec in &recs {
        assert_v1_shape(rec);
        assert_eq!(rec["account"], "bob", "{rec}");
        assert_eq!(rec["prefix"], "late!late@dsc.local", "{rec}");
    }
}

/// Client tags are relayed escaped once (#9020): the recipient's wire value is
/// exactly what the sender wrote, and unescapes to the value in the log.
#[tokio::test(flavor = "multi_thread")]
async fn relayed_tag_value_unescapes_to_logged_value() {
    let fx = fixture(false, true);
    let sent = "x\\sy\\:z\\\\w\\r\\nv";
    let got = with_two_clients(
        Arc::clone(&fx.shared),
        |(mut w1, mut r1), (mut w2, mut r2)| async move {
            w1.write_all(REG_A).await.unwrap();
            let _ = read_until(&mut r1, |l| l.iter().any(|x| x.contains("366"))).await;
            w2.write_all(REG_B).await.unwrap();
            let _ = read_until(&mut r2, |l| l.iter().any(|x| x.contains("366"))).await;
            let line = format!("@+note={sent} PRIVMSG b :tagged\r\n");
            w1.write_all(line.as_bytes()).await.unwrap();
            let got = read_until(&mut r2, |l| l.iter().any(|x| x.contains("tagged"))).await;
            w1.write_all(b"QUIT :x\r\n").await.unwrap();
            w2.write_all(b"QUIT :x\r\n").await.unwrap();
            got
        },
    )
    .await;
    let line = got.iter().find(|l| l.contains("tagged")).unwrap();
    let wire = wire_tag(line, "+note").unwrap();
    assert_eq!(wire, sent, "relayed once-escaped: {line}");
    let recs = wait_records(&fx.log_path, 1).await;
    assert_eq!(recs.len(), 1, "{recs:?}");
    assert_eq!(recs[0]["tags"]["+note"], "x y;z\\w\r\nv");
    assert_eq!(
        ircd_core::tags::unescape_tag_value(&wire).as_deref(),
        recs[0]["tags"]["+note"].as_str()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn rejected_and_dropped_messages_are_not_written() {
    let fx = fixture(false, true);
    with_two_clients(
        Arc::clone(&fx.shared),
        |(mut w1, mut r1), (mut w2, mut r2)| async move {
            // b owns #closed (+n by default); a never joins it.
            w2.write_all(b"NICK b\r\nUSER b 0 * :B\r\nJOIN #closed\r\n")
                .await
                .unwrap();
            let _ = read_until(&mut r2, |l| l.iter().any(|x| x.contains("366"))).await;
            let script = concat!(
                "NICK a\r\nUSER a 0 * :A\r\n",
                "PRIVMSG #closed :not a member\r\n",
                "PRIVMSG #nowhere :no channel\r\n",
                "PRIVMSG ghost :no such nick\r\n",
                "PRIVMSG b\r\n",
                "NOTICE #closed :silent drop\r\n",
                "NOTICE ghost :silent drop\r\n",
                "@+typing=active TAGMSG b\r\n",
                "PRIVMSG b :marker\r\n",
            );
            w1.write_all(script.as_bytes()).await.unwrap();
            let lines = read_until(&mut r1, |l| l.iter().any(|x| x.contains("421"))).await;
            assert!(lines.iter().any(|l| l.contains(" 404 ")), "{lines:?}");
            assert!(lines.iter().any(|l| l.contains(" 401 ")), "{lines:?}");
            assert!(lines.iter().any(|l| l.contains(" 461 ")), "{lines:?}");
            let _ = read_until(&mut r2, |l| l.iter().any(|x| x.contains("marker"))).await;
            w1.write_all(b"QUIT :x\r\n").await.unwrap();
            w2.write_all(b"QUIT :x\r\n").await.unwrap();
        },
    )
    .await;
    let recs = wait_records(&fx.log_path, 1).await;
    assert_eq!(recs.len(), 1, "only the accepted message: {recs:?}");
    assert_eq!(recs[0]["text"], "marker");
    assert_eq!(recs[0]["target"], "b");
}

#[tokio::test(flavor = "multi_thread")]
async fn channel_message_is_one_record_not_per_recipient() {
    let fx = fixture(false, true);
    with_client(Arc::clone(&fx.shared), 40, |mut w, mut r| async move {
        w.write_all(b"NICK solo\r\nUSER s 0 * :S\r\nJOIN #one\r\nPRIVMSG #one :to nobody\r\n")
            .await
            .unwrap();
        let _ = read_until(&mut r, |l| l.iter().any(|x| x.contains("366"))).await;
        w.write_all(b"QUIT :x\r\n").await.unwrap();
    })
    .await;
    let recs = wait_records(&fx.log_path, 1).await;
    assert_eq!(recs.len(), 1);
    assert_eq!(recs[0]["prefix"], "solo!s@dsc.local");
}

/// The real binary refuses to start (non-zero exit) on a loose log file and
/// leaves its mode alone.
#[test]
fn binary_refuses_start_when_log_is_group_or_world_readable() {
    for loose in [0o644, 0o666] {
        let dir = tempdir().unwrap();
        let data = dir.path().join("data");
        std::fs::create_dir_all(&data).unwrap();
        let log = data.join("events.ndjson");
        std::fs::write(&log, b"").unwrap();
        std::fs::set_permissions(&log, std::fs::Permissions::from_mode(loose)).unwrap();
        let cfg = dir.path().join("ircd.toml");
        std::fs::write(
            &cfg,
            format!(
                "[server]\nname = \"ev.test\"\n\n[[listen]]\nbind = \"127.0.0.1:0\"\n\n\
                 [history]\nenabled = false\n\n[event_log]\nenabled = true\npath = \"{}\"\n",
                log.display()
            ),
        )
        .unwrap();
        let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_ircd"))
            .arg("--config")
            .arg(&cfg)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let mut status = None;
        for _ in 0..200 {
            if let Some(s) = child.try_wait().unwrap() {
                status = Some(s);
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        let Some(status) = status else {
            let _ = child.kill();
            panic!("ircd started with a {loose:o} event log");
        };
        let out = child.wait_with_output().unwrap();
        assert!(!status.success(), "must exit non-zero");
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(text.contains("group/world"), "{text}");
        let mode = std::fs::metadata(&log).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, loose, "not chmod-ed into compliance");
    }
}

/// `[org]` on with the log: offline `KICK` is an ordinary membership record
/// (kicked account in `account`, `target_account` null); `MODE +A` / `-A`
/// write `ARCHIVE` / `UNARCHIVE` with the operator's account, only when the
/// flag changes. Sends refused while archived are not written.
#[tokio::test(flavor = "multi_thread")]
async fn org_offline_kick_and_archive_records() {
    let fx = fixture_with(false, true, true);
    let alice = with_two_clients(
        Arc::clone(&fx.shared),
        |(mut w1, mut r1), (mut w2, mut r2)| async move {
            sasl_login(&mut w1, &mut r1, "alice", ALICE_PLAIN).await;
            sasl_login(&mut w2, &mut r2, "bob", BOB_PLAIN).await;
            w1.write_all(b"JOIN #m\r\n").await.unwrap();
            let _ = read_until(&mut r1, |l| l.iter().any(|x| x.contains("366"))).await;
            w2.write_all(b"JOIN #m\r\nQUIT :gone\r\n").await.unwrap();
            let _ = read_until(&mut r1, |l| l.iter().any(|x| x.contains("QUIT :gone"))).await;
            w1.write_all(
                b"KICK #m bob :offline\r\nMODE #m +A\r\nMODE #m +A\r\nPRIVMSG #m :refused\r\nMODE #m -A\r\nPRIVMSG #m :marker\r\nPING :done\r\n",
            )
            .await
            .unwrap();
            let lines = read_until(&mut r1, |l| l.iter().any(|x| x.ends_with(":done"))).await;
            w1.write_all(b"QUIT :x\r\n").await.unwrap();
            lines
        },
    )
    .await;
    assert!(
        alice.iter().any(|l| l.contains("KICK #m bob :offline")),
        "{alice:?}"
    );
    assert!(alice.iter().any(|l| l.contains(" 404 alice #m ")), "{alice:?}");

    let recs = wait_records(&fx.log_path, 6).await;
    let got: Vec<(String, String)> = recs
        .iter()
        .map(|r| {
            assert_v1_shape(r);
            (
                r["command"].as_str().unwrap().to_string(),
                r["account"].as_str().unwrap_or("null").to_string(),
            )
        })
        .collect();
    let want: Vec<(String, String)> = [
        ("JOIN", "alice"),
        ("JOIN", "bob"),
        ("KICK", "bob"),
        ("ARCHIVE", "alice"),
        ("UNARCHIVE", "alice"),
        ("PRIVMSG", "alice"),
    ]
    .iter()
    .map(|(c, a)| (c.to_string(), a.to_string()))
    .collect();
    assert_eq!(got, want, "one ARCHIVE for two +A, none for the 404: {recs:?}");
    for rec in &recs[2..5] {
        assert_eq!(rec["prefix"], "alice!alice@dsc.local", "{rec}");
        assert_eq!(rec["target"], "#m", "{rec}");
        assert!(rec["target_account"].is_null(), "{rec}");
        assert_eq!(rec["text"], "", "{rec}");
        assert!(rec["tags"].as_object().unwrap().is_empty(), "{rec}");
        assert!(rec["msgid"].as_str().unwrap().starts_with("dse-"), "{rec}");
    }
    assert_eq!(recs[5]["text"], "marker");
}

/// `[org]` on: `JOIN` records state operator status in `dsc/op`, and each
/// `MODE +o` / `-o` that changes it writes one `OP` / `DEOP` record.
#[tokio::test(flavor = "multi_thread")]
async fn org_operator_records() {
    let fx = fixture_with(false, true, true);
    with_two_clients(
        Arc::clone(&fx.shared),
        |(mut w1, mut r1), (mut w2, mut r2)| async move {
            sasl_login(&mut w1, &mut r1, "alice", ALICE_PLAIN).await;
            sasl_login(&mut w2, &mut r2, "bob", BOB_PLAIN).await;
            w1.write_all(b"JOIN #m\r\n").await.unwrap();
            let _ = read_until(&mut r1, |l| l.iter().any(|x| x.contains("366"))).await;
            w2.write_all(b"JOIN #m\r\n").await.unwrap();
            let _ = read_until(&mut r2, |l| l.iter().any(|x| x.contains("366"))).await;
            w1.write_all(b"MODE #m +o bob\r\nMODE #m +o bob\r\nPING :one\r\n")
                .await
                .unwrap();
            let _ = read_until(&mut r1, |l| l.iter().any(|x| x.ends_with(":one"))).await;
            w2.write_all(b"PART #m\r\nJOIN #m\r\nPING :two\r\n")
                .await
                .unwrap();
            let _ = read_until(&mut r2, |l| l.iter().any(|x| x.ends_with(":two"))).await;
            w1.write_all(b"MODE #m -o bob\r\nPRIVMSG #m :marker\r\nPING :done\r\n")
                .await
                .unwrap();
            let _ = read_until(&mut r1, |l| l.iter().any(|x| x.ends_with(":done"))).await;
            w1.write_all(b"QUIT :x\r\n").await.unwrap();
            w2.write_all(b"QUIT :x\r\n").await.unwrap();
        },
    )
    .await;
    let recs = wait_records(&fx.log_path, 7).await;
    let got: Vec<(&str, &str, &str)> = recs
        .iter()
        .map(|r| {
            assert_v1_shape(r);
            (
                r["command"].as_str().unwrap(),
                r["account"].as_str().unwrap(),
                r["tags"]["dsc/op"].as_str().unwrap_or("-"),
            )
        })
        .collect();
    assert_eq!(
        got,
        [
            ("JOIN", "alice", "1"),
            ("JOIN", "bob", "0"),
            ("OP", "bob", "-"),
            ("PART", "bob", "-"),
            ("JOIN", "bob", "1"),
            ("DEOP", "bob", "-"),
            ("PRIVMSG", "alice", "-"),
        ],
        "{recs:?}"
    );
    assert_eq!(recs[2]["prefix"], "alice!alice@dsc.local");
}
