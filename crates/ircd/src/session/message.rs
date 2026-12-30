//! Message-lane helpers (PRIVMSG/NOTICE/TAGMSG client-tag relay) (C7 / C14)
//! and the event-log hooks for accepted messages and SASL-account channel
//! membership (docs/EVENT-LOG.md).

use std::collections::{BTreeMap, HashSet};

use ircd_core::tags::{
    client_only_tag_payload, escape_client_tag_block, prepend_tag, prepend_tag_block,
    unix_ms_to_rfc3339,
};
use ircd_core::{ascii_casefold, RawLine};

use super::cap::has_cap;
use crate::event_log::{client_tags_map, EventLog, EventRecord};
use crate::state::{ClientId, Shared};

/// One accepted PRIVMSG / NOTICE / TAGMSG, as seen by the sender's session.
pub(super) struct Accepted<'a> {
    pub command: &'static str,
    pub prefix: &'a str,
    pub account: Option<&'a str>,
    /// Recipient connection's SASL account (nick targets only; `None` otherwise).
    pub target_account: Option<&'a str>,
    pub target: &'a str,
    pub text: &'a str,
    pub msg: &'a RawLine,
}

/// Event-log hook, called once per accepted message before fanout.
///
/// Log off: returns `line` unchanged (wire output as before the log existed).
/// Log on: reuses `known` (`dsc{id}`, `ts_ms`) when the line already carries the
/// history msgid/time; otherwise assigns a `dse` id and stamps `msgid` + `time`
/// onto `line`. Then queues exactly one record. Never blocks.
pub(super) fn log_accepted(
    log: Option<&EventLog>,
    line: String,
    known: Option<(String, i64)>,
    ev: &Accepted<'_>,
) -> String {
    let Some(log) = log else {
        return line;
    };
    let (msgid, ts_ms, line) = match known {
        Some((id, ts)) => (id, ts, line),
        None => {
            let (id, ts) = log.next_dse();
            let timed = prepend_tag(&line, "time", &unix_ms_to_rfc3339(ts));
            let stamped = prepend_tag(&timed, "msgid", &id);
            (id, ts, stamped)
        }
    };
    let tags = client_tags_map(ev.msg.tags.as_deref());
    let text = if ev.command == "TAGMSG" { "" } else { ev.text };
    log.write(&EventRecord {
        ts_ms,
        msgid: &msgid,
        command: ev.command,
        prefix: ev.prefix,
        account: ev.account,
        target_account: ev.target_account,
        target: ev.target,
        text,
        tags: &tags,
    });
    line
}

/// Membership hook (`JOIN` / `PART` / `KICK`) for the history sidecar's
/// authorization. `member_account` is the account whose membership changed
/// (the kicked client for `KICK`); `prefix` is the actor as on the wire.
///
/// Writes nothing when the log is off or the member has no SASL account.
/// Never touches wire output. Returns whether a record was queued.
pub(super) fn log_membership(
    log: Option<&EventLog>,
    command: &'static str,
    prefix: &str,
    member_account: Option<&str>,
    channel: &str,
) -> bool {
    log_tagged(
        log,
        command,
        prefix,
        member_account,
        channel,
        &BTreeMap::new(),
    )
}

/// Server tag on an org-mode `JOIN` record: `"1"` when the joining account
/// is a channel operator, `"0"` otherwise. Clients cannot forge it: only `+`
/// tags are copied from the wire.
pub(super) const OP_TAG: &str = "dsc/op";

/// A `JOIN` record. In org mode (`op` is `Some`) it also states whether the
/// account is a channel operator (docs/EVENT-LOG.md § 4.3).
pub(super) fn log_join(
    log: Option<&EventLog>,
    prefix: &str,
    account: Option<&str>,
    channel: &str,
    op: Option<bool>,
) -> bool {
    let mut tags = BTreeMap::new();
    if let Some(op) = op {
        tags.insert(OP_TAG.to_string(), if op { "1" } else { "0" }.to_string());
    }
    log_tagged(log, "JOIN", prefix, account, channel, &tags)
}

/// Org mode `MODE #c +o` / `-o` that changed an account's operator status:
/// one `OP` or `DEOP` record. `account` is the member whose status changed;
/// `prefix` is who set the mode.
pub(super) fn log_op(
    log: Option<&EventLog>,
    op: bool,
    prefix: &str,
    member_account: &str,
    channel: &str,
) -> bool {
    let command = if op { "OP" } else { "DEOP" };
    log_membership(log, command, prefix, Some(member_account), channel)
}

fn log_tagged(
    log: Option<&EventLog>,
    command: &'static str,
    prefix: &str,
    member_account: Option<&str>,
    channel: &str,
    tags: &BTreeMap<String, String>,
) -> bool {
    let (Some(log), Some(account)) = (log, member_account.filter(|a| !a.is_empty())) else {
        return false;
    };
    let (msgid, ts_ms) = log.next_dse();
    log.write(&EventRecord {
        ts_ms,
        msgid: &msgid,
        command,
        prefix,
        account: Some(account),
        target_account: None,
        target: channel,
        text: "",
        tags,
    });
    true
}

/// Org mode `MODE #c +A` / `-A` that changed the flag: one `ARCHIVE` or
/// `UNARCHIVE` record. `account` is the **operator** who set the mode (not a
/// membership change); `target` is the channel, `target_account` is `null`.
/// Writes nothing when the log is off or the operator has no SASL account.
pub(super) fn log_archive(
    log: Option<&EventLog>,
    archived: bool,
    prefix: &str,
    op_account: Option<&str>,
    channel: &str,
) -> bool {
    let command = if archived { "ARCHIVE" } else { "UNARCHIVE" };
    // Same record shape as a membership record; only the meaning of
    // `account` differs (docs/EVENT-LOG.md § 4.2).
    log_membership(log, command, prefix, op_account, channel)
}

/// Org mode `RENAME <old> <new>`: one `RENAME` record. `account` is the
/// **operator** who renamed it, `target` the old name, `text` the new name,
/// `target_account` `null`. Call under the `Shared` lock, right after the
/// rename, so the record sits between the channel's messages in order.
/// Returns the record's `(msgid, ts_ms)`, which the wire line carries too;
/// `None` (nothing written) when the log is off or there is no account.
pub(super) fn log_rename(
    log: Option<&EventLog>,
    prefix: &str,
    op_account: Option<&str>,
    old: &str,
    new: &str,
) -> Option<(String, i64)> {
    let (Some(log), Some(account)) = (log, op_account.filter(|a| !a.is_empty())) else {
        return None;
    };
    let (msgid, ts_ms) = log.next_dse();
    log.write(&EventRecord {
        ts_ms,
        msgid: &msgid,
        command: "RENAME",
        prefix,
        account: Some(account),
        target_account: None,
        target: old,
        text: new,
        tags: &BTreeMap::new(),
    });
    Some((msgid, ts_ms))
}

/// SASL success while already in channels: one `JOIN` record per channel, in
/// name order. Call only on the transition from unauthenticated to
/// authenticated. Returns the number of records queued.
pub(super) fn log_joins_on_auth(
    log: Option<&EventLog>,
    prefix: &str,
    account: Option<&str>,
    mut channels: Vec<String>,
) -> usize {
    channels.sort();
    let mut queued = 0;
    for chan in &channels {
        if log_membership(log, "JOIN", prefix, account, chan) {
            queued += 1;
        }
    }
    queued
}

/// Extra recipient for a channel message: the sender itself when it enabled
/// `echo-message` (channel fanout always skips the sender).
pub(super) fn channel_echo_ids(sender: ClientId, echo: bool) -> Vec<ClientId> {
    if echo {
        vec![sender]
    } else {
        Vec::new()
    }
}

/// Recipients of a nick-target message: every live connection holding the
/// target nick (`targets`; empty for an offline org account), the sender's
/// other connections (`own`; org mode: the sender's account signed in
/// elsewhere sees what it sent), and the sender itself when it enabled
/// `echo-message` or wrote to its own nick. Each connection once.
pub(super) fn dm_recipient_ids(
    targets: &[ClientId],
    own: &[ClientId],
    sender: ClientId,
    echo: bool,
) -> Vec<ClientId> {
    let mut ids: Vec<ClientId> = Vec::with_capacity(targets.len() + own.len() + 1);
    for id in targets.iter().chain(own) {
        if *id != sender && !ids.contains(id) {
            ids.push(*id);
        }
    }
    if echo || targets.contains(&sender) {
        ids.push(sender);
    }
    ids
}

/// [`dm_recipient_ids`] for a message from `sender` to nick `target`, as of
/// now. `online` is false when `target` resolved to an offline org account.
/// Call with the `Shared` lock held, right before the fanout.
pub(super) fn dm_fanout_ids(
    g: &Shared,
    target: &str,
    online: bool,
    sender: ClientId,
    echo: bool,
) -> Vec<ClientId> {
    let targets = if online {
        g.nick_ids(&ascii_casefold(target))
    } else {
        Vec::new()
    };
    dm_recipient_ids(&targets, &g.nick_siblings(sender), sender, echo)
}

pub(super) fn relay_client_tags(
    line: String,
    msg: &RawLine,
    enabled_caps: &HashSet<String>,
) -> String {
    if !has_cap(enabled_caps, "message-tags") {
        return line;
    }
    match client_only_tag_payload(msg.tags.as_deref()) {
        Some(block) => prepend_tag_block(&line, &escape_client_tag_block(&block)),
        None => line,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ircd_core::RawLine;

    #[test]
    fn echo_recipients_never_duplicate_sender() {
        assert_eq!(channel_echo_ids(5, true), vec![5]);
        assert!(channel_echo_ids(5, false).is_empty());
        assert_eq!(dm_recipient_ids(&[9], &[], 5, false), vec![9]);
        assert_eq!(dm_recipient_ids(&[9], &[], 5, true), vec![9, 5]);
        assert_eq!(dm_recipient_ids(&[5], &[], 5, true), vec![5], "self once");
        assert_eq!(dm_recipient_ids(&[5], &[], 5, false), vec![5], "self");
        assert_eq!(
            dm_recipient_ids(&[], &[], 5, true),
            vec![5],
            "offline target"
        );
        assert!(dm_recipient_ids(&[], &[], 5, false).is_empty());
    }

    #[test]
    fn dm_recipients_cover_every_connection_of_both_accounts() {
        // alice (5, 6) to bob (9, 10): both of bob's, alice's other one.
        assert_eq!(dm_recipient_ids(&[9, 10], &[6], 5, false), vec![9, 10, 6]);
        assert_eq!(dm_recipient_ids(&[9, 10], &[6], 5, true), vec![9, 10, 6, 5]);
        // alice to alice from 5: her other connection, and 5 itself once.
        assert_eq!(dm_recipient_ids(&[5, 6], &[6], 5, false), vec![6, 5]);
        // To an offline account: alice's other connection still sees it.
        assert_eq!(dm_recipient_ids(&[], &[6], 5, false), vec![6]);
    }

    #[test]
    fn dm_fanout_ids_reads_shared_state() {
        use crate::config::Config;
        use std::sync::Arc;
        let mut cfg = Config::default();
        cfg.org.enabled = true;
        let mut s = Shared::new(Arc::new(cfg), None);
        for (id, account) in [(1, "alice"), (2, "alice"), (3, "bob")] {
            s.set_account(id, account.into());
            s.share_nick(id, account.into());
        }
        assert_eq!(dm_fanout_ids(&s, "BOB", true, 1, false), vec![3, 2]);
        assert_eq!(dm_fanout_ids(&s, "bob", false, 1, false), vec![2]);
        assert_eq!(dm_fanout_ids(&s, "alice", true, 3, false), vec![1, 2]);
        assert_eq!(dm_fanout_ids(&s, "alice", true, 2, true), vec![1, 2]);
    }

    #[test]
    fn relay_passthrough_without_message_tags() {
        let caps = HashSet::new();
        let msg = RawLine::parse("@+foo=bar PRIVMSG #c :hi").unwrap();
        let out = relay_client_tags("LINE\r\n".into(), &msg, &caps);
        assert_eq!(out, "LINE\r\n");
    }

    #[test]
    fn relay_none_when_no_client_tags() {
        let mut caps = HashSet::new();
        caps.insert("message-tags".into());
        let msg = RawLine::parse("PRIVMSG #c :hi").unwrap();
        let out = relay_client_tags(":a PRIVMSG #c :hi\r\n".into(), &msg, &caps);
        assert_eq!(out, ":a PRIVMSG #c :hi\r\n");
    }

    #[test]
    fn relay_prepends_client_plus_tag() {
        let mut caps = HashSet::new();
        caps.insert("message-tags".into());
        let msg = RawLine::parse("@+foo=bar PRIVMSG #c :hi").unwrap();
        let out = relay_client_tags(":a!u@h PRIVMSG #c :hi\r\n".into(), &msg, &caps);
        assert!(out.contains("+foo=bar"), "{out}");
        assert!(out.contains("PRIVMSG"), "{out}");
    }

    #[test]
    fn relay_does_not_double_escape_wire_values() {
        let mut caps = HashSet::new();
        caps.insert("message-tags".into());
        let msg = RawLine::parse("@+note=a\\sb\\:c;+bad=x\\ PRIVMSG n :hi").unwrap();
        let out = relay_client_tags(":a!u@h PRIVMSG n :hi\r\n".into(), &msg, &caps);
        assert_eq!(out, "@+note=a\\sb\\:c;+bad=x :a!u@h PRIVMSG n :hi\r\n");
    }

    fn accepted<'a>(command: &'static str, msg: &'a RawLine) -> Accepted<'a> {
        Accepted {
            command,
            prefix: "a!u@dsc.local",
            account: None,
            target_account: None,
            target: "#c",
            text: "hi",
            msg,
        }
    }

    fn read_records(path: &std::path::Path) -> Vec<serde_json::Value> {
        std::fs::read_to_string(path)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }

    #[test]
    fn log_off_leaves_line_untouched() {
        let msg = RawLine::parse("@+foo=bar PRIVMSG #c :hi").unwrap();
        let line = ":a!u@dsc.local PRIVMSG #c :hi\r\n".to_string();
        let out = log_accepted(None, line.clone(), None, &accepted("PRIVMSG", &msg));
        assert_eq!(out, line);
    }

    #[test]
    fn log_on_stamps_dse_and_reuses_history_id() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("d").join("events.ndjson");
        let log = EventLog::open(&path).unwrap();

        let msg = RawLine::parse("@+draft/reply=dsc1;label=l TAGMSG #c :ignored").unwrap();
        let out = log_accepted(
            Some(&log),
            ":a!u@dsc.local TAGMSG #c :ignored\r\n".into(),
            None,
            &accepted("TAGMSG", &msg),
        );
        let want = format!("@msgid=dse-{}-1;time=", log.boot_ms());
        assert!(out.starts_with(&want), "{out}");
        assert!(
            out.ends_with(" :a!u@dsc.local TAGMSG #c :ignored\r\n"),
            "{out}"
        );

        let msg = RawLine::parse("NOTICE bob :dm").unwrap();
        let mut ev = accepted("NOTICE", &msg);
        ev.account = Some("alice");
        ev.target_account = Some("bob");
        ev.target = "bob";
        let dm = ":a!u@dsc.local NOTICE bob :dm\r\n".to_string();
        log_accepted(Some(&log), dm, None, &ev);

        let msg = RawLine::parse("PRIVMSG #c :hi").unwrap();
        let hist_line = "@msgid=dsc7;time=2026-12-28T15:04:05.123Z :a!u@h PRIVMSG #c :hi\r\n";
        let out = log_accepted(
            Some(&log),
            hist_line.to_string(),
            Some(("dsc7".into(), 1_798_470_245_123)),
            &accepted("PRIVMSG", &msg),
        );
        assert_eq!(out, hist_line, "history-tagged line is not re-stamped");
        drop(log);

        let recs = read_records(&path);
        assert_eq!(recs.len(), 3);
        assert_eq!(recs[0]["command"], "TAGMSG");
        assert_eq!(recs[0]["text"], "");
        assert_eq!(recs[0]["tags"]["+draft/reply"], "dsc1");
        assert!(recs[0]["tags"].get("label").is_none());
        assert!(recs[0]["account"].is_null());
        assert!(recs[0]["target_account"].is_null());
        assert_eq!(recs[1]["account"], "alice");
        assert_eq!(recs[1]["target_account"], "bob");
        assert_eq!(recs[2]["msgid"], "dsc7");
        assert_eq!(recs[2]["ts"], "2026-12-28T15:04:05.123Z");
        assert_eq!(recs[2]["text"], "hi");
    }

    #[test]
    fn membership_off_or_unauthenticated_writes_nothing() {
        assert!(!log_membership(None, "JOIN", "a!u@h", Some("alice"), "#c"));
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("d").join("events.ndjson");
        let log = EventLog::open(&path).unwrap();
        assert!(!log_membership(Some(&log), "JOIN", "a!u@h", None, "#c"));
        assert!(!log_membership(Some(&log), "PART", "a!u@h", Some(""), "#c"));
        let chans = vec!["#a".to_string()];
        assert_eq!(log_joins_on_auth(Some(&log), "a!u@h", None, chans), 0);
        assert_eq!(
            log_joins_on_auth(None, "a!u@h", Some("alice"), vec!["#a".into()]),
            0
        );
        drop(log);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "");
    }

    #[test]
    fn membership_records_shape_and_auth_joins() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("d").join("events.ndjson");
        let log = EventLog::open(&path).unwrap();
        assert!(log_membership(
            Some(&log),
            "JOIN",
            "a!u@h",
            Some("alice"),
            "#c"
        ));
        assert!(log_membership(
            Some(&log),
            "KICK",
            "op!o@h",
            Some("alice"),
            "#c"
        ));
        let chans = vec!["#zeta".to_string(), "#alpha".to_string()];
        assert_eq!(
            log_joins_on_auth(Some(&log), "a!u@h", Some("alice"), chans),
            2
        );
        assert_eq!(
            log_joins_on_auth(Some(&log), "a!u@h", Some("alice"), Vec::new()),
            0
        );
        drop(log);

        let recs = read_records(&path);
        assert_eq!(recs.len(), 4);
        let want = [
            ("JOIN", "a!u@h", "#c"),
            ("KICK", "op!o@h", "#c"),
            ("JOIN", "a!u@h", "#alpha"),
            ("JOIN", "a!u@h", "#zeta"),
        ];
        for (rec, (cmd, prefix, target)) in recs.iter().zip(want) {
            assert_eq!(rec["v"], 1);
            assert_eq!(rec["command"], cmd, "{rec}");
            assert_eq!(rec["prefix"], prefix, "{rec}");
            assert_eq!(rec["account"], "alice", "member's account: {rec}");
            assert!(rec["target_account"].is_null(), "{rec}");
            assert_eq!(rec["target"], target, "{rec}");
            assert_eq!(rec["text"], "");
            assert!(rec["tags"].as_object().unwrap().is_empty());
            assert!(rec["msgid"].as_str().unwrap().starts_with("dse-"), "{rec}");
            assert_eq!(rec.as_object().unwrap().len(), 10);
        }
    }

    #[test]
    fn operator_state_on_join_and_mode_changes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("d").join("events.ndjson");
        let log = EventLog::open(&path).unwrap();
        assert!(!log_join(None, "a!u@h", Some("alice"), "#c", Some(true)));
        assert!(log_join(Some(&log), "a!u@h", Some("alice"), "#c", None));
        assert!(log_join(
            Some(&log),
            "a!u@h",
            Some("alice"),
            "#c",
            Some(true)
        ));
        assert!(log_join(
            Some(&log),
            "b!u@h",
            Some("bob"),
            "#c",
            Some(false)
        ));
        assert!(log_op(Some(&log), true, "a!u@h", "bob", "#c"));
        assert!(log_op(Some(&log), false, "a!u@h", "bob", "#c"));
        drop(log);
        let recs = read_records(&path);
        assert_eq!(recs.len(), 5);
        assert!(recs[0]["tags"].as_object().unwrap().is_empty());
        assert_eq!(recs[1]["command"], "JOIN");
        assert_eq!(recs[1]["tags"][OP_TAG], "1");
        assert_eq!(recs[2]["tags"][OP_TAG], "0");
        for (rec, cmd) in recs[3..].iter().zip(["OP", "DEOP"]) {
            assert_eq!(rec["command"], cmd, "{rec}");
            assert_eq!(rec["prefix"], "a!u@h");
            assert_eq!(rec["account"], "bob", "member's account: {rec}");
            assert!(rec["target_account"].is_null(), "{rec}");
        }
    }

    #[test]
    fn rename_record_names_operator_old_and_new() {
        assert_eq!(log_rename(None, "op!o@h", Some("carol"), "#a", "#b"), None);
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("d").join("events.ndjson");
        let log = EventLog::open(&path).unwrap();
        assert_eq!(log_rename(Some(&log), "op!o@h", None, "#a", "#b"), None);
        assert_eq!(log_rename(Some(&log), "op!o@h", Some(""), "#a", "#b"), None);
        let (id, ts) = log_rename(Some(&log), "op!o@h", Some("carol"), "#a", "#b").unwrap();
        assert!(id.starts_with("dse-"), "{id}");
        drop(log);
        let recs = read_records(&path);
        assert_eq!(recs.len(), 1);
        let rec = &recs[0];
        assert_eq!(rec["command"], "RENAME");
        assert_eq!(rec["prefix"], "op!o@h");
        assert_eq!(rec["account"], "carol");
        assert!(rec["target_account"].is_null());
        assert_eq!(rec["target"], "#a");
        assert_eq!(rec["text"], "#b");
        assert_eq!(rec["msgid"], id.as_str());
        assert_eq!(rec["ts"], unix_ms_to_rfc3339(ts));
        assert!(rec["tags"].as_object().unwrap().is_empty());
    }

    #[test]
    fn archive_records_name_the_operator() {
        let op = Some("carol");
        assert!(!log_archive(None, true, "op!o@h", op, "#c"));
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("d").join("events.ndjson");
        let log = EventLog::open(&path).unwrap();
        assert!(!log_archive(Some(&log), true, "op!o@h", None, "#c"));
        assert!(log_archive(Some(&log), true, "op!o@h", op, "#c"));
        assert!(log_archive(Some(&log), false, "op!o@h", op, "#c"));
        drop(log);
        let recs = read_records(&path);
        assert_eq!(recs.len(), 2);
        for (rec, cmd) in recs.iter().zip(["ARCHIVE", "UNARCHIVE"]) {
            assert_eq!(rec["command"], cmd, "{rec}");
            assert_eq!(rec["prefix"], "op!o@h");
            assert_eq!(rec["account"], "carol", "operator's account: {rec}");
            assert!(rec["target_account"].is_null(), "{rec}");
            assert_eq!(rec["target"], "#c");
            assert_eq!(rec["text"], "");
            assert!(rec["msgid"].as_str().unwrap().starts_with("dse-"), "{rec}");
        }
    }
}
