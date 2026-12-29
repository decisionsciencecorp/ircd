//! IRCv3 `draft/channel-rename` in org mode: the bus `RENAME` line and its
//! per-recipient rendering. Rules live in `crate::org` ([`check_rename`],
//! [`join_redirect`]); wire contract: docs/protocol.md § Channel rename.
//!
//! The renaming session fans out one line, `:<op> RENAME <old> <new>
//! :<reason>`, to every member's outbox. Each recipient session renders it
//! for its own caps ([`deliver`]): a client with the capability gets the
//! line, any other client gets `PART <old>` and the `JOIN <new>` burst. The
//! fallback is display only: nobody parts or joins, so the event log
//! records neither.
//!
//! [`check_rename`]: crate::org::check_rename
//! [`join_redirect`]: crate::org::join_redirect

use std::collections::HashSet;
use std::sync::Arc;

use anyhow::Result;
use ircd_core::tags::{adapt_bus_line, prepend_tag, unix_ms_to_rfc3339};
use ircd_core::{numeric, RawLine};
use tokio::io::AsyncWriteExt;
use tokio::sync::Mutex;

use super::cap::has_cap;
use crate::state::{NamesThin, Shared};

/// Capability name (org mode only).
pub(crate) const CAP: &str = "draft/channel-rename";

/// `FAIL JOIN CHANNEL_RENAMED` / `470` text.
pub(super) const RENAMED_TEXT: &str = "The channel has been renamed";

/// A rename as carried on the bus.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Rename {
    pub old: String,
    pub new: String,
    pub reason: String,
}

/// The bus line. `stamp` is the event-log record's `(msgid, ts_ms)` when the
/// log is on; recipients see those tags under the usual cap rules.
pub(super) fn bus_line(
    prefix: &str,
    r: &Rename,
    stamp: Option<(String, i64)>,
) -> String {
    let line = format!(":{prefix} RENAME {} {} :{}\r\n", r.old, r.new, r.reason);
    match stamp {
        Some((msgid, ts_ms)) => {
            let timed = prepend_tag(&line, "time", &unix_ms_to_rfc3339(ts_ms));
            prepend_tag(&timed, "msgid", &msgid)
        }
        None => line,
    }
}

/// A bus entry built by [`bus_line`]. Only the server puts a `RENAME`
/// command on the bus; client text always rides in a trailing parameter.
pub(super) fn parse_bus(entry: &str) -> Option<Rename> {
    let m = RawLine::parse(entry.trim_end_matches(['\r', '\n']))?;
    if !m.command_eq("RENAME") || m.prefix.is_none() {
        return None;
    }
    Some(Rename {
        old: m.params.first()?.clone(),
        new: m.params.get(1)?.clone(),
        reason: m.params.get(2).cloned().unwrap_or_default(),
    })
}

/// A parameter of a `FAIL` line: `*` when it could not be one middle
/// parameter as sent (empty, has a space, starts with `:`).
fn fail_param(p: &str) -> &str {
    if p.is_empty() || p.contains(' ') || p.starts_with(':') {
        "*"
    } else {
        p
    }
}

/// `:<server> FAIL <command> <code> <old> <new> :<description>`.
pub(super) fn fail(
    server: &str,
    command: &str,
    code: &str,
    old: &str,
    new: &str,
    description: &str,
) -> String {
    format!(
        ":{server} FAIL {command} {code} {} {} :{description}\r\n",
        fail_param(old),
        fail_param(new)
    )
}

/// Who a rename is rendered for.
pub(super) struct Recipient<'a> {
    pub server_name: &'a str,
    pub nick: &'a str,
    pub user: &'a str,
    pub max_line_bytes: usize,
}

/// The fallback for a client without the capability: its own `PART <old>`
/// (reason as part message), its own `JOIN <new>`, then `332` / `331`,
/// `353`, and `366` for the new name, as after a normal `JOIN`. Used for
/// case-only renames too: channel names are case-exact here, so the client
/// must learn the new spelling.
pub(super) fn fallback(
    me: &Recipient<'_>,
    r: &Rename,
    topic: Option<&str>,
    names: Option<NamesThin>,
) -> String {
    let own = format!("{}!{}@dsc.local", me.nick, me.user);
    let (sn, nick, new) = (me.server_name, me.nick, r.new.as_str());
    let mut out = if r.reason.is_empty() {
        format!(":{own} PART {}\r\n", r.old)
    } else {
        format!(":{own} PART {} :{}\r\n", r.old, r.reason)
    };
    out.push_str(&format!(":{own} JOIN :{new}\r\n"));
    match topic {
        Some(t) => out.push_str(&numeric(sn, 332, nick, &[new, t])),
        None => out.push_str(&numeric(sn, 331, nick, &[new, "No topic is set"])),
    }
    if let Some(thin) = names {
        let snap = thin.into_names_snapshot();
        // Same budget as the JOIN burst.
        let overhead = sn.len() + nick.len() + new.len() + 24;
        let max_payload = me.max_line_bytes.saturating_sub(overhead).max(16);
        for chunk in snap.split_for_wire(max_payload) {
            out.push_str(&numeric(sn, 353, nick, &["=", new, chunk.as_str()]));
        }
    }
    out.push_str(&numeric(sn, 366, nick, &[new, "End of /NAMES list"]));
    out
}

/// Render one rename for this session and keep its channel set in step.
/// `entry` is the bus line ([`bus_line`]).
pub(super) async fn deliver<W>(
    writer: &mut W,
    entry: &str,
    r: &Rename,
    caps: &HashSet<String>,
    shared: &Arc<Mutex<Shared>>,
    me: &Recipient<'_>,
    channels: &mut HashSet<String>,
) -> Result<()>
where
    W: AsyncWriteExt + Unpin,
{
    if channels.remove(&r.old) {
        channels.insert(r.new.clone());
    }
    if has_cap(caps, CAP) {
        writer
            .write_all(adapt_bus_line(entry, caps).as_bytes())
            .await?;
        return Ok(());
    }
    let (topic, names) = {
        let g = shared.lock().await;
        (
            g.channel(&r.new).and_then(|c| c.topic.clone()),
            g.names_thin(&r.new),
        )
    };
    writer
        .write_all(fallback(me, r, topic.as_deref(), names).as_bytes())
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;

    fn rn(reason: &str) -> Rename {
        Rename {
            old: "#old".into(),
            new: "#new".into(),
            reason: reason.into(),
        }
    }

    fn me() -> Recipient<'static> {
        Recipient {
            server_name: "srv",
            nick: "bob",
            user: "b",
            max_line_bytes: 8192,
        }
    }

    #[test]
    fn bus_line_round_trips_and_carries_log_stamp() {
        let line = bus_line("a!u@h", &rn("Typo fix"), None);
        assert_eq!(line, ":a!u@h RENAME #old #new :Typo fix\r\n");
        assert_eq!(parse_bus(&line), Some(rn("Typo fix")));
        let empty = bus_line("a!u@h", &rn(""), None);
        assert_eq!(empty, ":a!u@h RENAME #old #new :\r\n", "reason always sent");
        assert_eq!(parse_bus(&empty), Some(rn("")));
        let stamped = bus_line("a!u@h", &rn("x"), Some(("dse-1-7".into(), 0)));
        assert_eq!(
            stamped,
            "@msgid=dse-1-7;time=1970-01-01T00:00:00.000Z :a!u@h RENAME #old #new :x\r\n"
        );
        assert_eq!(parse_bus(&stamped), Some(rn("x")));
    }

    #[test]
    fn parse_bus_ignores_other_lines() {
        assert_eq!(parse_bus(":a!u@h PRIVMSG #old :RENAME #old #new"), None);
        assert_eq!(parse_bus("RENAME #old #new :no prefix"), None);
        assert_eq!(parse_bus(":a!u@h RENAME #old"), None);
        assert_eq!(parse_bus(""), None);
    }

    #[test]
    fn fail_lines_keep_one_param_each() {
        assert_eq!(
            fail("srv", "RENAME", "CANNOT_RENAME", "#a", "b c", "Invalid channel name"),
            ":srv FAIL RENAME CANNOT_RENAME #a * :Invalid channel name\r\n"
        );
        assert_eq!(
            fail("srv", "JOIN", "CHANNEL_RENAMED", "#a", "#b", RENAMED_TEXT),
            ":srv FAIL JOIN CHANNEL_RENAMED #a #b :The channel has been renamed\r\n"
        );
        assert_eq!(fail_param(""), "*");
        assert_eq!(fail_param(":x"), "*");
    }

    #[test]
    fn fallback_parts_joins_and_bursts() {
        let mut ch = crate::state::ChannelState::default();
        ch.members.insert(1);
        ch.members.insert(2);
        ch.ops.insert(1);
        let mut s = Shared::new(Arc::new(Config::default()), None);
        s.set_nick(1, "alice".into());
        s.set_nick(2, "bob".into());
        *s.channel_or_default("#new".into()) = ch;
        let out = fallback(&me(), &rn("tidy"), Some("plans"), s.names_thin("#new"));
        assert_eq!(
            out,
            concat!(
                ":bob!b@dsc.local PART #old :tidy\r\n",
                ":bob!b@dsc.local JOIN :#new\r\n",
                ":srv 332 bob #new :plans\r\n",
                ":srv 353 bob = #new :@alice bob\r\n",
                ":srv 366 bob #new :End of /NAMES list\r\n",
            )
        );
        let out = fallback(&me(), &rn(""), None, None);
        assert!(out.starts_with(":bob!b@dsc.local PART #old\r\n"), "{out}");
        assert!(out.contains(":srv 331 bob #new :No topic is set\r\n"), "{out}");
        assert!(!out.contains(" 353 "), "{out}");
    }

    #[tokio::test]
    async fn deliver_renders_per_caps_and_updates_channels() {
        let mut s = Shared::new(Arc::new(Config::default()), None);
        s.set_nick(2, "bob".into());
        let ch = s.channel_or_default("#new".into());
        ch.members.insert(2);
        ch.topic = Some("plans".into());
        let shared = Arc::new(Mutex::new(s));
        let entry = bus_line("a!u@h", &rn("tidy"), None);
        let r = parse_bus(&entry).unwrap();

        let mut caps = HashSet::new();
        caps.insert(CAP.to_string());
        let mut channels: HashSet<String> = ["#old".to_string()].into_iter().collect();
        let mut out: Vec<u8> = Vec::new();
        deliver(&mut out, &entry, &r, &caps, &shared, &me(), &mut channels)
            .await
            .unwrap();
        assert_eq!(String::from_utf8(out).unwrap(), entry);
        assert!(channels.contains("#new") && !channels.contains("#old"));

        // Without the cap; not on #old locally (already resynced): no insert.
        let mut channels = HashSet::new();
        let mut out: Vec<u8> = Vec::new();
        deliver(&mut out, &entry, &r, &HashSet::new(), &shared, &me(), &mut channels)
            .await
            .unwrap();
        let out = String::from_utf8(out).unwrap();
        assert!(out.starts_with(":bob!b@dsc.local PART #old :tidy\r\n"), "{out}");
        assert!(out.contains(":srv 332 bob #new :plans\r\n"), "{out}");
        assert!(out.contains(":srv 353 bob = #new :bob\r\n"), "{out}");
        assert!(channels.is_empty());
    }
}
