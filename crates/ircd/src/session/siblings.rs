//! Org mode: several live connections of one account (docs/protocol.md § Org
//! mode, "Several connections per account"). Helpers shared by registration
//! (a new connection joins the account's channels) and `JOIN` (the account's
//! other connections follow it into a channel).

use ircd_core::numeric;

use crate::state::NamesThin;

/// What one connection is sent when it is put in `chan` on behalf of its
/// account: `JOIN`, `332` / `331`, `353` (split to `max_line_bytes`), `366`.
/// Same lines, in the same order, as a client's own `JOIN` reply.
pub(super) fn join_burst(
    server_name: &str,
    nick: &str,
    prefix: &str,
    chan: &str,
    topic: Option<&str>,
    names: NamesThin,
    max_line_bytes: usize,
) -> Vec<String> {
    let mut out = vec![format!(":{prefix} JOIN :{chan}\r\n")];
    out.push(match topic {
        Some(t) => numeric(server_name, 332, nick, &[chan, t]),
        None => numeric(server_name, 331, nick, &[chan, "No topic is set"]),
    });
    let snap = names.into_names_snapshot();
    let overhead = server_name.len() + nick.len() + chan.len() + 24;
    let max_payload = max_line_bytes.saturating_sub(overhead).max(16);
    for chunk in snap.split_for_wire(max_payload) {
        out.push(numeric(
            server_name,
            353,
            nick,
            &["=", chan, chunk.as_str()],
        ));
    }
    out.push(numeric(
        server_name,
        366,
        nick,
        &[chan, "End of /NAMES list"],
    ));
    out
}

/// Org mode outbox: a `JOIN` or `PART` whose source is this connection's own
/// nick came from another connection of the account. Returns the channel to
/// add (`Some((chan, true))`) to or drop (`Some((chan, false))`) from the
/// session's channel set.
pub(super) fn own_membership_change(line: &str, my_nick: &str) -> Option<(String, bool)> {
    let raw = ircd_core::RawLine::parse(line.trim_end_matches(['\r', '\n']))?;
    let prefix = raw.prefix.as_deref()?;
    let source = prefix.split('!').next().unwrap_or(prefix);
    if !source.eq_ignore_ascii_case(my_nick) {
        return None;
    }
    let chan = raw.params.first()?.clone();
    if raw.command_eq("JOIN") {
        Some((chan, true))
    } else if raw.command_eq("PART") {
        Some((chan, false))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use crate::state::Shared;
    use std::sync::Arc;

    #[test]
    fn burst_matches_a_join_reply() {
        let mut s = Shared::new(Arc::new(Config::default()), None);
        s.set_nick(1, "alice".into());
        s.set_nick(2, "bob".into());
        let ch = s.channel_or_default("#lab".into());
        ch.members.extend([1, 2]);
        ch.ops.insert(1);
        let names = s.names_thin("#lab").unwrap();
        let out = join_burst(
            "srv",
            "alice",
            "alice!a@dsc.local",
            "#lab",
            Some("plans"),
            names.clone(),
            512,
        );
        assert_eq!(out[0], ":alice!a@dsc.local JOIN :#lab\r\n");
        assert_eq!(out[1], ":srv 332 alice #lab :plans\r\n");
        assert_eq!(out[2], ":srv 353 alice = #lab :@alice bob\r\n");
        assert_eq!(out[3], ":srv 366 alice #lab :End of /NAMES list\r\n");
        assert_eq!(out.len(), 4);

        let out = join_burst("srv", "alice", "p", "#lab", None, names, 512);
        assert_eq!(out[1], ":srv 331 alice #lab :No topic is set\r\n");
    }

    #[test]
    fn own_membership_change_only_for_own_nick() {
        let j = "@time=x :Alice!a@dsc.local JOIN :#lab\r\n";
        assert_eq!(
            own_membership_change(j, "alice"),
            Some(("#lab".into(), true))
        );
        let p = ":alice!a@dsc.local PART #lab :bye\r\n";
        assert_eq!(
            own_membership_change(p, "alice"),
            Some(("#lab".into(), false))
        );
        assert_eq!(own_membership_change(j, "bob"), None);
        let m = ":alice!a@dsc.local PRIVMSG #lab :hi\r\n";
        assert_eq!(own_membership_change(m, "alice"), None);
        assert_eq!(own_membership_change("PING :x\r\n", "alice"), None);
        assert_eq!(own_membership_change(":alice JOIN\r\n", "alice"), None);
    }
}
