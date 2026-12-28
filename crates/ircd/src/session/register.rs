//! Registration / welcome numerics (H-14).

use std::sync::Arc;

use anyhow::Result;
use ircd_core::numeric;
use tokio::io::AsyncWriteExt;
use tokio::sync::Mutex;
use tracing::info;

use crate::config::Config;
use crate::org::{self, NickClaim, RegCheck};
use crate::state::{ClientId, Shared};
use crate::VERSION;

/// Max CHATHISTORY limit advertised in 005 when history is enabled (matches `latest` clamp).
pub const CHATHISTORY_ISUPPORT_MAX: usize = 200;

/// What the session loop does after a registration attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RegStep {
    Continue,
    /// `ERROR` was sent; close the connection.
    Close,
}

/// Inputs of one registration attempt (NICK, USER, or CAP END).
pub(crate) struct RegInput<'a> {
    pub cfg: &'a Config,
    pub shared: &'a Arc<Mutex<Shared>>,
    pub conn_id: ClientId,
    pub user: Option<&'a str>,
    pub realname: Option<&'a str>,
    pub cap_negotiating: bool,
    pub account: Option<&'a str>,
    pub has_history: bool,
}

/// Complete registration when NICK, USER, and CAP are done.
///
/// Org mode (`[org] enabled`) gates it first: no SASL login → `ERROR` and
/// close; nick not the account name → `432` and the nick is cleared; nick held
/// by another account → `433`. A connection of the same account holding the
/// nick is replaced ([`org::claim_nick`]). Org off: plain [`try_register`].
pub(crate) async fn register_step<W>(
    writer: &mut W,
    input: &RegInput<'_>,
    registered: &mut bool,
    nick: &mut Option<String>,
) -> Result<RegStep>
where
    W: AsyncWriteExt + Unpin,
{
    let cfg = input.cfg;
    let server_name = cfg.server.name.as_str();
    let ready = !*registered && !input.cap_negotiating && input.user.is_some();
    if cfg.org.enabled && ready {
        if let Some(n) = nick.clone() {
            match org::registration_check(input.account, &n) {
                RegCheck::Ready => {}
                RegCheck::NeedSasl => {
                    writer
                        .write_all(
                            format!(
                                "ERROR :Closing Link: {n} (SASL authentication required: \
                                 CAP REQ sasl, then AUTHENTICATE PLAIN before CAP END)\r\n"
                            )
                            .as_bytes(),
                        )
                        .await?;
                    return Ok(RegStep::Close);
                }
                RegCheck::NickMismatch(acct) => {
                    let reason = org::nick_mismatch_reason(&acct);
                    writer
                        .write_all(
                            numeric(server_name, 432, &n, &[n.as_str(), reason.as_str()])
                                .as_bytes(),
                        )
                        .await?;
                    *nick = None;
                    return Ok(RegStep::Continue);
                }
            }
            let account = input.account.unwrap_or_default();
            let claim = {
                let mut g = input.shared.lock().await;
                org::claim_nick(&mut g, input.conn_id, &n, account)
            };
            if claim == NickClaim::Taken {
                writer
                    .write_all(
                        numeric(
                            server_name,
                            433,
                            "*",
                            &[n.as_str(), "Nickname is already in use"],
                        )
                        .as_bytes(),
                    )
                    .await?;
                *nick = None;
                return Ok(RegStep::Continue);
            }
            if let NickClaim::Claimed { evicted: Some(old) } = claim {
                info!(account = %account, old_conn = old, "org: replaced older connection");
            }
        }
    }
    try_register(
        writer,
        server_name,
        &cfg.server.motd,
        registered,
        nick.as_deref(),
        input.user,
        input.realname,
        input.cap_negotiating,
        cfg.server.max_nick_length,
        cfg.server.max_channel_length,
        input.has_history.then_some(CHATHISTORY_ISUPPORT_MAX),
        cfg.org.enabled,
    )
    .await?;
    Ok(RegStep::Continue)
}

pub(crate) async fn try_register<W>(
    writer: &mut W,
    server_name: &str,
    motd: &str,
    registered: &mut bool,
    nick: Option<&str>,
    user: Option<&str>,
    _realname: Option<&str>,
    cap_negotiating: bool,
    nick_len: usize,
    chan_len: usize,
    // When Some(max), advertise CHATHISTORY=<max> + MSGREFTYPES (F3).
    chathistory_max: Option<usize>,
    // `[org] enabled`: advertise org-only channel modes (`+A`) in CHANMODES.
    org_modes: bool,
) -> Result<()>
where
    W: AsyncWriteExt + Unpin,
{
    if *registered {
        return Ok(());
    }
    if cap_negotiating {
        return Ok(());
    }
    let (Some(nick), Some(_user)) = (nick, user) else {
        return Ok(());
    };
    *registered = true;
    writer
        .write_all(
            numeric(
                server_name,
                1,
                nick,
                &[&format!("Welcome to the DSC Internet Relay Network {nick}")],
            )
            .as_bytes(),
        )
        .await?;
    writer
        .write_all(
            numeric(
                server_name,
                2,
                nick,
                &[&format!(
                    "Your host is {server_name}, running version dsc-ircd-{VERSION}"
                )],
            )
            .as_bytes(),
        )
        .await?;
    writer
        .write_all(
            numeric(
                server_name,
                3,
                nick,
                &["This server was created for the Mark × Cody IRC rebuild"],
            )
            .as_bytes(),
        )
        .await?;
    writer
        .write_all(
            numeric(
                server_name,
                4,
                nick,
                &[server_name, &format!("dsc-ircd-{VERSION}"), "i", "nt"],
            )
            .as_bytes(),
        )
        .await?;
    let mut tokens =
        crate::cmd_precheck::isupport_tokens_for(nick_len as u32, chan_len as u32, org_modes);
    if let Some(max) = chathistory_max {
        tokens.extend(crate::cmd_precheck::isupport_history_tokens(max));
    }
    let isupport = format!("{} :are supported by this server", tokens.join(" "));
    writer
        .write_all(numeric(server_name, 5, nick, &[isupport.as_str()]).as_bytes())
        .await?;
    let motd_start = format!("- {server_name} Message of the day -");
    writer
        .write_all(numeric(server_name, 375, nick, &[motd_start.as_str()]).as_bytes())
        .await?;
    for line in motd.lines() {
        let body = format!("- {line}");
        writer
            .write_all(numeric(server_name, 372, nick, &[body.as_str()]).as_bytes())
            .await?;
    }
    writer
        .write_all(numeric(server_name, 376, nick, &["End of /MOTD command"]).as_bytes())
        .await?;
    info!(%nick, "client registered");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncBufReadExt, BufReader};

    #[tokio::test]
    async fn welcome_numerics_with_history_tokens() {
        let (c, s) = tokio::io::duplex(8192);
        let mut w = s;
        let mut registered = false;
        try_register(
            &mut w,
            "srv",
            "line1\nline2",
            &mut registered,
            Some("nick"),
            Some("user"),
            Some("Real"),
            false,
            16,
            50,
            Some(200),
            false,
        )
        .await
        .unwrap();
        drop(w);
        assert!(registered);
        let mut body = String::new();
        let mut r = BufReader::new(c);
        let mut line = String::new();
        while r.read_line(&mut line).await.unwrap() > 0 {
            body.push_str(&line);
            line.clear();
        }
        assert!(body.contains("001"));
        assert!(body.contains("005"));
        assert!(body.contains("CHATHISTORY"));
        assert!(body.contains("376"));
    }

    #[tokio::test]
    async fn try_register_early_returns() {
        let (c, s) = tokio::io::duplex(1024);
        let mut w = s;
        let mut registered = true;
        try_register(
            &mut w,
            "srv",
            "m",
            &mut registered,
            Some("n"),
            Some("u"),
            None,
            false,
            16,
            50,
            None,
            false,
        )
        .await
        .unwrap();
        let mut registered = false;
        try_register(
            &mut w,
            "srv",
            "m",
            &mut registered,
            Some("n"),
            Some("u"),
            None,
            true, // cap negotiating
            16,
            50,
            None,
            false,
        )
        .await
        .unwrap();
        assert!(!registered);
        try_register(
            &mut w,
            "srv",
            "m",
            &mut registered,
            None,
            Some("u"),
            None,
            false,
            16,
            50,
            None,
            false,
        )
        .await
        .unwrap();
        assert!(!registered);
        drop(w);
        drop(c);
    }
}
