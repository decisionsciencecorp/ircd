//! Per-connection IRC session.

use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Result;
use ircd_core::tags::{adapt_bus_line, prepend_tag, validate_tag_block};
use ircd_core::{
    ascii_casefold, field_has_control, numeric, server_notice, valid_channel_name, Command, Nick,
    RawLine,
};
use tokio::io::{AsyncWriteExt, BufReader};
use tokio::sync::Mutex;
use tracing::info;

use crate::cmd_precheck;
use crate::state::{ClientId, Shared};
use crate::VERSION;

mod cap;
mod chathistory;
mod io;
mod message;
mod multiline;
mod register;
mod rename;
mod siblings;

use cap::{advertised_caps, handle_authenticate, handle_cap, has_cap, SaslState};
use io::{read_line_outcome, session_deadline_at, sleep_until_deadline, IoEvent, LineOutcome};
use message::{
    channel_echo_ids, dm_fanout_ids, log_accepted, log_archive, log_join, log_joins_on_auth,
    log_membership, log_op, log_rename, relay_client_tags, Accepted,
};
use multiline::{Batches, Step};
use register::{register_step, RegInput, RegStep};

pub async fn handle_client<R, W>(
    reader: R,
    mut writer: W,
    peer: SocketAddr,
    shared: Arc<Mutex<Shared>>,
    secure: bool,
    pre_admitted: bool,
) -> Result<()>
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    let (conn_id, cfg) = {
        let mut g = shared.lock().await;
        if !pre_admitted {
            if let Err(reason) = g.try_admit(peer) {
                drop(g);
                let _ = writer
                    .write_all(format!("ERROR :Closing Link: [{peer}] ({reason})\r\n").as_bytes())
                    .await;
                info!(%peer, %reason, "connection rejected");
                return Ok(());
            }
        }
        (g.alloc_conn_id(), g.config())
    };
    // Admission counters + nick/channel membership cleanup on *all* exits (H-03).
    let _conn_guard = ConnRelease {
        shared: Arc::clone(&shared),
        peer,
        conn_id,
    };
    let (out_tx, mut out_rx) =
        tokio::sync::mpsc::channel::<std::sync::Arc<str>>(crate::state::OUTBOX_CAP);
    {
        let mut g = shared.lock().await;
        g.register_outbox(conn_id, out_tx);
    }
    let server_name = cfg.server.name.as_str();
    let flood_limit = cfg.limits.flood_lines_per_window;
    let flood_window = Duration::from_secs(cfg.limits.flood_window_secs.max(1));
    let mut flood_count = 0u32;
    let mut flood_window_start = Instant::now();
    let session_start = Instant::now();
    let mut last_activity = Instant::now();
    let reg_deadline = crate::admission::registration_deadline(&cfg);
    let idle_deadline = crate::admission::idle_deadline(&cfg);

    // Buffered line I/O (C9 / Q-01): BufReader + read_until — no 50ms read_u8 tick.
    // Outbound via per-id outbox (H-07/H-08). Deadlines use exact sleep, not polling.

    writer
        .write_all(
            server_notice(
                server_name,
                &format!("*** dsc-ircd {VERSION} — Unreal-inspired clean-room Rust IRCd"),
            )
            .as_bytes(),
        )
        .await?;
    writer
        .write_all(server_notice(server_name, "*** Looking up your hostname...").as_bytes())
        .await?;
    writer
        .write_all(
            server_notice(
                server_name,
                &format!("*** Connected as peer {peer}; hostname checks deferred in v0"),
            )
            .as_bytes(),
        )
        .await?;

    let mut nick: Option<String> = None;
    let mut user: Option<String> = None;
    let mut realname: Option<String> = None;
    let mut registered = false;
    let mut is_oper = false;
    let mut cap_negotiating = false;
    let mut enabled_caps: HashSet<String> = HashSet::from(["cap-notify".to_string()]);
    let max_line = cfg.limits.max_line_bytes.max(64);
    let mut reader = BufReader::with_capacity(max_line.clamp(256, 8192), reader);
    let mut line_buf: Vec<u8> = Vec::with_capacity(256);
    let mut channels: HashSet<String> = HashSet::new();
    let mut quit_reason: Option<String> = None;
    let mut quit_announced = false;
    let mut account: Option<String> = None;
    let mut sasl_state = SaslState::Idle;
    let mut pass_ok = cfg.server.password.is_empty();
    let has_accounts = !cfg.accounts.is_empty();
    // Ads follow a live store, not cfg.history.enabled alone (open-fail → no ads).
    // Event log (docs/EVENT-LOG.md) is fixed at startup; `None` = log off.
    let (has_history, event_log, rename_seq) = {
        let g = shared.lock().await;
        (
            g.history_store().is_some(),
            g.event_log(),
            g.rename_counter(),
        )
    };
    // Org mode: renames seen so far; a change resyncs `channels` below.
    let mut seen_renames = rename_seq.load(Ordering::Relaxed);
    // `[org] enabled` (crate::org). Off: every org hook below is a no-op.
    let org_on = cfg.org.enabled;
    let cap_list = advertised_caps(has_accounts, has_history, org_on);
    // Org mode: the open IRCv3 `draft/multiline` client batch, if any.
    let mut batches = Batches::default();

    // Event-driven select! between member outbox and buffered reads (H-07/H-08 / C9).
    // Coverage must not dictate production scheduling — prefer outbox (biased).
    // fill_buf/consume is cancel-safe: partial bytes stay in line_buf when outbox wins.
    'session: loop {
        let raw = loop {
            let deadline_at = session_deadline_at(
                registered,
                session_start,
                last_activity,
                reg_deadline,
                idle_deadline,
            );

            let event = tokio::select! {
                biased;
                maybe = out_rx.recv() => IoEvent::Outbox(maybe),
                outcome = read_line_outcome(&mut reader, &mut line_buf, max_line) => {
                    IoEvent::Read(outcome)
                }
                _ = sleep_until_deadline(deadline_at) => IoEvent::Deadline,
            };

            match event {
                IoEvent::Outbox(None) => return Ok(()),
                IoEvent::Outbox(Some(raw_line)) => {
                    // One outbox entry is one whole multiline batch: render it
                    // for this client's caps and write it in one piece.
                    if org_on && multiline::is_payload(raw_line.as_ref()) {
                        let out = multiline::adapt(raw_line.as_ref(), &enabled_caps, None);
                        writer.write_all(out.as_bytes()).await?;
                        continue;
                    }
                    // Org mode: a channel rename, rendered for this client's
                    // caps (`RENAME`, or the PART / JOIN fallback).
                    if org_on {
                        if let Some(r) = rename::parse_bus(raw_line.as_ref()) {
                            let me = rename::Recipient {
                                server_name,
                                nick: nick.as_deref().unwrap_or("*"),
                                user: user.as_deref().unwrap_or("user"),
                                max_line_bytes: cfg.limits.max_line_bytes,
                            };
                            rename::deliver(
                                &mut writer,
                                raw_line.as_ref(),
                                &r,
                                &enabled_caps,
                                &shared,
                                &me,
                                &mut channels,
                            )
                            .await?;
                            continue;
                        }
                    }
                    let line = adapt_bus_line(raw_line.as_ref(), &enabled_caps);
                    writer.write_all(line.as_bytes()).await?;
                    if line.starts_with("ERROR ") {
                        break 'session;
                    }
                    if let Some(n) = nick.as_deref() {
                        // Org mode: another connection of this account joined
                        // or parted; this one followed (session/siblings.rs).
                        if org_on {
                            match siblings::own_membership_change(&line, n) {
                                Some((chan, true)) => {
                                    channels.insert(chan);
                                }
                                Some((chan, false)) => {
                                    channels.remove(&chan);
                                }
                                None => {}
                            }
                        }
                        if let Some(raw) =
                            ircd_core::RawLine::parse(line.trim_end_matches(['\r', '\n']))
                        {
                            if raw.command_eq("KILL")
                                && raw.params.first().map(|t| t.as_str()) == Some(n)
                            {
                                break 'session;
                            }
                            if raw.command_eq("KICK")
                                && raw.params.get(1).is_some_and(|t| t.eq_ignore_ascii_case(n))
                            {
                                if let Some(chan) = raw.params.first() {
                                    channels.remove(chan);
                                }
                            }
                        }
                    }
                    continue;
                }
                IoEvent::Read(Ok(LineOutcome::Eof)) => break 'session,
                IoEvent::Read(Ok(LineOutcome::Oversized)) => {
                    let _ = writer
                        .write_all(
                            format!("ERROR :Closing Link: [{peer}] (Input line too long)\r\n")
                                .as_bytes(),
                        )
                        .await;
                    let _ = writer.flush().await;
                    info!(%peer, max_line, "oversized IRC line; closing");
                    break 'session;
                }
                IoEvent::Read(Ok(LineOutcome::Complete)) => {
                    let raw = String::from_utf8_lossy(&line_buf).into_owned();
                    line_buf.clear();
                    break raw;
                }
                IoEvent::Read(Err(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                    break 'session;
                }
                IoEvent::Read(Err(e)) => return Err(e.into()),
                IoEvent::Deadline => {
                    if !registered {
                        if reg_deadline.is_some() {
                            let _ = writer
                                .write_all(b"ERROR :Closing Link: Registration timeout\r\n")
                                .await;
                            break 'session;
                        }
                    } else if idle_deadline.is_some() {
                        let _ = writer
                            .write_all(b"ERROR :Closing Link: Idle timeout\r\n")
                            .await;
                        break 'session;
                    }
                    continue;
                }
            }
        };

        let parsed = RawLine::parse(&raw);
        // Org mode: the lines and close of an open multiline batch ride on the
        // charge of its opening `BATCH` (one batch = one line).
        let batch_line = org_on && parsed.as_ref().is_some_and(|m| batches.is_free(m));
        // Simple recv flood guard (line count per window).
        if !batch_line {
            if flood_window_start.elapsed() >= flood_window {
                flood_window_start = Instant::now();
                flood_count = 0;
            }
            flood_count = flood_count.saturating_add(1);
            if flood_count > flood_limit {
                let _ = writer
                    .write_all(
                        format!("ERROR :Closing Link: [{peer}] (Excess Flood)\r\n").as_bytes(),
                    )
                    .await;
                info!(%peer, "excess flood; closing");
                break;
            }
        }
        last_activity = Instant::now();
        let Some(msg) = parsed else {
            continue;
        };
        if validate_tag_block(msg.tags.as_deref()).is_some() {
            writer
                .write_all(
                    numeric(
                        server_name,
                        417,
                        nick.as_deref().unwrap_or("*"),
                        &["Input line too long"],
                    )
                    .as_bytes(),
                )
                .await?;
            if let Some(fail) = batches.poison(&msg) {
                writer.write_all(fail.line(server_name).as_bytes()).await?;
            }
            continue;
        }
        // Org mode: collect `draft/multiline` batches (session/multiline.rs).
        // A finished batch continues below as one PRIVMSG / NOTICE whose text
        // is the combined value; `ml_ready` keeps its component lines.
        let (msg, ml_ready) = if org_on && registered {
            match batches.intercept(msg, &enabled_caps) {
                Step::Pass(msg) => (msg, None),
                Step::Consumed => continue,
                Step::Fail(fail) => {
                    writer.write_all(fail.line(server_name).as_bytes()).await?;
                    continue;
                }
                Step::Ready(ready) => (ready.to_msg(), Some(ready)),
            }
        } else {
            (msg, None)
        };
        let ml = ml_ready.as_ref();
        // Org mode: a channel was renamed since the last line. The `RENAME`
        // outbox entry normally updated `channels` already; resync from the
        // shared state in case a full outbox dropped it.
        if org_on && registered {
            let seq = rename_seq.load(Ordering::Relaxed);
            if seq != seen_renames {
                seen_renames = seq;
                channels = shared
                    .lock()
                    .await
                    .channels_containing(conn_id)
                    .into_iter()
                    .collect();
            }
        }
        let cmd = Command::from_raw(&msg);
        let _lane = cmd.lane();

        match &cmd {
            Command::Cap { .. } => {
                handle_cap(
                    &mut writer,
                    server_name,
                    &msg,
                    nick.as_deref(),
                    &mut cap_negotiating,
                    &mut enabled_caps,
                    &cap_list,
                    &shared,
                    conn_id,
                )
                .await?;
                if msg
                    .params
                    .first()
                    .map(|s| s.eq_ignore_ascii_case("END"))
                    .unwrap_or(false)
                    && pass_ok
                {
                    let input = RegInput {
                        cfg: &cfg,
                        shared: &shared,
                        conn_id,
                        user: user.as_deref(),
                        realname: realname.as_deref(),
                        cap_negotiating,
                        account: account.as_deref(),
                        has_history,
                    };
                    let step = register_step(
                        &mut writer,
                        &input,
                        &mut registered,
                        &mut nick,
                        &mut channels,
                    )
                    .await?;
                    if step == RegStep::Close {
                        break 'session;
                    }
                }
                continue;
            }

            Command::Authenticate { .. } => {
                if !secure && cfg.security.tls_required_for_auth() {
                    writer
                        .write_all(
                            numeric(
                                server_name,
                                904,
                                nick.as_deref().unwrap_or("*"),
                                &["TLS required for authentication"],
                            )
                            .as_bytes(),
                        )
                        .await?;
                    continue;
                }
                let was_authenticated = account.is_some();
                handle_authenticate(
                    &mut writer,
                    server_name,
                    &msg,
                    nick.as_deref(),
                    user.as_deref(),
                    &cfg.accounts,
                    cfg.org.session_key(),
                    &enabled_caps,
                    &mut sasl_state,
                    &mut account,
                    &shared,
                    conn_id,
                )
                .await?;
                if !was_authenticated && account.is_some() && event_log.is_some() {
                    let chans = shared.lock().await.channels_containing(conn_id);
                    let prefix = format!(
                        "{}!{}@dsc.local",
                        nick.as_deref().unwrap_or("*"),
                        user.as_deref().unwrap_or("user")
                    );
                    log_joins_on_auth(event_log.as_deref(), &prefix, account.as_deref(), chans);
                }
                continue;
            }

            Command::Pass { password } => {
                if registered {
                    writer
                        .write_all(
                            numeric(
                                server_name,
                                462,
                                nick.as_deref().unwrap_or("*"),
                                &["You may not reregister"],
                            )
                            .as_bytes(),
                        )
                        .await?;
                    continue;
                }
                if cfg.server.password.is_empty() {
                    pass_ok = true;
                    continue;
                }
                let Some(p) = password else {
                    writer
                        .write_all(
                            numeric(
                                server_name,
                                461,
                                nick.as_deref().unwrap_or("*"),
                                &["PASS", "Not enough parameters"],
                            )
                            .as_bytes(),
                        )
                        .await?;
                    continue;
                };
                if *p == cfg.server.password {
                    pass_ok = true;
                } else {
                    pass_ok = false;
                    writer
                        .write_all(
                            numeric(
                                server_name,
                                464,
                                nick.as_deref().unwrap_or("*"),
                                &["Password incorrect"],
                            )
                            .as_bytes(),
                        )
                        .await?;
                }
                continue;
            }

            Command::Nick { .. } => {
                let Some(desired_raw) = msg.params.first().cloned() else {
                    writer
                        .write_all(
                            numeric(
                                server_name,
                                431,
                                nick.as_deref().unwrap_or("*"),
                                &["No nickname given"],
                            )
                            .as_bytes(),
                        )
                        .await?;
                    continue;
                };
                let Ok(parsed) = Nick::parse(&desired_raw, cfg.server.max_nick_length) else {
                    writer
                        .write_all(
                            numeric(
                                server_name,
                                432,
                                nick.as_deref().unwrap_or("*"),
                                &["Erroneous Nickname"],
                            )
                            .as_bytes(),
                        )
                        .await?;
                    continue;
                };
                let desired = parsed.as_str().to_string();
                let desired_key = parsed.key().as_str().to_string();
                if org_on {
                    // Org mode: the nick is the account name. Before SASL the
                    // nick is only remembered; register_step checks and binds it.
                    if let Some(reason) = crate::org::nick_refusal(account.as_deref(), &desired) {
                        writer
                            .write_all(
                                numeric(
                                    server_name,
                                    432,
                                    nick.as_deref().unwrap_or("*"),
                                    &[desired.as_str(), reason.as_str()],
                                )
                                .as_bytes(),
                            )
                            .await?;
                        continue;
                    }
                    if !registered {
                        nick = Some(desired);
                        if pass_ok {
                            let input = RegInput {
                                cfg: &cfg,
                                shared: &shared,
                                conn_id,
                                user: user.as_deref(),
                                realname: realname.as_deref(),
                                cap_negotiating,
                                account: account.as_deref(),
                                has_history,
                            };
                            let step = register_step(
                                &mut writer,
                                &input,
                                &mut registered,
                                &mut nick,
                                &mut channels,
                            )
                            .await?;
                            if step == RegStep::Close {
                                break 'session;
                            }
                        }
                        continue;
                    }
                }
                let old_nick = nick.clone();
                let nick_taken = {
                    let mut g = shared.lock().await;
                    // Org mode: the account's other connections share the nick.
                    let taken = g.nick_ids(&desired_key).into_iter().any(|other| {
                        other != conn_id && !(org_on && g.same_account(other, conn_id))
                    });
                    if !taken {
                        g.replace_nick(conn_id, old_nick.as_deref(), desired.clone());
                    }
                    taken
                };
                if nick_taken {
                    writer
                        .write_all(
                            numeric(
                                server_name,
                                433,
                                nick.as_deref().unwrap_or("*"),
                                &[desired.as_str(), "Nickname is already in use"],
                            )
                            .as_bytes(),
                        )
                        .await?;
                    continue;
                }
                nick = Some(desired.clone());
                if let Some(old) = old_nick {
                    if registered && old != desired {
                        let user_s = user.as_deref().unwrap_or("user");
                        let line = format!(":{old}!{user_s}@dsc.local NICK :{desired}\r\n");
                        writer.write_all(line.as_bytes()).await?;
                        let payload: std::sync::Arc<str> = std::sync::Arc::from(line.as_str());
                        let g = shared.lock().await;
                        for chan in &channels {
                            let ids = g.channel_member_ids(chan, conn_id);
                            let senders = g.clone_outboxes_for(&ids);
                            for tx in senders {
                                let _ = tx.try_send(std::sync::Arc::clone(&payload));
                            }
                        }
                    }
                }
                if pass_ok {
                    let input = RegInput {
                        cfg: &cfg,
                        shared: &shared,
                        conn_id,
                        user: user.as_deref(),
                        realname: realname.as_deref(),
                        cap_negotiating,
                        account: account.as_deref(),
                        has_history,
                    };
                    let step = register_step(
                        &mut writer,
                        &input,
                        &mut registered,
                        &mut nick,
                        &mut channels,
                    )
                    .await?;
                    if step == RegStep::Close {
                        break 'session;
                    }
                }
                continue;
            }

            Command::User { .. } => {
                let Some(u) = msg.params.first().cloned() else {
                    continue;
                };
                if u.is_empty() || field_has_control(&u) || u.contains(' ') {
                    writer
                        .write_all(
                            numeric(
                                server_name,
                                461,
                                nick.as_deref().unwrap_or("*"),
                                &["USER", "Invalid username"],
                            )
                            .as_bytes(),
                        )
                        .await?;
                    continue;
                }
                let rn = msg
                    .params
                    .get(3)
                    .cloned()
                    .or_else(|| msg.params.last().cloned());
                if let Some(ref r) = rn {
                    if field_has_control(r) {
                        writer
                            .write_all(
                                numeric(
                                    server_name,
                                    461,
                                    nick.as_deref().unwrap_or("*"),
                                    &["USER", "Invalid realname"],
                                )
                                .as_bytes(),
                            )
                            .await?;
                        continue;
                    }
                }
                user = Some(u.clone());
                realname = rn;
                {
                    let mut g = shared.lock().await;
                    g.set_username(conn_id, u);
                }
                if !pass_ok {
                    writer
                        .write_all(
                            numeric(
                                server_name,
                                464,
                                nick.as_deref().unwrap_or("*"),
                                &["Password incorrect"],
                            )
                            .as_bytes(),
                        )
                        .await?;
                    continue;
                }
                let input = RegInput {
                    cfg: &cfg,
                    shared: &shared,
                    conn_id,
                    user: user.as_deref(),
                    realname: realname.as_deref(),
                    cap_negotiating,
                    account: account.as_deref(),
                    has_history,
                };
                let step = register_step(
                    &mut writer,
                    &input,
                    &mut registered,
                    &mut nick,
                    &mut channels,
                )
                .await?;
                if step == RegStep::Close {
                    break 'session;
                }
                continue;
            }

            Command::Ping { token } => {
                match token {
                    Some(t) => {
                        writer
                            .write_all(
                                format!(":{server_name} PONG {server_name} :{t}\r\n").as_bytes(),
                            )
                            .await?;
                    }
                    None => {
                        // Modern / irctest: bare PING → ERR_NOORIGIN (or 461).
                        writer
                            .write_all(
                                numeric(
                                    server_name,
                                    409,
                                    nick.as_deref().unwrap_or("*"),
                                    &["No origin specified"],
                                )
                                .as_bytes(),
                            )
                            .await?;
                    }
                }
                continue;
            }

            Command::Quit { reason } => {
                quit_reason = reason.clone().filter(|r| !r.is_empty());
                // Announce to channels + ERROR before close so irctest can sync-PING.
                if let Some(n) = nick.as_deref() {
                    let user_s = user.as_deref().unwrap_or("user");
                    let why = quit_reason.as_deref().unwrap_or("Client Quit");
                    let quitter = format!("{n}!{user_s}@dsc.local");
                    let mut g = shared.lock().await;
                    announce_departure(&mut g, conn_id, &channels, &quitter, why, org_on);
                }
                channels.clear();
                let why = quit_reason.as_deref().unwrap_or("Client Quit");
                let n = nick.as_deref().unwrap_or("*");
                writer
                    .write_all(format!("ERROR :Closing Link: {n} (Quit: {why})\r\n").as_bytes())
                    .await?;
                writer.flush().await?;
                quit_announced = true;
                break;
            }
            _ => {
                // post-registration commands
                if let Some(code) = cmd_precheck::require_registered(registered) {
                    writer
                        .write_all(
                            numeric(
                                server_name,
                                code,
                                nick.as_deref().unwrap_or("*"),
                                &["You have not registered"],
                            )
                            .as_bytes(),
                        )
                        .await?;
                    continue;
                }

                let nick_s = nick.as_deref().unwrap_or("*");
                let user_s = user.as_deref().unwrap_or("user");
                let host = "dsc.local";
                let prefix = format!("{nick_s}!{user_s}@{host}");
                // IRCv3 echo-message: the sender gets a copy of what it sent.
                let echo_on = has_cap(&enabled_caps, "echo-message");

                match &cmd {
                    Command::Admin => {
                        writer
                            .write_all(
                                numeric(
                                    server_name,
                                    256,
                                    nick_s,
                                    &[&format!("Administrative info about {server_name}")],
                                )
                                .as_bytes(),
                            )
                            .await?;
                        let admin = if cfg.server.admin_name.is_empty() {
                            "DSC Admin"
                        } else {
                            cfg.server.admin_name.as_str()
                        };
                        let email = if cfg.server.admin_email.is_empty() {
                            "unset@localhost"
                        } else {
                            cfg.server.admin_email.as_str()
                        };
                        writer
                            .write_all(numeric(server_name, 257, nick_s, &[admin]).as_bytes())
                            .await?;
                        writer
                            .write_all(
                                numeric(server_name, 258, nick_s, &["Decision Science Corp"])
                                    .as_bytes(),
                            )
                            .await?;
                        writer
                            .write_all(numeric(server_name, 259, nick_s, &[email]).as_bytes())
                            .await?;
                        continue;
                    }

                    Command::Oper { .. } => {
                        if !secure && cfg.security.tls_required_for_auth() {
                            writer
                                .write_all(
                                    numeric(
                                        server_name,
                                        464,
                                        nick_s,
                                        &["TLS required for authentication"],
                                    )
                                    .as_bytes(),
                                )
                                .await?;
                            continue;
                        }
                        let (Some(name), Some(pass)) = (msg.params.first(), msg.params.get(1))
                        else {
                            writer
                                .write_all(
                                    numeric(
                                        server_name,
                                        461,
                                        nick_s,
                                        &["OPER", "Not enough parameters"],
                                    )
                                    .as_bytes(),
                                )
                                .await?;
                            continue;
                        };
                        let oper = &cfg.oper;
                        if !oper.enabled || oper.name.is_empty() {
                            writer
                                .write_all(
                                    numeric(
                                        server_name,
                                        491,
                                        nick_s,
                                        &["No O-lines for your host"],
                                    )
                                    .as_bytes(),
                                )
                                .await?;
                            continue;
                        }
                        if name == &oper.name && pass == &oper.password {
                            is_oper = true;
                            shared.lock().await.set_oper(conn_id, true);
                            writer
                                .write_all(
                                    numeric(
                                        server_name,
                                        381,
                                        nick_s,
                                        &["You are now an IRC operator"],
                                    )
                                    .as_bytes(),
                                )
                                .await?;
                            info!(%nick_s, "client obtained OPER");
                        } else {
                            writer
                                .write_all(
                                    numeric(server_name, 464, nick_s, &["Password incorrect"])
                                        .as_bytes(),
                                )
                                .await?;
                        }
                        continue;
                    }

                    Command::Join { .. } => {
                        let Some(chan_list) = msg.params.first() else {
                            continue;
                        };
                        for chan in chan_list.split(',') {
                            let chan = chan.trim();
                            if !valid_channel_name(chan, cfg.server.max_channel_length) {
                                writer
                                    .write_all(
                                        numeric(
                                            server_name,
                                            403,
                                            nick_s,
                                            &[chan, "No such channel"],
                                        )
                                        .as_bytes(),
                                    )
                                    .await?;
                                continue;
                            }
                            // Org mode: a reserved old name of a renamed channel
                            // never creates a channel (docs/protocol.md § Channel rename).
                            let redirected: String;
                            let chan = if org_on {
                                let viewer = crate::org::org_account(org_on, account.as_deref());
                                let redirect = {
                                    let g = shared.lock().await;
                                    crate::org::join_redirect(&g, chan, viewer)
                                };
                                match redirect {
                                    None => chan,
                                    Some(crate::org::JoinRedirect::Hidden) => {
                                        writer
                                            .write_all(
                                                numeric(
                                                    server_name,
                                                    403,
                                                    nick_s,
                                                    &[chan, "No such channel"],
                                                )
                                                .as_bytes(),
                                            )
                                            .await?;
                                        continue;
                                    }
                                    Some(crate::org::JoinRedirect::Renamed(new))
                                        if has_cap(&enabled_caps, rename::CAP) =>
                                    {
                                        writer
                                            .write_all(
                                                rename::fail(
                                                    server_name,
                                                    "JOIN",
                                                    "CHANNEL_RENAMED",
                                                    chan,
                                                    &new,
                                                    rename::RENAMED_TEXT,
                                                )
                                                .as_bytes(),
                                            )
                                            .await?;
                                        continue;
                                    }
                                    Some(crate::org::JoinRedirect::Renamed(new)) => {
                                        // Without the cap: 470, then join the new name.
                                        writer
                                            .write_all(
                                                numeric(
                                                    server_name,
                                                    470,
                                                    nick_s,
                                                    &[chan, new.as_str(), rename::RENAMED_TEXT],
                                                )
                                                .as_bytes(),
                                            )
                                            .await?;
                                        redirected = new;
                                        redirected.as_str()
                                    }
                                }
                            } else {
                                chan
                            };
                            // Client-local channel quota (checked before taking the lock for create).
                            if !channels.contains(chan)
                                && channels.len() >= cfg.limits.max_channels_per_client
                            {
                                writer
                                    .write_all(
                                        numeric(
                                            server_name,
                                            405,
                                            nick_s,
                                            &[chan, "You have joined too many channels"],
                                        )
                                        .as_bytes(),
                                    )
                                    .await?;
                                continue;
                            }
                            let org_acct = crate::org::org_account(org_on, account.as_deref());
                            let mut joined_as_op = false;
                            // Org mode: the account was already in the channel on
                            // another connection; its other connections that
                            // followed this JOIN, and what they are sent.
                            let mut account_present = false;
                            let mut rejoin = false;
                            let mut new_siblings: Vec<ClientId> = Vec::new();
                            let mut sibling_burst: Vec<String> = Vec::new();
                            let join_result = {
                                let mut g = shared.lock().await;
                                // Ensure display nick is indexed before NAMES (first NICK may race).
                                if let Some(ref n) = nick {
                                    g.ensure_nick_indexed(conn_id, n);
                                }
                                let exists = g.has_channel(chan);
                                if !exists && g.channel_count() >= cfg.limits.max_channels {
                                    Err(405)
                                } else if g
                                    .channel(chan)
                                    .map(|c| c.members.contains(&conn_id))
                                    .unwrap_or(false)
                                {
                                    // Already a member. Copy the thin NAMES
                                    // rows under this lock and format them
                                    // after it drops (C10). The reply itself
                                    // is below: org-mode registration may
                                    // already have put this connection in the
                                    // account's channels, and the web client
                                    // and scheduled send JOIN after sign-in.
                                    account_present = true;
                                    rejoin = true;
                                    let topic = g.channel(chan).and_then(|c| c.topic.clone());
                                    match g.names_thin(chan) {
                                        Some(thin) => Ok(Some((thin, topic, None))),
                                        None => Ok(None),
                                    }
                                } else {
                                    let nick_chk = nick.as_deref().unwrap_or("*");
                                    let user_chk = user.as_deref().unwrap_or("user");
                                    let blocked = if let Some(ch) = g.channel(chan) {
                                        if ch.is_banned(nick_chk, user_chk, "dsc.local") {
                                            Some(474)
                                        } else if ch.mode_i
                                            && !ch.invites.contains(&conn_id)
                                            && !is_oper
                                            && !crate::org::admits_invite_only(ch, org_acct)
                                        {
                                            Some(473)
                                        } else {
                                            None
                                        }
                                    } else {
                                        None
                                    };
                                    if let Some(code) = blocked {
                                        Err(code)
                                    } else {
                                        let account_conns = if org_acct.is_some() {
                                            g.nick_siblings(conn_id)
                                        } else {
                                            Vec::new()
                                        };
                                        let (topic, over) = {
                                            let lim = g.config().limits.max_members_per_channel;
                                            let ch = g.channel_or_default(chan.to_string());
                                            if ch.members.len() >= lim {
                                                (None, true)
                                            } else {
                                                let first = ch.members.is_empty();
                                                ch.members.insert(conn_id);
                                                ch.invites.remove(&conn_id);
                                                // Org mode: op follows the operator accounts.
                                                if crate::org::join_grants_op(
                                                    ch, org_acct, !exists, first,
                                                ) {
                                                    joined_as_op = true;
                                                    ch.ops.insert(conn_id);
                                                }
                                                (account_present, new_siblings) =
                                                    crate::org::join_siblings(
                                                        ch,
                                                        &account_conns,
                                                        joined_as_op,
                                                        lim,
                                                    );
                                                (ch.topic.clone(), false)
                                            }
                                        };
                                        if over {
                                            Err(471)
                                        } else {
                                            crate::org::persist(&g, chan);
                                            // Thin copy only — sort/@ format after lock drop (C10).
                                            let thin =
                                                g.names_thin(chan).expect("channel just joined");
                                            // Rare (org, account on several
                                            // connections): format for them here.
                                            if !new_siblings.is_empty() {
                                                sibling_burst = siblings::join_burst(
                                                    server_name,
                                                    nick_s,
                                                    &prefix,
                                                    chan,
                                                    topic.as_deref(),
                                                    thin.clone(),
                                                    cfg.limits.max_line_bytes,
                                                );
                                            }
                                            // Snapshot away-notify recipients under the same lock.
                                            let away_join = g.away_message(conn_id).map(|m| {
                                                let peers = g.away_notify_in_channel(chan, conn_id);
                                                let senders = g.clone_outboxes_for(&peers);
                                                (senders, m.to_string())
                                            });
                                            Ok(Some((thin, topic, away_join)))
                                        }
                                    }
                                }
                            };
                            let (names_thin, topic, away_join) = match join_result {
                                Ok(None) => continue,
                                Ok(Some(triple)) => triple,
                                Err(405) => {
                                    writer
                                        .write_all(
                                            numeric(
                                                server_name,
                                                405,
                                                nick_s,
                                                &[chan, "Too many channels on this server"],
                                            )
                                            .as_bytes(),
                                        )
                                        .await?;
                                    continue;
                                }
                                Err(471) => {
                                    writer
                                        .write_all(
                                            numeric(
                                                server_name,
                                                471,
                                                nick_s,
                                                &[chan, "Cannot join channel (+l)"],
                                            )
                                            .as_bytes(),
                                        )
                                        .await?;
                                    continue;
                                }
                                Err(473) => {
                                    writer
                                        .write_all(
                                            numeric(
                                                server_name,
                                                473,
                                                nick_s,
                                                &[chan, "Cannot join channel (+i)"],
                                            )
                                            .as_bytes(),
                                        )
                                        .await?;
                                    continue;
                                }
                                Err(474) => {
                                    writer
                                        .write_all(
                                            numeric(
                                                server_name,
                                                474,
                                                nick_s,
                                                &[chan, "Cannot join channel (+b)"],
                                            )
                                            .as_bytes(),
                                        )
                                        .await?;
                                    continue;
                                }
                                Err(_) => continue,
                            };
                            // Sort/@ format happens here — JOIN lock already dropped (C10).
                            // Format before any later shared.lock, including fanout.
                            let names_snap = names_thin.into_names_snapshot();
                            channels.insert(chan.to_string());
                            if !account_present {
                                log_join(
                                    event_log.as_deref(),
                                    &prefix,
                                    account.as_deref(),
                                    chan,
                                    org_acct.map(|_| joined_as_op),
                                );
                            }
                            let join_line = format!(":{prefix} JOIN :{chan}\r\n");
                            writer.write_all(join_line.as_bytes()).await?;
                            shared.lock().await.fanout_join(
                                chan,
                                &join_line,
                                conn_id,
                                account_present,
                                &new_siblings,
                                &sibling_burst,
                            );
                            // Off-lock away-notify (C10: no contiguous shared.lock before NAMES format).
                            if let Some((senders, away_msg)) = away_join {
                                let payload: std::sync::Arc<str> =
                                    std::sync::Arc::from(format!(":{prefix} AWAY :{away_msg}\r\n"));
                                for tx in senders {
                                    let _ = tx.try_send(std::sync::Arc::clone(&payload));
                                }
                            }
                            match &topic {
                                Some(t) => {
                                    writer
                                        .write_all(
                                            numeric(server_name, 332, nick_s, &[chan, t.as_str()])
                                                .as_bytes(),
                                        )
                                        .await?;
                                }
                                None => {
                                    writer
                                        .write_all(
                                            numeric(
                                                server_name,
                                                331,
                                                nick_s,
                                                &[chan, "No topic is set"],
                                            )
                                            .as_bytes(),
                                        )
                                        .await?;
                                }
                            }
                            // Split 353 payloads to wire size (ties C2 / max_line_bytes).
                            let overhead = server_name.len() + nick_s.len() + chan.len() + 24; // " 353  =  :\r\n" plus margins
                            let max_payload =
                                cfg.limits.max_line_bytes.saturating_sub(overhead).max(16);
                            for chunk in names_snap.split_for_wire(max_payload) {
                                writer
                                    .write_all(
                                        numeric(
                                            server_name,
                                            353,
                                            nick_s,
                                            &["=", chan, chunk.as_str()],
                                        )
                                        .as_bytes(),
                                    )
                                    .await?;
                            }
                            writer
                                .write_all(
                                    numeric(
                                        server_name,
                                        366,
                                        nick_s,
                                        &[chan, "End of /NAMES list"],
                                    )
                                    .as_bytes(),
                                )
                                .await?;
                            // Auto-replay when draft/chathistory is NOT negotiated (F3).
                            // A JOIN of a channel this connection is already in
                            // answers JOIN/NAMES only; history is not replayed again.
                            let (hist, limit) = if rejoin {
                                (None, 0)
                            } else {
                                let g = shared.lock().await;
                                (g.history_store(), g.config().history.auto_replay_on_join)
                            };
                            if let (Some(store), lim) = (hist, limit) {
                                // Cap replay budget (audit L4); latest() also clamps 1..=200.
                                let lim = crate::config::clamp_auto_replay_on_join(lim);
                                if lim > 0 && !has_cap(&enabled_caps, "draft/chathistory") {
                                    if let Ok(rows) =
                                        store.latest_async(chan.to_string(), lim).await
                                    {
                                        for h in rows {
                                            let line =
                                                multiline::replay(&h, &enabled_caps, None, org_on);
                                            writer.write_all(line.as_bytes()).await?;
                                        }
                                    }
                                }
                            }
                        }
                        continue;
                    }

                    Command::Chathistory { .. } => {
                        let Some((kind, target, limit)) = chathistory::parse_sub(&msg.params)
                        else {
                            writer
                                .write_all(
                                    numeric(
                                        server_name,
                                        400,
                                        nick_s,
                                        &["CHATHISTORY", "Invalid parameters"],
                                    )
                                    .as_bytes(),
                                )
                                .await?;
                            continue;
                        };
                        let store = { shared.lock().await.history_store() };
                        let Some(store) = store else {
                            writer
                                .write_all(
                                    numeric(
                                        server_name,
                                        400,
                                        nick_s,
                                        &["CHATHISTORY", "History is disabled"],
                                    )
                                    .as_bytes(),
                                )
                                .await?;
                            continue;
                        };
                        // Verb is available when history is on (005 CHATHISTORY=).
                        // Cap `draft/chathistory` only gates JOIN auto-replay suppress.
                        if chathistory::is_targets(&msg.params) {
                            let rows = store.targets_async(limit).await.unwrap_or_default();
                            // Channels this client is on; org mode adds the
                            // account's channels and hides +i ones it may not see.
                            let viewer = crate::org::org_account(org_on, account.as_deref());
                            let mine: Vec<_> = {
                                let g = shared.lock().await;
                                rows.into_iter()
                                    .filter(|(c, _, _)| {
                                        crate::org::history_target_visible(&g, c, &channels, viewer)
                                    })
                                    .collect()
                            };
                            chathistory::emit_targets_batch(
                                &mut writer,
                                server_name,
                                &mine,
                                &enabled_caps,
                            )
                            .await?;
                            continue;
                        }
                        if !target.starts_with('#') || !channels.contains(&target) {
                            writer
                                .write_all(
                                    numeric(
                                        server_name,
                                        442,
                                        nick_s,
                                        &[target.as_str(), "You're not on that channel"],
                                    )
                                    .as_bytes(),
                                )
                                .await?;
                            continue;
                        }
                        let rows = store
                            .query_async(kind, target, limit)
                            .await
                            .unwrap_or_default();
                        chathistory::emit_history_batch(
                            &mut writer,
                            server_name,
                            &rows,
                            &enabled_caps,
                            org_on,
                        )
                        .await?;
                        continue;
                    }

                    Command::Privmsg { .. } => {
                        let (Some(target), Some(text)) = (msg.params.first(), msg.params.get(1))
                        else {
                            writer
                                .write_all(
                                    numeric(
                                        server_name,
                                        461,
                                        nick_s,
                                        &["PRIVMSG", "Not enough parameters"],
                                    )
                                    .as_bytes(),
                                )
                                .await?;
                            continue;
                        };
                        // A multiline batch was checked line by line; its
                        // combined text carries `\n` by design.
                        if ml.is_none() && field_has_control(text) {
                            writer
                                .write_all(
                                    numeric(
                                        server_name,
                                        461,
                                        nick_s,
                                        &["PRIVMSG", "Invalid message"],
                                    )
                                    .as_bytes(),
                                )
                                .await?;
                            continue;
                        }
                        if target.starts_with('#') {
                            let (allowed, hist) = {
                                let g = shared.lock().await;
                                let allowed = match g.channel(target.as_str()) {
                                    // Org mode `+A`: read-only for everyone.
                                    Some(ch) if crate::org::send_blocked(ch) => false,
                                    Some(ch) if ch.members.contains(&conn_id) => true,
                                    Some(ch) if !ch.mode_n => true,
                                    Some(_) => false,
                                    None => false,
                                };
                                (allowed, g.history_store())
                            };
                            if !allowed {
                                writer
                                    .write_all(
                                        numeric(
                                            server_name,
                                            404,
                                            nick_s,
                                            &[target.as_str(), "Cannot send to channel"],
                                        )
                                        .as_bytes(),
                                    )
                                    .await?;
                                continue;
                            }
                            // Org mode: an edit (`+dsc/edit`) is relayed and logged,
                            // never appended to channel history.
                            let hist =
                                hist.filter(|_| !crate::org::is_edit(org_on, msg.tags.as_deref()));
                            let mut known = None;
                            let mut line = if let Some(store) = hist {
                                match store
                                    .append_async(target.clone(), prefix.clone(), text.clone())
                                    .await
                                {
                                    Ok(h) => {
                                        known = Some((h.msgid(), h.ts_ms));
                                        multiline::stored_opening(ml, &h)
                                    }
                                    Err(_) => {
                                        multiline::opening(ml, &prefix, "PRIVMSG", target, text)
                                    }
                                }
                            } else {
                                multiline::opening(ml, &prefix, "PRIVMSG", target, text)
                            };
                            let ev = Accepted {
                                command: "PRIVMSG",
                                prefix: &prefix,
                                account: account.as_deref(),
                                target_account: None,
                                target,
                                text,
                                msg: &msg,
                            };
                            line = log_accepted(event_log.as_deref(), line, known, &ev);
                            if let Some(acc) = account.as_deref() {
                                line = prepend_tag(&line, "account", acc);
                            }
                            line = relay_client_tags(line, &msg, &enabled_caps);
                            line = multiline::close(ml, line, &prefix);
                            let echo = channel_echo_ids(conn_id, echo_on);
                            {
                                let g = shared.lock().await;
                                let _ = g.fanout_channel(target.as_str(), &line, conn_id);
                                let _ = g.fanout_ids(&echo, &line);
                            }
                        } else {
                            let resolved = {
                                let g = shared.lock().await;
                                g.nick_id_with_account(&ascii_casefold(target))
                            };
                            // Org mode + event log: an offline configured account
                            // is a valid target (logged, not delivered).
                            let resolved = match resolved {
                                Some((tid, acct)) => Some((Some(tid), acct)),
                                None => crate::org::offline_dm_account(
                                    org_on,
                                    event_log.is_some(),
                                    &cfg.accounts,
                                    target,
                                )
                                .map(|acct| (None, Some(acct))),
                            };
                            let Some((tid, target_account)) = resolved else {
                                writer
                                    .write_all(
                                        numeric(
                                            server_name,
                                            401,
                                            nick_s,
                                            &[target.as_str(), "No such nick/channel"],
                                        )
                                        .as_bytes(),
                                    )
                                    .await?;
                                continue;
                            };
                            let mut line = multiline::opening(ml, &prefix, "PRIVMSG", target, text);
                            let ev = Accepted {
                                command: "PRIVMSG",
                                prefix: &prefix,
                                account: account.as_deref(),
                                target_account: target_account.as_deref(),
                                target,
                                text,
                                msg: &msg,
                            };
                            line = log_accepted(event_log.as_deref(), line, None, &ev);
                            if let Some(acc) = account.as_deref() {
                                line = prepend_tag(&line, "account", acc);
                            }
                            line = relay_client_tags(line, &msg, &enabled_caps);
                            line = multiline::close(ml, line, &prefix);
                            let away_reply = {
                                let g = shared.lock().await;
                                let away = tid.and_then(|t| g.away_message(t)).map(str::to_string);
                                let ids =
                                    dm_fanout_ids(&g, target, tid.is_some(), conn_id, echo_on);
                                let _ = g.fanout_ids(&ids, &line);
                                away
                            };
                            if let Some(msg) = away_reply.as_deref() {
                                writer
                                    .write_all(
                                        numeric(server_name, 301, nick_s, &[target.as_str(), msg])
                                            .as_bytes(),
                                    )
                                    .await?;
                            }
                        }
                        continue;
                    }

                    Command::Tagmsg { .. } => {
                        if !has_cap(&enabled_caps, "message-tags") {
                            writer
                                .write_all(
                                    numeric(
                                        server_name,
                                        421,
                                        nick_s,
                                        &["TAGMSG", "Unknown command"],
                                    )
                                    .as_bytes(),
                                )
                                .await?;
                            continue;
                        }
                        let Some(target) = msg.params.first() else {
                            writer
                                .write_all(
                                    numeric(
                                        server_name,
                                        461,
                                        nick_s,
                                        &["TAGMSG", "Not enough parameters"],
                                    )
                                    .as_bytes(),
                                )
                                .await?;
                            continue;
                        };
                        let text = msg.params.get(1).map(String::as_str).unwrap_or("");
                        if target.starts_with('#') {
                            let allowed = {
                                let g = shared.lock().await;
                                match g.channel(target.as_str()) {
                                    Some(ch) if crate::org::send_blocked(ch) => false,
                                    Some(ch) if ch.members.contains(&conn_id) => true,
                                    Some(ch) if !ch.mode_n => true,
                                    _ => false,
                                }
                            };
                            if !allowed {
                                writer
                                    .write_all(
                                        numeric(
                                            server_name,
                                            404,
                                            nick_s,
                                            &[target.as_str(), "Cannot send to channel"],
                                        )
                                        .as_bytes(),
                                    )
                                    .await?;
                                continue;
                            }
                            let mut line = format!(":{prefix} TAGMSG {target} :{text}\r\n");
                            let ev = Accepted {
                                command: "TAGMSG",
                                prefix: &prefix,
                                account: account.as_deref(),
                                target_account: None,
                                target,
                                text,
                                msg: &msg,
                            };
                            line = log_accepted(event_log.as_deref(), line, None, &ev);
                            if let Some(acc) = account.as_deref() {
                                line = prepend_tag(&line, "account", acc);
                            }
                            line = relay_client_tags(line, &msg, &enabled_caps);
                            let echo = channel_echo_ids(conn_id, echo_on);
                            {
                                let g = shared.lock().await;
                                let _ = g.fanout_channel(target.as_str(), &line, conn_id);
                                let _ = g.fanout_ids(&echo, &line);
                            }
                        } else {
                            let resolved = {
                                let g = shared.lock().await;
                                g.nick_id_with_account(&ascii_casefold(target))
                            };
                            let resolved = match resolved {
                                Some((tid, acct)) => Some((Some(tid), acct)),
                                None => crate::org::offline_dm_account(
                                    org_on,
                                    event_log.is_some(),
                                    &cfg.accounts,
                                    target,
                                )
                                .map(|acct| (None, Some(acct))),
                            };
                            let Some((tid, target_account)) = resolved else {
                                writer
                                    .write_all(
                                        numeric(
                                            server_name,
                                            401,
                                            nick_s,
                                            &[target.as_str(), "No such nick/channel"],
                                        )
                                        .as_bytes(),
                                    )
                                    .await?;
                                continue;
                            };
                            let mut line = format!(":{prefix} TAGMSG {target} :{text}\r\n");
                            let ev = Accepted {
                                command: "TAGMSG",
                                prefix: &prefix,
                                account: account.as_deref(),
                                target_account: target_account.as_deref(),
                                target,
                                text,
                                msg: &msg,
                            };
                            line = log_accepted(event_log.as_deref(), line, None, &ev);
                            if let Some(acc) = account.as_deref() {
                                line = prepend_tag(&line, "account", acc);
                            }
                            line = relay_client_tags(line, &msg, &enabled_caps);
                            {
                                let g = shared.lock().await;
                                let ids =
                                    dm_fanout_ids(&g, target, tid.is_some(), conn_id, echo_on);
                                let _ = g.fanout_ids(&ids, &line);
                            }
                        }
                        continue;
                    }

                    Command::Part { .. } => {
                        let Some(chan) = msg.params.first() else {
                            continue;
                        };
                        if !channels.contains(chan) {
                            writer
                                .write_all(
                                    numeric(
                                        server_name,
                                        442,
                                        nick_s,
                                        &[chan.as_str(), "You're not on that channel"],
                                    )
                                    .as_bytes(),
                                )
                                .await?;
                            continue;
                        }
                        let is_member = {
                            let g = shared.lock().await;
                            g.channel(chan.as_str())
                                .map(|c| c.members.contains(&conn_id))
                                .unwrap_or(false)
                        };
                        if !is_member {
                            channels.remove(chan);
                            writer
                                .write_all(
                                    numeric(
                                        server_name,
                                        442,
                                        nick_s,
                                        &[chan.as_str(), "You're not on that channel"],
                                    )
                                    .as_bytes(),
                                )
                                .await?;
                            continue;
                        }
                        channels.remove(chan);
                        let part_reason = msg.params.get(1).map(String::as_str).unwrap_or("");
                        let line = if part_reason.is_empty() {
                            format!(":{prefix} PART {chan}\r\n")
                        } else {
                            format!(":{prefix} PART {chan} :{part_reason}\r\n")
                        };
                        writer.write_all(line.as_bytes()).await?;
                        {
                            let mut g = shared.lock().await;
                            // Org mode: the account's other connections in the
                            // channel get this PART too and leave with it.
                            let account_conns = g.nick_member_ids(&ascii_casefold(nick_s), chan);
                            let _ = g.fanout_channel(chan.as_str(), &line, conn_id);
                            if let Some(ch) = g.channel_mut(chan) {
                                ch.remove_member(conn_id);
                                if org_on {
                                    for id in &account_conns {
                                        ch.remove_member(*id);
                                    }
                                }
                                crate::org::on_leave(
                                    ch,
                                    crate::org::org_account(org_on, account.as_deref()),
                                );
                            }
                            crate::org::persist(&g, chan);
                            g.remove_channel_if_empty(chan);
                        }
                        log_membership(
                            event_log.as_deref(),
                            "PART",
                            &prefix,
                            account.as_deref(),
                            chan,
                        );
                        continue;
                    }

                    Command::Topic { .. } => {
                        let Some(chan) = msg.params.first() else {
                            continue;
                        };
                        if !channels.contains(chan) {
                            writer
                                .write_all(
                                    numeric(
                                        server_name,
                                        442,
                                        nick_s,
                                        &[chan.as_str(), "You're not on that channel"],
                                    )
                                    .as_bytes(),
                                )
                                .await?;
                            continue;
                        }
                        if msg.params.len() == 1 {
                            let topic = {
                                let g = shared.lock().await;
                                g.channel(chan.as_str()).and_then(|c| c.topic.clone())
                            };
                            match topic {
                                Some(t) => {
                                    writer
                                        .write_all(
                                            numeric(
                                                server_name,
                                                332,
                                                nick_s,
                                                &[chan.as_str(), t.as_str()],
                                            )
                                            .as_bytes(),
                                        )
                                        .await?;
                                }
                                None => {
                                    writer
                                        .write_all(
                                            numeric(
                                                server_name,
                                                331,
                                                nick_s,
                                                &[chan.as_str(), "No topic is set"],
                                            )
                                            .as_bytes(),
                                        )
                                        .await?;
                                }
                            }
                            continue;
                        }
                        let new_topic = msg.params.get(1).cloned().unwrap_or_default();
                        if field_has_control(&new_topic) {
                            writer
                                .write_all(
                                    numeric(server_name, 461, nick_s, &["TOPIC", "Invalid topic"])
                                        .as_bytes(),
                                )
                                .await?;
                            continue;
                        }
                        if new_topic.len() > cfg.limits.max_topic_bytes {
                            writer
                                .write_all(
                                    numeric(server_name, 461, nick_s, &["TOPIC", "Topic too long"])
                                        .as_bytes(),
                                )
                                .await?;
                            continue;
                        }
                        let allowed = {
                            let g = shared.lock().await;
                            match g.channel(chan.as_str()) {
                                Some(ch) if is_oper || ch.is_op(conn_id) => true,
                                Some(ch) if !ch.mode_t => true,
                                _ => false,
                            }
                        };
                        if !allowed {
                            writer
                                .write_all(
                                    numeric(
                                        server_name,
                                        482,
                                        nick_s,
                                        &[chan.as_str(), "You're not channel operator"],
                                    )
                                    .as_bytes(),
                                )
                                .await?;
                            continue;
                        }
                        {
                            let mut g = shared.lock().await;
                            if let Some(ch) = g.channel_mut(chan.as_str()) {
                                if new_topic.is_empty() {
                                    ch.topic = None;
                                } else {
                                    ch.topic = Some(new_topic.clone());
                                }
                            }
                            crate::org::persist(&g, chan);
                        }
                        let line = format!(":{prefix} TOPIC {chan} :{new_topic}\r\n");
                        writer.write_all(line.as_bytes()).await?;
                        let _ = shared
                            .lock()
                            .await
                            .fanout_channel(chan.as_str(), &line, conn_id);
                        continue;
                    }

                    Command::Kick { .. } => {
                        let (Some(chan), Some(target_nick)) =
                            (msg.params.first(), msg.params.get(1))
                        else {
                            writer
                                .write_all(
                                    numeric(
                                        server_name,
                                        461,
                                        nick_s,
                                        &["KICK", "Not enough parameters"],
                                    )
                                    .as_bytes(),
                                )
                                .await?;
                            continue;
                        };
                        let reason = msg.params.get(2).map(String::as_str).unwrap_or(nick_s);
                        // Org mode: no live nick, but a member account of the
                        // channel → offline kick of that account (`offline`).
                        // Org mode: every connection of the target account in
                        // the channel is kicked (`target_ids`).
                        let (allowed, target_ids, offline) = {
                            let g = shared.lock().await;
                            let key = ascii_casefold(target_nick.as_str());
                            let target_id = g.nick_id(&key);
                            let in_chan = g.nick_member_ids(&key, chan.as_str());
                            match (g.channel(chan.as_str()), target_id) {
                                (Some(ch), Some(_)) if !in_chan.is_empty() => {
                                    (is_oper || ch.is_op(conn_id), in_chan, None)
                                }
                                (Some(ch), None) => {
                                    let offline = crate::org::offline_kick_account(
                                        org_on,
                                        ch,
                                        &cfg.accounts,
                                        target_nick,
                                    );
                                    let op = offline.is_some() && (is_oper || ch.is_op(conn_id));
                                    (op, Vec::new(), offline)
                                }
                                _ => (false, Vec::new(), None),
                            }
                        };
                        if !allowed {
                            let on_chan = offline.is_some() || !target_ids.is_empty();
                            if !on_chan {
                                writer
                                    .write_all(
                                        numeric(
                                            server_name,
                                            441,
                                            nick_s,
                                            &[
                                                target_nick.as_str(),
                                                chan.as_str(),
                                                "They aren't on that channel",
                                            ],
                                        )
                                        .as_bytes(),
                                    )
                                    .await?;
                            } else {
                                writer
                                    .write_all(
                                        numeric(
                                            server_name,
                                            482,
                                            nick_s,
                                            &[chan.as_str(), "You're not channel operator"],
                                        )
                                        .as_bytes(),
                                    )
                                    .await?;
                            }
                            continue;
                        }
                        if let Some(acct) = offline.as_deref() {
                            // Offline kick: the target nick on the wire is the
                            // account name. Re-checked under one lock: if the
                            // account came online meanwhile, nothing changes.
                            let line = format!(":{prefix} KICK {chan} {acct} :{reason}\r\n");
                            let done = {
                                let mut g = shared.lock().await;
                                let still_offline = g.nick_id(&ascii_casefold(acct)).is_none();
                                let removed = match g.channel_mut(chan.as_str()) {
                                    Some(ch) if still_offline => {
                                        crate::org::on_offline_kick(ch, acct)
                                    }
                                    _ => false,
                                };
                                if removed {
                                    crate::org::persist(&g, chan);
                                    let _ = g.fanout_channel(chan.as_str(), &line, conn_id);
                                }
                                removed
                            };
                            if !done {
                                writer
                                    .write_all(
                                        numeric(
                                            server_name,
                                            441,
                                            nick_s,
                                            &[
                                                target_nick.as_str(),
                                                chan.as_str(),
                                                "They aren't on that channel",
                                            ],
                                        )
                                        .as_bytes(),
                                    )
                                    .await?;
                                continue;
                            }
                            log_membership(event_log.as_deref(), "KICK", &prefix, Some(acct), chan);
                            writer.write_all(line.as_bytes()).await?;
                            continue;
                        }
                        let line = format!(":{prefix} KICK {chan} {target_nick} :{reason}\r\n");
                        // C10: snapshot member ids under lock, fanout via cloned senders off lock,
                        // then mutate membership — authz already decided above.
                        if let Some(&tid) = target_ids.first() {
                            let ids = {
                                let g = shared.lock().await;
                                let mut ids = g.channel_member_ids(chan.as_str(), conn_id);
                                for t in &target_ids {
                                    if !ids.contains(t) {
                                        ids.push(*t);
                                    }
                                }
                                ids
                            };
                            let senders = {
                                let g = shared.lock().await;
                                g.clone_outboxes_for(&ids)
                            };
                            let payload: std::sync::Arc<str> = std::sync::Arc::from(line.as_str());
                            for tx in senders {
                                let _ = tx.try_send(std::sync::Arc::clone(&payload));
                            }
                            let kicked_account = {
                                let mut g = shared.lock().await;
                                let kicked = g.account_name(tid).map(str::to_string);
                                if let Some(ch) = g.channel_mut(chan.as_str()) {
                                    for t in &target_ids {
                                        ch.remove_member(*t);
                                    }
                                    crate::org::on_leave(
                                        ch,
                                        crate::org::org_account(org_on, kicked.as_deref()),
                                    );
                                }
                                crate::org::persist(&g, chan);
                                g.remove_channel_if_empty(chan.as_str());
                                kicked
                            };
                            log_membership(
                                event_log.as_deref(),
                                "KICK",
                                &prefix,
                                kicked_account.as_deref(),
                                chan,
                            );
                        }
                        // Deliver to kicker too (standard).
                        writer.write_all(line.as_bytes()).await?;
                        continue;
                    }

                    Command::Mode { .. } => {
                        let Some(target) = msg.params.first() else {
                            continue;
                        };
                        if !target.starts_with('#') {
                            // user modes: ignore for v0 except oper might set +o later
                            continue;
                        }
                        if msg.params.len() == 1 {
                            let modes = {
                                let g = shared.lock().await;
                                g.channel(target.as_str())
                                    .map(|c| c.mode_chars())
                                    .unwrap_or_else(|| "+nt".into())
                            };
                            writer
                                .write_all(
                                    numeric(
                                        server_name,
                                        324,
                                        nick_s,
                                        &[target.as_str(), modes.as_str()],
                                    )
                                    .as_bytes(),
                                )
                                .await?;
                            continue;
                        }
                        let mode_str = msg.params.get(1).map(String::as_str).unwrap_or("");
                        // Mode letters that take a parameter consume successive params
                        // starting at index 2 (`MODE #c +oo a b` → a then b). (C8)
                        let mut mode_argi = 2usize;
                        let privileged = {
                            let g = shared.lock().await;
                            match g.channel(target.as_str()) {
                                Some(ch) => is_oper || ch.is_op(conn_id),
                                None => false,
                            }
                        };
                        if !privileged {
                            writer
                                .write_all(
                                    numeric(
                                        server_name,
                                        482,
                                        nick_s,
                                        &[target.as_str(), "You're not channel operator"],
                                    )
                                    .as_bytes(),
                                )
                                .await?;
                            continue;
                        }

                        let mut adding = true;
                        let mut applied = String::new();
                        let mut applied_args: Vec<String> = Vec::new();
                        let mut last_sign: Option<char> = None;
                        // Org `+A` / `-A` that changed the flag, in order, for
                        // the event log (ARCHIVE / UNARCHIVE).
                        let mut archive_changes: Vec<bool> = Vec::new();
                        // Org `+o` / `-o` that changed an account's status.
                        let mut op_changes: Vec<(String, bool)> = Vec::new();
                        let mut push_letter = |applied: &mut String, adding: bool, letter: char| {
                            let sign = if adding { '+' } else { '-' };
                            if last_sign != Some(sign) {
                                applied.push(sign);
                                last_sign = Some(sign);
                            }
                            applied.push(letter);
                        };
                        for ch in mode_str.chars() {
                            match ch {
                                '+' => adding = true,
                                '-' => adding = false,
                                'o' => {
                                    let Some(who) = msg.params.get(mode_argi).cloned() else {
                                        continue;
                                    };
                                    mode_argi += 1;
                                    let mut g = shared.lock().await;
                                    // Org mode: every connection of the account
                                    // in the channel (`tids`) changes together.
                                    let tids = g.nick_member_ids(&ascii_casefold(&who), target);
                                    let Some(tid) = g.nick_id(&ascii_casefold(&who)) else {
                                        drop(g);
                                        writer
                                            .write_all(
                                                numeric(
                                                    server_name,
                                                    441,
                                                    nick_s,
                                                    &[
                                                        who.as_str(),
                                                        target.as_str(),
                                                        "They aren't on that channel",
                                                    ],
                                                )
                                                .as_bytes(),
                                            )
                                            .await?;
                                        continue;
                                    };
                                    let tid_account =
                                        crate::org::org_account(org_on, g.account_name(tid))
                                            .map(str::to_string);
                                    let Some(chan) = g.channel_mut(target.as_str()) else {
                                        continue;
                                    };
                                    if tids.is_empty() {
                                        drop(g);
                                        writer
                                            .write_all(
                                                numeric(
                                                    server_name,
                                                    441,
                                                    nick_s,
                                                    &[
                                                        who.as_str(),
                                                        target.as_str(),
                                                        "They aren't on that channel",
                                                    ],
                                                )
                                                .as_bytes(),
                                            )
                                            .await?;
                                        continue;
                                    }
                                    for t in &tids {
                                        if adding {
                                            chan.ops.insert(*t);
                                        } else {
                                            chan.ops.remove(t);
                                        }
                                    }
                                    if let Some(a) = tid_account.as_deref() {
                                        if chan.accounts.ops.contains(a) != adding {
                                            op_changes.push((a.to_string(), adding));
                                        }
                                    }
                                    crate::org::set_op(chan, tid_account.as_deref(), adding);
                                    push_letter(&mut applied, adding, 'o');
                                    applied_args.push(who);
                                }
                                't' => {
                                    let mut g = shared.lock().await;
                                    if let Some(chan) = g.channel_mut(target.as_str()) {
                                        chan.mode_t = adding;
                                        push_letter(&mut applied, adding, 't');
                                    }
                                }
                                'n' => {
                                    let mut g = shared.lock().await;
                                    if let Some(chan) = g.channel_mut(target.as_str()) {
                                        chan.mode_n = adding;
                                        push_letter(&mut applied, adding, 'n');
                                    }
                                }
                                'i' => {
                                    let mut g = shared.lock().await;
                                    if let Some(chan) = g.channel_mut(target.as_str()) {
                                        chan.mode_i = adding;
                                        push_letter(&mut applied, adding, 'i');
                                    }
                                }
                                // Org mode only; with org off `A` is unknown (472).
                                'A' if org_on => {
                                    let mut g = shared.lock().await;
                                    if let Some(chan) = g.channel_mut(target.as_str()) {
                                        if chan.archived != adding {
                                            archive_changes.push(adding);
                                        }
                                        chan.archived = adding;
                                        push_letter(&mut applied, adding, 'A');
                                    }
                                }
                                'b' => {
                                    let mask = msg.params.get(mode_argi).cloned();
                                    let Some(mask) = mask else {
                                        // List bans when +b/-b has no parameter.
                                        let bans = {
                                            let g = shared.lock().await;
                                            g.channel(target.as_str())
                                                .map(|c| c.bans.iter().cloned().collect::<Vec<_>>())
                                                .unwrap_or_default()
                                        };
                                        for b in bans {
                                            writer
                                                .write_all(
                                                    numeric(
                                                        server_name,
                                                        367,
                                                        nick_s,
                                                        &[target.as_str(), b.as_str()],
                                                    )
                                                    .as_bytes(),
                                                )
                                                .await?;
                                        }
                                        writer
                                            .write_all(
                                                numeric(
                                                    server_name,
                                                    368,
                                                    nick_s,
                                                    &[target.as_str(), "End of Channel Ban List"],
                                                )
                                                .as_bytes(),
                                            )
                                            .await?;
                                        continue;
                                    };
                                    mode_argi += 1;
                                    let mut g = shared.lock().await;
                                    if let Some(chan) = g.channel_mut(target.as_str()) {
                                        if adding {
                                            chan.bans.insert(mask.clone());
                                        } else {
                                            chan.bans.remove(&mask);
                                        }
                                        push_letter(&mut applied, adding, 'b');
                                        applied_args.push(mask);
                                    }
                                }
                                _ => {
                                    writer
                                        .write_all(
                                            numeric(
                                                server_name,
                                                472,
                                                nick_s,
                                                &[&ch.to_string(), "is unknown mode char to me"],
                                            )
                                            .as_bytes(),
                                        )
                                        .await?;
                                }
                            }
                        }
                        if !applied.is_empty() {
                            let args = if applied_args.is_empty() {
                                String::new()
                            } else {
                                format!(" {}", applied_args.join(" "))
                            };
                            let line = format!(":{prefix} MODE {target} {applied}{args}\r\n");
                            writer.write_all(line.as_bytes()).await?;
                            {
                                let g = shared.lock().await;
                                crate::org::persist(&g, target);
                                let _ = g.fanout_channel(target.as_str(), &line, conn_id);
                            }
                        }
                        for (member, op) in &op_changes {
                            log_op(event_log.as_deref(), *op, &prefix, member, target);
                        }
                        for archived in archive_changes {
                            log_archive(
                                event_log.as_deref(),
                                archived,
                                &prefix,
                                account.as_deref(),
                                target,
                            );
                        }
                        continue;
                    }

                    Command::Invite { .. } => {
                        let (Some(who), Some(chan)) = (msg.params.first(), msg.params.get(1))
                        else {
                            writer
                                .write_all(
                                    numeric(
                                        server_name,
                                        461,
                                        nick_s,
                                        &["INVITE", "Not enough parameters"],
                                    )
                                    .as_bytes(),
                                )
                                .await?;
                            continue;
                        };
                        // F1b: Modern numerics — 403/442/482/401/443 then 341 + INVITE.
                        // Org mode: the invited account is recorded, and a
                        // configured account may be invited while offline.
                        let decision = {
                            let g = shared.lock().await;
                            match g.channel(chan.as_str()) {
                                None => Err(403u16),
                                Some(ch) if !ch.members.contains(&conn_id) => Err(442),
                                Some(ch) if !(is_oper || ch.is_op(conn_id) || !ch.mode_i) => {
                                    Err(482)
                                }
                                // Org mode: every live connection of the
                                // invited account (`tids`) is invited.
                                Some(ch) => {
                                    let key = ascii_casefold(who);
                                    let tids = g.nick_ids(&key);
                                    match g.nick_id_with_account(&key) {
                                        Some(_) if tids.iter().any(|t| ch.members.contains(t)) => {
                                            Err(443)
                                        }
                                        Some((_, acct)) => Ok((tids, acct)),
                                        None if org_on => {
                                            match crate::org::configured_account(&cfg.accounts, who)
                                            {
                                                None => Err(401),
                                                Some(a) if ch.accounts.members.contains(a) => {
                                                    Err(443)
                                                }
                                                Some(a) => Ok((Vec::new(), Some(a.to_string()))),
                                            }
                                        }
                                        None => Err(401),
                                    }
                                }
                            }
                        };
                        match decision {
                            Err(403) => {
                                writer
                                    .write_all(
                                        numeric(
                                            server_name,
                                            403,
                                            nick_s,
                                            &[chan.as_str(), "No such channel"],
                                        )
                                        .as_bytes(),
                                    )
                                    .await?;
                            }
                            Err(442) => {
                                writer
                                    .write_all(
                                        numeric(
                                            server_name,
                                            442,
                                            nick_s,
                                            &[chan.as_str(), "You're not on that channel"],
                                        )
                                        .as_bytes(),
                                    )
                                    .await?;
                            }
                            Err(482) => {
                                writer
                                    .write_all(
                                        numeric(
                                            server_name,
                                            482,
                                            nick_s,
                                            &[chan.as_str(), "You're not channel operator"],
                                        )
                                        .as_bytes(),
                                    )
                                    .await?;
                            }
                            Err(401) => {
                                writer
                                    .write_all(
                                        numeric(
                                            server_name,
                                            401,
                                            nick_s,
                                            &[who.as_str(), "No such nick/channel"],
                                        )
                                        .as_bytes(),
                                    )
                                    .await?;
                            }
                            Err(443) => {
                                writer
                                    .write_all(
                                        numeric(
                                            server_name,
                                            443,
                                            nick_s,
                                            &[who.as_str(), chan.as_str(), "is already on channel"],
                                        )
                                        .as_bytes(),
                                    )
                                    .await?;
                            }
                            Err(_) => {}
                            Ok((tids, invited_account)) => {
                                {
                                    let mut g = shared.lock().await;
                                    if let Some(ch) = g.channel_mut(chan.as_str()) {
                                        ch.invites.extend(tids.iter().copied());
                                        crate::org::on_invite(
                                            ch,
                                            crate::org::org_account(
                                                org_on,
                                                invited_account.as_deref(),
                                            ),
                                        );
                                    }
                                    crate::org::persist(&g, chan);
                                }
                                writer
                                    .write_all(
                                        numeric(
                                            server_name,
                                            341,
                                            nick_s,
                                            &[who.as_str(), chan.as_str()],
                                        )
                                        .as_bytes(),
                                    )
                                    .await?;
                                let line = format!(":{prefix} INVITE {who} :{chan}\r\n");
                                let _ = shared.lock().await.fanout_ids(&tids, &line);
                            }
                        }
                        continue;
                    }

                    Command::Notice { .. } => {
                        let (Some(target), Some(text)) = (msg.params.first(), msg.params.get(1))
                        else {
                            continue; // NOTICE: no error replies
                        };
                        // Drop control-bearing text silently (NOTICE has no errors).
                        // A multiline batch was checked line by line.
                        if ml.is_none() && field_has_control(text) {
                            continue;
                        }
                        if target.starts_with('#') {
                            let (allowed, archived) = {
                                let g = shared.lock().await;
                                match g.channel(target.as_str()) {
                                    Some(ch) if crate::org::send_blocked(ch) => (false, true),
                                    Some(ch) if ch.members.contains(&conn_id) => (true, false),
                                    Some(ch) if !ch.mode_n => (true, false),
                                    _ => (false, false),
                                }
                            };
                            if archived {
                                // The one NOTICE error: an archived (org `+A`)
                                // channel says why it is read-only. Other
                                // refused NOTICEs stay silent.
                                writer
                                    .write_all(
                                        numeric(
                                            server_name,
                                            404,
                                            nick_s,
                                            &[target.as_str(), "Cannot send to channel"],
                                        )
                                        .as_bytes(),
                                    )
                                    .await?;
                            } else if allowed {
                                let mut line =
                                    multiline::opening(ml, &prefix, "NOTICE", target, text);
                                let ev = Accepted {
                                    command: "NOTICE",
                                    prefix: &prefix,
                                    account: account.as_deref(),
                                    target_account: None,
                                    target,
                                    text,
                                    msg: &msg,
                                };
                                line = log_accepted(event_log.as_deref(), line, None, &ev);
                                line = relay_client_tags(line, &msg, &enabled_caps);
                                line = multiline::close(ml, line, &prefix);
                                let echo = channel_echo_ids(conn_id, echo_on);
                                {
                                    let g = shared.lock().await;
                                    let _ = g.fanout_channel(target.as_str(), &line, conn_id);
                                    let _ = g.fanout_ids(&echo, &line);
                                }
                            }
                        } else {
                            let resolved = {
                                let g = shared.lock().await;
                                g.nick_id_with_account(&ascii_casefold(target))
                            };
                            if let Some((_, target_account)) = resolved {
                                let mut line =
                                    multiline::opening(ml, &prefix, "NOTICE", target, text);
                                let ev = Accepted {
                                    command: "NOTICE",
                                    prefix: &prefix,
                                    account: account.as_deref(),
                                    target_account: target_account.as_deref(),
                                    target,
                                    text,
                                    msg: &msg,
                                };
                                line = log_accepted(event_log.as_deref(), line, None, &ev);
                                line = relay_client_tags(line, &msg, &enabled_caps);
                                line = multiline::close(ml, line, &prefix);
                                let g = shared.lock().await;
                                let ids = dm_fanout_ids(&g, target, true, conn_id, echo_on);
                                let _ = g.fanout_ids(&ids, &line);
                            }
                        }
                        continue;
                    }

                    Command::Names { .. } => {
                        let chan_list = msg.params.first().cloned().unwrap_or_default();
                        let targets: Vec<String> = if chan_list.is_empty() {
                            let g = shared.lock().await;
                            g.channel_names()
                        } else {
                            chan_list
                                .split(',')
                                .map(|s| s.trim().to_string())
                                .filter(|s| !s.is_empty())
                                .collect()
                        };
                        for chan in targets {
                            let thin = {
                                let g = shared.lock().await;
                                g.names_thin(chan.as_str())
                            };
                            if let Some(thin) = thin {
                                // Format/split after lock drop (C10).
                                let snap = thin.into_names_snapshot();
                                let overhead = server_name.len() + nick_s.len() + chan.len() + 24;
                                let max_payload =
                                    cfg.limits.max_line_bytes.saturating_sub(overhead).max(16);
                                for chunk in snap.split_for_wire(max_payload) {
                                    writer
                                        .write_all(
                                            numeric(
                                                server_name,
                                                353,
                                                nick_s,
                                                &["=", chan.as_str(), chunk.as_str()],
                                            )
                                            .as_bytes(),
                                        )
                                        .await?;
                                }
                            }
                            writer
                                .write_all(
                                    numeric(
                                        server_name,
                                        366,
                                        nick_s,
                                        &[chan.as_str(), "End of /NAMES list"],
                                    )
                                    .as_bytes(),
                                )
                                .await?;
                        }
                        if chan_list.is_empty() {
                            // RFC: end with 366 * when listing all — already emitted per channel.
                        }
                        continue;
                    }

                    Command::List { .. } => {
                        writer
                            .write_all(
                                numeric(server_name, 321, nick_s, &["Channel", "Users Name"])
                                    .as_bytes(),
                            )
                            .await?;
                        let rows = {
                            let g = shared.lock().await;
                            let filter = msg.params.first().cloned();
                            let viewer = crate::org::org_account(org_on, account.as_deref());
                            crate::org::list_rows(&g, filter.as_deref(), viewer)
                        };
                        for (name, n, topic) in rows {
                            let n_s = n.to_string();
                            writer
                                .write_all(
                                    numeric(
                                        server_name,
                                        322,
                                        nick_s,
                                        &[name.as_str(), n_s.as_str(), topic.as_str()],
                                    )
                                    .as_bytes(),
                                )
                                .await?;
                        }
                        writer
                            .write_all(
                                numeric(server_name, 323, nick_s, &["End of /LIST"]).as_bytes(),
                            )
                            .await?;
                        continue;
                    }

                    Command::Who { .. } => {
                        let mask = msg.params.first().map(String::as_str).unwrap_or("0");
                        let rows = {
                            let g = shared.lock().await;
                            let mut out = Vec::new();
                            if mask.starts_with('#') {
                                if let Some(ch) = g.channel(mask) {
                                    // Org mode: an account on several connections
                                    // is listed once.
                                    let mut listed = HashSet::new();
                                    for id in ch.members.clone() {
                                        if let Some(n) = g.display_nick(id) {
                                            if !listed.insert(ascii_casefold(n)) {
                                                continue;
                                            }
                                            let away = g.away_message(id).is_some();
                                            // Org mode: `@` if any connection of
                                            // the nick is an operator.
                                            let is_op = g
                                                .nick_member_ids(&ascii_casefold(n), mask)
                                                .iter()
                                                .any(|oid| ch.ops.contains(oid));
                                            let flags = match (away, is_op) {
                                                (true, true) => "G@",
                                                (true, false) => "G",
                                                (false, true) => "H@",
                                                (false, false) => "H",
                                            };
                                            let u = g.username(id).unwrap_or("user").to_string();
                                            out.push((
                                                mask.to_string(),
                                                u,
                                                n.to_string(),
                                                flags.to_string(),
                                            ));
                                        }
                                    }
                                }
                            } else {
                                for (display, id) in g.nick_entries() {
                                    let key = ascii_casefold(&display);
                                    if mask == "0" || mask == "*" || key.eq_ignore_ascii_case(mask)
                                    {
                                        let flags = if g.away_message(id).is_some() {
                                            "G"
                                        } else {
                                            "H"
                                        };
                                        let u = g.username(id).unwrap_or("user").to_string();
                                        out.push(("*".into(), u, display, flags.into()));
                                    }
                                }
                            }
                            out
                        };
                        for (chan, u, n, flags) in rows {
                            // 352: <channel> <user> <host> <server> <nick> <H|G>[*][@|+] :<hopcount> <real>
                            writer
                                .write_all(
                                    numeric(
                                        server_name,
                                        352,
                                        nick_s,
                                        &[
                                            chan.as_str(),
                                            u.as_str(),
                                            "dsc.local",
                                            server_name,
                                            n.as_str(),
                                            flags.as_str(),
                                            "0 realname",
                                        ],
                                    )
                                    .as_bytes(),
                                )
                                .await?;
                        }
                        writer
                            .write_all(
                                numeric(server_name, 315, nick_s, &[mask, "End of /WHO list"])
                                    .as_bytes(),
                            )
                            .await?;
                        continue;
                    }

                    Command::Whois { .. } => {
                        let Some(target) = msg.params.first() else {
                            writer
                                .write_all(
                                    numeric(
                                        server_name,
                                        461,
                                        nick_s,
                                        &["WHOIS", "Not enough parameters"],
                                    )
                                    .as_bytes(),
                                )
                                .await?;
                            continue;
                        };
                        let info = {
                            let g = shared.lock().await;
                            let tid = g.nick_id(&ascii_casefold(target));
                            tid.map(|id| {
                                let nick =
                                    g.display_nick(id).unwrap_or(target.as_str()).to_string();
                                let user = g.username(id).unwrap_or("user").to_string();
                                let chans = g.whois_channels(id);
                                let away = g.away_message(id).map(str::to_string);
                                let account = g.account_name(id).map(str::to_string);
                                let is_op = g.is_oper_id(id);
                                (nick, user, chans, away, account, is_op)
                            })
                        };
                        let Some((who_nick, who_user, chans, away, who_acct, who_oper)) = info
                        else {
                            writer
                                .write_all(
                                    numeric(
                                        server_name,
                                        401,
                                        nick_s,
                                        &[target.as_str(), "No such nick/channel"],
                                    )
                                    .as_bytes(),
                                )
                                .await?;
                            continue;
                        };
                        writer
                            .write_all(
                                numeric(
                                    server_name,
                                    311,
                                    nick_s,
                                    &[
                                        who_nick.as_str(),
                                        who_user.as_str(),
                                        "dsc.local",
                                        "*",
                                        "realname",
                                    ],
                                )
                                .as_bytes(),
                            )
                            .await?;
                        if let Some(msg) = away.as_deref() {
                            writer
                                .write_all(
                                    numeric(server_name, 301, nick_s, &[who_nick.as_str(), msg])
                                        .as_bytes(),
                                )
                                .await?;
                        }
                        writer
                            .write_all(
                                numeric(
                                    server_name,
                                    312,
                                    nick_s,
                                    &[who_nick.as_str(), server_name, "DSC ircd"],
                                )
                                .as_bytes(),
                            )
                            .await?;
                        if who_oper {
                            writer
                                .write_all(
                                    numeric(
                                        server_name,
                                        313,
                                        nick_s,
                                        &[who_nick.as_str(), "is an IRC operator"],
                                    )
                                    .as_bytes(),
                                )
                                .await?;
                        }
                        if let Some(acct) = who_acct.as_deref() {
                            writer
                                .write_all(
                                    numeric(
                                        server_name,
                                        330,
                                        nick_s,
                                        &[who_nick.as_str(), acct, "is logged in as"],
                                    )
                                    .as_bytes(),
                                )
                                .await?;
                        }
                        if !chans.is_empty() {
                            let list = chans.join(" ");
                            writer
                                .write_all(
                                    numeric(
                                        server_name,
                                        319,
                                        nick_s,
                                        &[who_nick.as_str(), list.as_str()],
                                    )
                                    .as_bytes(),
                                )
                                .await?;
                        }
                        writer
                            .write_all(
                                numeric(
                                    server_name,
                                    318,
                                    nick_s,
                                    &[who_nick.as_str(), "End of /WHOIS list"],
                                )
                                .as_bytes(),
                            )
                            .await?;
                        continue;
                    }

                    Command::Motd => {
                        let motd_start = format!("- {server_name} Message of the day -");
                        writer
                            .write_all(
                                numeric(server_name, 375, nick_s, &[motd_start.as_str()])
                                    .as_bytes(),
                            )
                            .await?;
                        for line in cfg.server.motd.lines() {
                            let body = format!("- {line}");
                            writer
                                .write_all(
                                    numeric(server_name, 372, nick_s, &[body.as_str()]).as_bytes(),
                                )
                                .await?;
                        }
                        writer
                            .write_all(
                                numeric(server_name, 376, nick_s, &["End of /MOTD command"])
                                    .as_bytes(),
                            )
                            .await?;
                        continue;
                    }

                    Command::Version => {
                        writer
                            .write_all(
                                numeric(
                                    server_name,
                                    351,
                                    nick_s,
                                    &[
                                        &format!("dsc-ircd-{VERSION}"),
                                        server_name,
                                        "Mark x Cody IRC",
                                    ],
                                )
                                .as_bytes(),
                            )
                            .await?;
                        continue;
                    }

                    Command::Lusers => {
                        let (clients, channels_n) = {
                            let g = shared.lock().await;
                            (g.client_count(), g.channel_count())
                        };
                        let c_s = clients.to_string();
                        let ch_s = channels_n.to_string();
                        writer
                            .write_all(
                                numeric(
                                    server_name,
                                    251,
                                    nick_s,
                                    &[&format!(
                                        "There are {clients} users and 0 invisible on 1 servers"
                                    )],
                                )
                                .as_bytes(),
                            )
                            .await?;
                        let opers = {
                            let g = shared.lock().await;
                            g.oper_count().to_string()
                        };
                        writer
                            .write_all(
                                numeric(
                                    server_name,
                                    252,
                                    nick_s,
                                    &[opers.as_str(), "operator(s) online"],
                                )
                                .as_bytes(),
                            )
                            .await?;
                        writer
                            .write_all(
                                numeric(
                                    server_name,
                                    254,
                                    nick_s,
                                    &[ch_s.as_str(), "channels formed"],
                                )
                                .as_bytes(),
                            )
                            .await?;
                        writer
                            .write_all(
                                numeric(
                                    server_name,
                                    255,
                                    nick_s,
                                    &[&format!("I have {c_s} clients and 1 servers")],
                                )
                                .as_bytes(),
                            )
                            .await?;
                        continue;
                    }

                    Command::Away { message } => {
                        match message {
                            Some(text) => {
                                {
                                    let mut g = shared.lock().await;
                                    g.set_away(conn_id, text.clone());
                                    let peers = g.away_notify_peers(conn_id);
                                    let line = format!(":{prefix} AWAY :{text}\r\n");
                                    let _ = g.fanout_ids(&peers, &line);
                                }
                                writer
                                    .write_all(
                                        numeric(
                                            server_name,
                                            306,
                                            nick_s,
                                            &["You have been marked as being away"],
                                        )
                                        .as_bytes(),
                                    )
                                    .await?;
                            }
                            None => {
                                {
                                    let mut g = shared.lock().await;
                                    g.clear_away(conn_id);
                                    let peers = g.away_notify_peers(conn_id);
                                    let line = format!(":{prefix} AWAY\r\n");
                                    let _ = g.fanout_ids(&peers, &line);
                                }
                                writer
                                    .write_all(
                                        numeric(
                                            server_name,
                                            305,
                                            nick_s,
                                            &["You are no longer marked as being away"],
                                        )
                                        .as_bytes(),
                                    )
                                    .await?;
                            }
                        }
                        continue;
                    }

                    Command::Userhost { nicks } => {
                        let parts = {
                            let g = shared.lock().await;
                            let mut parts = Vec::new();
                            // RFC 2342: at most five nicknames per query.
                            for n in nicks.iter().take(5) {
                                if let Some(id) = g.nick_id(&ascii_casefold(n)) {
                                    let u = g.username(id).unwrap_or("user");
                                    let disp = g.display_nick(id).unwrap_or(n.as_str());
                                    let flag = if g.away_message(id).is_some() {
                                        '-'
                                    } else {
                                        '+'
                                    };
                                    parts.push(format!("{disp}={flag}{u}@dsc.local"));
                                }
                            }
                            parts
                        };
                        let body = parts.join(" ");
                        writer
                            .write_all(
                                numeric(server_name, 302, nick_s, &[body.as_str()]).as_bytes(),
                            )
                            .await?;
                        continue;
                    }

                    Command::Ison { nicks } => {
                        let online = {
                            let g = shared.lock().await;
                            nicks
                                .iter()
                                .filter(|n| g.nick_id(&ascii_casefold(n)).is_some())
                                .cloned()
                                .collect::<Vec<_>>()
                                .join(" ")
                        };
                        writer
                            .write_all(
                                numeric(server_name, 303, nick_s, &[online.as_str()]).as_bytes(),
                            )
                            .await?;
                        continue;
                    }

                    Command::Time => {
                        let now = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .map(|d| d.as_secs())
                            .unwrap_or(0);
                        let stamp = format!("{now}");
                        writer
                            .write_all(
                                numeric(server_name, 391, nick_s, &[server_name, stamp.as_str()])
                                    .as_bytes(),
                            )
                            .await?;
                        continue;
                    }

                    Command::Info => {
                        writer
                            .write_all(
                                numeric(
                                    server_name,
                                    371,
                                    nick_s,
                                    &[&format!("dsc-ircd-{VERSION} — Decision Science Corp")],
                                )
                                .as_bytes(),
                            )
                            .await?;
                        writer
                            .write_all(
                                numeric(server_name, 374, nick_s, &["End of /INFO list"])
                                    .as_bytes(),
                            )
                            .await?;
                        continue;
                    }

                    Command::Kill {
                        nick: kill_nick,
                        reason,
                    } => {
                        if !is_oper {
                            writer
                                .write_all(
                                    numeric(
                                        server_name,
                                        481,
                                        nick_s,
                                        &["Permission Denied- You're not an IRC operator"],
                                    )
                                    .as_bytes(),
                                )
                                .await?;
                            continue;
                        }
                        let Some(target_nick) = kill_nick else {
                            writer
                                .write_all(
                                    numeric(
                                        server_name,
                                        461,
                                        nick_s,
                                        &["KILL", "Not enough parameters"],
                                    )
                                    .as_bytes(),
                                )
                                .await?;
                            continue;
                        };
                        let reason_s = reason.as_deref().unwrap_or("Killed");
                        // Org mode: every connection of the account is killed.
                        let victims = {
                            let g = shared.lock().await;
                            g.nick_ids(&ascii_casefold(target_nick))
                        };
                        if victims.is_empty() {
                            writer
                                .write_all(
                                    numeric(
                                        server_name,
                                        401,
                                        nick_s,
                                        &[target_nick.as_str(), "No such nick/channel"],
                                    )
                                    .as_bytes(),
                                )
                                .await?;
                            continue;
                        }
                        let kill_line = format!(":{prefix} KILL {target_nick} :{reason_s}\r\n");
                        let err = format!(
                            "ERROR :Closing Link: {target_nick} (Killed ({nick_s} ({reason_s})))\r\n"
                        );
                        {
                            let mut g = shared.lock().await;
                            let mut chans = std::collections::BTreeSet::new();
                            let mut peers = std::collections::HashSet::new();
                            for &vid in &victims {
                                for c in g.channels_containing(vid) {
                                    for id in g.channel_member_ids(&c, vid) {
                                        peers.insert(id);
                                    }
                                    chans.insert(c);
                                }
                            }
                            let peers: Vec<_> =
                                peers.into_iter().filter(|p| !victims.contains(p)).collect();
                            let _ = g.fanout_ids(&peers, &kill_line);
                            let _ = g.fanout_ids(&victims, &kill_line);
                            let _ = g.fanout_ids(&victims, &err);
                            for chan in &chans {
                                if let Some(ch) = g.channel_mut(chan) {
                                    for &vid in &victims {
                                        ch.remove_member(vid);
                                    }
                                }
                            }
                            for &vid in &victims {
                                let _ = g.clear_nick(vid);
                                g.clear_session_meta(vid);
                                g.unregister_outbox(vid);
                            }
                        }
                        continue;
                    }

                    Command::Wallops { text } => {
                        if !is_oper {
                            writer
                                .write_all(
                                    numeric(
                                        server_name,
                                        481,
                                        nick_s,
                                        &["Permission Denied- You're not an IRC operator"],
                                    )
                                    .as_bytes(),
                                )
                                .await?;
                            continue;
                        }
                        let Some(body) = text else {
                            writer
                                .write_all(
                                    numeric(
                                        server_name,
                                        461,
                                        nick_s,
                                        &["WALLOPS", "Not enough parameters"],
                                    )
                                    .as_bytes(),
                                )
                                .await?;
                            continue;
                        };
                        let line = format!(":{prefix} WALLOPS :{body}\r\n");
                        let opers = { shared.lock().await.oper_ids() };
                        let _ = shared.lock().await.fanout_ids(&opers, &line);
                        continue;
                    }

                    // Org mode: IRCv3 `draft/channel-rename` (docs/protocol.md
                    // § Channel rename). With org mode off, `RENAME` is `421`.
                    Command::Unknown { verb } if org_on && verb.eq_ignore_ascii_case("RENAME") => {
                        let (Some(old), Some(new)) = (msg.params.first(), msg.params.get(1)) else {
                            writer
                                .write_all(
                                    numeric(
                                        server_name,
                                        461,
                                        nick_s,
                                        &["RENAME", "Not enough parameters"],
                                    )
                                    .as_bytes(),
                                )
                                .await?;
                            continue;
                        };
                        let reason = msg.params.get(2).map(String::as_str).unwrap_or("");
                        let bad_reason = if field_has_control(reason) {
                            Some("Invalid reason")
                        } else if reason.len() > cfg.limits.max_topic_bytes {
                            Some("Reason too long")
                        } else {
                            None
                        };
                        let request = crate::org::RenameRequest {
                            conn_id,
                            is_oper,
                            viewer: crate::org::org_account(org_on, account.as_deref()),
                            old: old.as_str(),
                            new: new.as_str(),
                            max_channel_length: cfg.server.max_channel_length,
                        };
                        let r = rename::Rename {
                            old: old.clone(),
                            new: new.clone(),
                            reason: reason.to_string(),
                        };
                        // One lock: check, move the channel, reserve the old
                        // name, queue the store transaction, log the record,
                        // and snapshot the other members' outboxes.
                        let outcome = {
                            let mut g = shared.lock().await;
                            let checked = crate::org::check_rename(&g, &request);
                            match (checked, bad_reason) {
                                (Err(e), _) => Err(e),
                                (Ok(()), Some(why)) => {
                                    Err(crate::org::RenameError::CannotRename(why))
                                }
                                (Ok(()), None) => {
                                    let ids = g.channel_member_ids(old, conn_id);
                                    let senders = g.clone_outboxes_for(&ids);
                                    crate::org::rename(&mut g, old, new);
                                    let hist = g.history_store();
                                    if let Some(h) = hist.as_deref() {
                                        h.redirect(old, new);
                                    }
                                    let stamp = log_rename(
                                        event_log.as_deref(),
                                        &prefix,
                                        account.as_deref(),
                                        old,
                                        new,
                                    );
                                    Ok((senders, hist, rename::bus_line(&prefix, &r, stamp)))
                                }
                            }
                        };
                        let (senders, hist, line) = match outcome {
                            Ok(done) => done,
                            Err(e) => {
                                use crate::org::RenameError;
                                let out = match e {
                                    RenameError::NoSuchChannel => numeric(
                                        server_name,
                                        403,
                                        nick_s,
                                        &[old.as_str(), "No such channel"],
                                    ),
                                    RenameError::NotOnChannel => numeric(
                                        server_name,
                                        442,
                                        nick_s,
                                        &[old.as_str(), "You're not on that channel"],
                                    ),
                                    RenameError::NotOperator => numeric(
                                        server_name,
                                        482,
                                        nick_s,
                                        &[old.as_str(), "You're not channel operator"],
                                    ),
                                    RenameError::CannotRename(why) => rename::fail(
                                        server_name,
                                        "RENAME",
                                        "CANNOT_RENAME",
                                        old,
                                        new,
                                        why,
                                    ),
                                    RenameError::InUse => rename::fail(
                                        server_name,
                                        "RENAME",
                                        "CHANNEL_NAME_IN_USE",
                                        old,
                                        new,
                                        "The channel name is already taken",
                                    ),
                                };
                                writer.write_all(out.as_bytes()).await?;
                                continue;
                            }
                        };
                        // Move history rows before anyone learns the new name,
                        // so CHATHISTORY on it already finds them.
                        if let Some(h) = hist {
                            if let Err(e) = h.rename_async(old.clone(), new.clone()).await {
                                tracing::warn!(old = %old, new = %new, error = %e, "history rename failed");
                            }
                        }
                        let payload: std::sync::Arc<str> = std::sync::Arc::from(line.as_str());
                        for tx in senders {
                            let _ = tx.try_send(std::sync::Arc::clone(&payload));
                        }
                        let me = rename::Recipient {
                            server_name,
                            nick: nick_s,
                            user: user_s,
                            max_line_bytes: cfg.limits.max_line_bytes,
                        };
                        rename::deliver(
                            &mut writer,
                            &line,
                            &r,
                            &enabled_caps,
                            &shared,
                            &me,
                            &mut channels,
                        )
                        .await?;
                        info!(%old, %new, by = %nick_s, "channel renamed");
                        continue;
                    }

                    Command::Unknown { verb } => {
                        writer
                            .write_all(
                                numeric(
                                    server_name,
                                    421,
                                    nick_s,
                                    &[verb.as_str(), "Unknown command"],
                                )
                                .as_bytes(),
                            )
                            .await?;
                        continue;
                    }
                    _ => {
                        writer
                            .write_all(
                                numeric(server_name, 421, nick_s, &[cmd.verb(), "Unknown command"])
                                    .as_bytes(),
                            )
                            .await?;
                        continue;
                    }
                } // inner post-register match
            }
        } // outer match
    }

    if let Some(n) = nick {
        let user_s = user.as_deref().unwrap_or("user");
        let reason = quit_reason.as_deref().unwrap_or("Connection closed");
        let quitter = format!("{n}!{user_s}@dsc.local");
        let mut g = shared.lock().await;
        if !quit_announced {
            // Org mode: a connection already removed (KILL) is skipped, and
            // peers hear QUIT only when the account's last connection leaves.
            announce_departure(&mut g, conn_id, &channels, &quitter, reason, org_on);
        }
        let _ = g.clear_nick(conn_id);
        g.unregister_outbox(conn_id);
    }

    Ok(())
}

/// Connection `conn_id` (wire prefix `prefix`) is leaving: tell the members of
/// each channel in `channels`, remove it from them, and unbind its nick.
///
/// Org off: one `QUIT :<reason>` per channel, as always. Org mode: a channel
/// this connection was already removed from (`KILL`) is skipped; while
/// another connection of the same account is still in a channel, that
/// channel hears nothing (the nick has not left); when the account is still
/// online elsewhere but none of its connections is in the channel, members
/// see `PART` rather than `QUIT`. `QUIT` goes out only when the last
/// connection of the account leaves.
fn announce_departure(
    g: &mut Shared,
    conn_id: ClientId,
    channels: &HashSet<String>,
    prefix: &str,
    reason: &str,
    org_on: bool,
) {
    let siblings = g.nick_siblings(conn_id);
    let _ = g.clear_nick(conn_id);
    let quit: Arc<str> = Arc::from(format!(":{prefix} QUIT :{reason}\r\n"));
    for chan in channels {
        let (still_member, account_stays) = g
            .channel(chan)
            .map(|c| {
                (
                    c.members.contains(&conn_id),
                    siblings.iter().any(|s| c.members.contains(s)),
                )
            })
            .unwrap_or((false, false));
        if org_on && !still_member {
            continue;
        }
        if !account_stays {
            let payload = if siblings.is_empty() {
                Arc::clone(&quit)
            } else {
                Arc::from(format!(":{prefix} PART {chan} :{reason}\r\n"))
            };
            let ids = g.channel_member_ids(chan, conn_id);
            for tx in g.clone_outboxes_for(&ids) {
                let _ = tx.try_send(Arc::clone(&payload));
            }
        }
        if let Some(ch) = g.channel_mut(chan) {
            ch.remove_member(conn_id);
        }
        g.remove_channel_if_empty(chan);
    }
}

/// Releases admission counters and clears this connection's nick/channel state (H-03).
/// Idempotent with the happy-path cleanup at the end of `handle_client`.
fn release_conn(g: &mut Shared, peer: SocketAddr, conn_id: u64) {
    g.unregister_outbox(conn_id);
    g.release(peer);
    let _ = g.clear_nick(conn_id);
    let affected = g.channels_containing(conn_id);
    for chan in affected {
        if let Some(ch) = g.channel_mut(&chan) {
            ch.remove_member(conn_id);
        }
        g.remove_channel_if_empty(&chan);
    }
}

struct ConnRelease {
    shared: Arc<Mutex<Shared>>,
    peer: SocketAddr,
    conn_id: u64,
}

impl Drop for ConnRelease {
    fn drop(&mut self) {
        // Prefer a synchronous cleanup so a caller that joins `handle_client`
        // (in-process tests, replace/QUIT) sees membership gone immediately.
        // Spawn only if the Shared lock is held on this drop path.
        if let Ok(mut g) = self.shared.try_lock() {
            release_conn(&mut g, self.peer, self.conn_id);
            return;
        }
        let shared = Arc::clone(&self.shared);
        let peer = self.peer;
        let conn_id = self.conn_id;
        tokio::spawn(async move {
            let mut g = shared.lock().await;
            release_conn(&mut g, peer, conn_id);
        });
    }
}

#[cfg(test)]
mod tests {
    use super::cap::{apply_cap_req, cap_name_matches};
    use super::*;

    #[test]
    fn cap_name_matches_ignores_value_suffix() {
        assert!(cap_name_matches("sasl", "sasl=PLAIN,EXTERNAL"));
        assert!(cap_name_matches("SASL=PLAIN", "sasl"));
        assert!(!cap_name_matches("message-tags", "server-time"));
    }

    #[test]
    fn apply_cap_req_ack_nak_enable_disable() {
        let advertised = advertised_caps(true, false, false);
        let mut enabled = HashSet::new();
        // Mixed unknown → atomic NAK, no enable
        let (ack, nak) = apply_cap_req("sasl bogon", &advertised, &mut enabled);
        assert!(ack.is_empty());
        assert_eq!(nak.len(), 2);
        assert!(enabled.is_empty());
        // Clean REQ ACKs
        let (ack, nak) = apply_cap_req("sasl", &advertised, &mut enabled);
        assert!(ack.iter().any(|t| t == "sasl"));
        assert!(nak.is_empty());
        assert!(enabled.contains("sasl"));
        // Cannot disable cap-notify
        let (ack, nak) = apply_cap_req("-cap-notify", &advertised, &mut enabled);
        assert!(ack.is_empty());
        assert!(!nak.is_empty());
    }

    #[test]
    fn advertised_caps_truthful_base_empty_sasl_conditional() {
        let with = advertised_caps(true, true, false);
        assert!(with.iter().any(|c| c.starts_with("sasl")));
        assert!(with.iter().any(|c| c == "away-notify"));
        assert!(with.iter().any(|c| c == "message-tags"));
        assert!(with.iter().any(|c| c == "batch"));
        assert!(with.iter().any(|c| c == "draft/chathistory"));
        assert!(with.iter().any(|c| c == "account-tag"));
        assert!(with.iter().any(|c| c == "server-time"));
        assert!(with.iter().any(|c| c == "echo-message"));
        assert!(!with.iter().any(|c| c == "multi-prefix"));
        let with_no_hist = advertised_caps(true, false, false);
        assert!(!with_no_hist.iter().any(|c| c == "draft/chathistory"));
        let without = advertised_caps(false, false, false);
        assert!(without.iter().any(|c| c == "cap-notify"));
        assert!(without.iter().any(|c| c == "message-tags"));
        assert!(!without.iter().any(|c| c.starts_with("sasl")));
    }

    #[test]
    fn has_cap_is_case_insensitive() {
        let mut set = HashSet::new();
        set.insert("server-time".into());
        assert!(has_cap(&set, "SERVER-TIME"));
        assert!(!has_cap(&set, "message-tags"));
    }

    #[test]
    fn session_deadline_at_reg_vs_idle() {
        let start = Instant::now();
        let act = start + Duration::from_secs(5);
        assert!(
            session_deadline_at(false, start, act, None, Some(Duration::from_secs(1))).is_none()
        );
        let reg = session_deadline_at(
            false,
            start,
            act,
            Some(Duration::from_secs(10)),
            Some(Duration::from_secs(1)),
        );
        assert_eq!(reg, Some(start + Duration::from_secs(10)));
        let idle = session_deadline_at(
            true,
            start,
            act,
            Some(Duration::from_secs(10)),
            Some(Duration::from_secs(30)),
        );
        assert_eq!(idle, Some(act + Duration::from_secs(30)));
    }

    #[tokio::test]
    async fn read_line_outcome_complete_oversized_eof() {
        use tokio::io::BufReader;
        // Complete line
        let mut r = BufReader::new(std::io::Cursor::new(b"PING :x\r\n".to_vec()));
        let mut buf = Vec::new();
        assert!(matches!(
            read_line_outcome(&mut r, &mut buf, 64).await.unwrap(),
            LineOutcome::Complete
        ));
        assert!(buf.ends_with(b"\n"));
        buf.clear();
        assert!(matches!(
            read_line_outcome(&mut r, &mut buf, 64).await.unwrap(),
            LineOutcome::Eof
        ));

        // Oversized without newline
        let huge = vec![b'A'; 80];
        let mut r = BufReader::new(std::io::Cursor::new(huge));
        let mut buf = Vec::new();
        assert!(matches!(
            read_line_outcome(&mut r, &mut buf, 64).await.unwrap(),
            LineOutcome::Oversized
        ));
        assert!(buf.len() >= 64);
    }
}
