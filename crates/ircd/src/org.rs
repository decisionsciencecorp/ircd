//! Opt-in org-chat mode (`[org] enabled`; docs/protocol.md § Org mode).
//!
//! With the section off (the default) nothing here changes behavior: every
//! session hook receives `None` for the org account and returns early.
//!
//! With it on:
//!
//! - registration requires a SASL login, and the nick must equal the account
//!   name; a second connection of the same account replaces the first;
//! - channels are persistent: name, topic, `+n` / `+t` / `+i`, bans, member
//!   accounts, operator accounts, and invited accounts live in a SQLite file
//!   and are loaded at startup;
//! - `PRIVMSG` / `TAGMSG` to a configured but offline account is accepted and
//!   written to the event log (when it is on) with `target_account` set;
//! - a channel `PRIVMSG` tagged `+dsc/edit` is relayed and logged but not
//!   appended to channel history.
//!
//! Persistence keeps disk I/O off the session path: a hook clones one
//! channel's snapshot under the `Shared` lock and hands it to a dedicated
//! writer thread over an unbounded channel (`send` never blocks). The thread
//! owns the SQLite connection and applies snapshots in arrival order, which is
//! the order the lock was taken, so the last snapshot written is the latest.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{channel, sync_channel, Receiver, Sender, SyncSender};
use std::sync::Mutex;
use std::thread::JoinHandle;

use anyhow::{anyhow, bail, Context, Result};
use ircd_core::ascii_casefold;
use rusqlite::{params, Connection};
use tracing::warn;

use crate::config::AccountSection;
use crate::fs_perms::{ensure_private_dir, ensure_private_file};
use crate::state::{ChannelState, ClientId, Shared};

/// Client tag marking a channel or direct `PRIVMSG` as an edit of `<msgid>`.
pub const EDIT_TAG: &str = "+dsc/edit";
/// Client tag marking a `TAGMSG` as a delete of `<msgid>`.
pub const DELETE_TAG: &str = "+dsc/delete";
/// `QUIT` / `ERROR` reason when a newer connection of the same account wins.
pub const TAKEOVER_REASON: &str = "Session replaced by a new connection";

/// Durable account-level channel state. Empty unless org mode is on.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AccountSets {
    /// Accounts that joined and have not parted or been kicked.
    pub members: BTreeSet<String>,
    /// Accounts that receive `+o` whenever they join.
    pub ops: BTreeSet<String>,
    /// Accounts invited and not yet joined; admitted past `+i`.
    pub invites: BTreeSet<String>,
}

/// One channel as stored on disk.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PersistedChannel {
    pub name: String,
    pub topic: Option<String>,
    pub mode_n: bool,
    pub mode_t: bool,
    pub mode_i: bool,
    pub bans: BTreeSet<String>,
    pub accounts: AccountSets,
}

impl PersistedChannel {
    pub fn from_state(name: &str, ch: &ChannelState) -> Self {
        Self {
            name: name.to_string(),
            topic: ch.topic.clone(),
            mode_n: ch.mode_n,
            mode_t: ch.mode_t,
            mode_i: ch.mode_i,
            bans: ch.bans.iter().cloned().collect(),
            accounts: ch.accounts.clone(),
        }
    }

    /// Live channel state with no connected members; connections join live.
    pub fn into_state(self) -> ChannelState {
        ChannelState {
            topic: self.topic,
            mode_n: self.mode_n,
            mode_t: self.mode_t,
            mode_i: self.mode_i,
            bans: self.bans.into_iter().collect(),
            accounts: self.accounts,
            ..ChannelState::default()
        }
    }
}

type LoadReply = std::result::Result<Vec<PersistedChannel>, String>;

enum Op {
    Save(PersistedChannel),
    Load(SyncSender<LoadReply>),
}

const SCHEMA: &str = "
PRAGMA journal_mode=WAL;
PRAGMA synchronous=NORMAL;
CREATE TABLE IF NOT EXISTS org_channel (
    name TEXT PRIMARY KEY,
    topic TEXT,
    mode_n INTEGER NOT NULL,
    mode_t INTEGER NOT NULL,
    mode_i INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS org_channel_account (
    channel TEXT NOT NULL,
    account TEXT NOT NULL,
    role TEXT NOT NULL,
    PRIMARY KEY (channel, account, role)
);
CREATE TABLE IF NOT EXISTS org_channel_ban (
    channel TEXT NOT NULL,
    mask TEXT NOT NULL,
    PRIMARY KEY (channel, mask)
);";

const ROLE_MEMBER: &str = "member";
const ROLE_OP: &str = "op";
const ROLE_INVITE: &str = "invite";

/// Persistent channel store for org mode. One writer thread owns the file.
pub struct OrgStore {
    tx: Mutex<Option<Sender<Op>>>,
    thread: Option<JoinHandle<()>>,
    path: PathBuf,
}

impl std::fmt::Debug for OrgStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OrgStore")
            .field("path", &self.path)
            .finish()
    }
}

impl OrgStore {
    /// Open or create the store. Parent directory is created or forced to
    /// `0700`; a new file is created `0600`; an existing group- or
    /// world-accessible file is refused.
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            ensure_private_dir(parent)?;
        }
        if path.exists() {
            ensure_private_file(path)?;
        } else {
            fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)
                .with_context(|| format!("create {}", path.display()))?;
        }
        let db = Connection::open(path).with_context(|| format!("open {}", path.display()))?;
        db.execute_batch(SCHEMA)
            .with_context(|| format!("org schema {}", path.display()))?;
        let (tx, rx) = channel();
        let thread = std::thread::Builder::new()
            .name("ircd-org-store".into())
            .spawn(move || writer_loop(db, rx))
            .context("spawn org store writer")?;
        Ok(Self {
            tx: Mutex::new(Some(tx)),
            thread: Some(thread),
            path: path.to_path_buf(),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Queue a full snapshot of one channel. Never blocks. The writer thread
    /// replaces that channel's rows in one transaction.
    pub fn save(&self, channel: PersistedChannel) {
        if !self.send(Op::Save(channel)) {
            warn!(path = %self.path.display(), "org store writer stopped; change not persisted");
        }
    }

    /// Every persisted channel, in name order. Round-trips through the writer
    /// thread, so it also waits for every earlier [`Self::save`] to land.
    /// Blocking: startup and tests only.
    pub fn load(&self) -> Result<Vec<PersistedChannel>> {
        let (reply_tx, reply_rx) = sync_channel(1);
        if !self.send(Op::Load(reply_tx)) {
            bail!("org store writer stopped");
        }
        reply_rx
            .recv()
            .context("org store writer stopped")?
            .map_err(|e| anyhow!("org store load {}: {e}", self.path.display()))
    }

    fn send(&self, op: Op) -> bool {
        let guard = self.tx.lock().unwrap_or_else(|p| p.into_inner());
        guard
            .as_ref()
            .map(|tx| tx.send(op).is_ok())
            .unwrap_or(false)
    }
}

impl Drop for OrgStore {
    fn drop(&mut self) {
        // Closing the channel ends the writer loop after it drains.
        self.tx.get_mut().unwrap_or_else(|p| p.into_inner()).take();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn writer_loop(mut db: Connection, rx: Receiver<Op>) {
    while let Ok(op) = rx.recv() {
        match op {
            Op::Save(ch) => {
                if let Err(e) = save_channel(&mut db, &ch) {
                    warn!(channel = %ch.name, error = %e, "org store write failed");
                }
            }
            Op::Load(reply) => {
                let _ = reply.send(load_channels(&db).map_err(|e| e.to_string()));
            }
        }
    }
}

fn save_channel(db: &mut Connection, ch: &PersistedChannel) -> rusqlite::Result<()> {
    let tx = db.transaction()?;
    tx.execute(
        "INSERT OR REPLACE INTO org_channel (name, topic, mode_n, mode_t, mode_i)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![ch.name, ch.topic, ch.mode_n, ch.mode_t, ch.mode_i],
    )?;
    tx.execute(
        "DELETE FROM org_channel_account WHERE channel = ?1",
        params![ch.name],
    )?;
    tx.execute(
        "DELETE FROM org_channel_ban WHERE channel = ?1",
        params![ch.name],
    )?;
    {
        let mut account = tx.prepare_cached(
            "INSERT INTO org_channel_account (channel, account, role) VALUES (?1, ?2, ?3)",
        )?;
        for (role, set) in [
            (ROLE_MEMBER, &ch.accounts.members),
            (ROLE_OP, &ch.accounts.ops),
            (ROLE_INVITE, &ch.accounts.invites),
        ] {
            for name in set {
                account.execute(params![ch.name, name, role])?;
            }
        }
        let mut ban =
            tx.prepare_cached("INSERT INTO org_channel_ban (channel, mask) VALUES (?1, ?2)")?;
        for mask in &ch.bans {
            ban.execute(params![ch.name, mask])?;
        }
    }
    tx.commit()
}

fn load_channels(db: &Connection) -> rusqlite::Result<Vec<PersistedChannel>> {
    let mut out: BTreeMap<String, PersistedChannel> = BTreeMap::new();
    {
        let mut stmt = db.prepare("SELECT name, topic, mode_n, mode_t, mode_i FROM org_channel")?;
        let rows = stmt.query_map([], |r| {
            Ok(PersistedChannel {
                name: r.get(0)?,
                topic: r.get(1)?,
                mode_n: r.get(2)?,
                mode_t: r.get(3)?,
                mode_i: r.get(4)?,
                ..PersistedChannel::default()
            })
        })?;
        for row in rows {
            let ch = row?;
            out.insert(ch.name.clone(), ch);
        }
    }
    {
        let mut stmt = db.prepare("SELECT channel, account, role FROM org_channel_account")?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
            ))
        })?;
        for row in rows {
            let (chan, account, role) = row?;
            let Some(ch) = out.get_mut(&chan) else {
                continue;
            };
            let set = match role.as_str() {
                ROLE_MEMBER => &mut ch.accounts.members,
                ROLE_OP => &mut ch.accounts.ops,
                ROLE_INVITE => &mut ch.accounts.invites,
                _ => continue,
            };
            set.insert(account);
        }
    }
    {
        let mut stmt = db.prepare("SELECT channel, mask FROM org_channel_ban")?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
        for row in rows {
            let (chan, mask) = row?;
            if let Some(ch) = out.get_mut(&chan) {
                ch.bans.insert(mask);
            }
        }
    }
    Ok(out.into_values().collect())
}

// ---------------------------------------------------------------------------
// Session hooks. Each takes the *org account*: the session's SASL account when
// org mode is on, `None` otherwise ([`org_account`]). `None` keeps the legacy
// connection-only behavior.
// ---------------------------------------------------------------------------

/// The account org hooks should act on: `account` when org mode is on.
pub fn org_account(enabled: bool, account: Option<&str>) -> Option<&str> {
    account.filter(|a| enabled && !a.is_empty())
}

/// Queue the current state of `channel` for the store. No-op without a store
/// or channel. Call with the `Shared` lock held, right after the change.
pub fn persist(g: &Shared, channel: &str) {
    if let (Some(store), Some(ch)) = (g.org_store(), g.channel(channel)) {
        store.save(PersistedChannel::from_state(channel, ch));
    }
}

/// `+i` bypass: the account is already a member or has been invited.
pub fn admits_invite_only(ch: &ChannelState, account: Option<&str>) -> bool {
    account
        .map(|a| ch.accounts.members.contains(a) || ch.accounts.invites.contains(a))
        .unwrap_or(false)
}

/// Record a successful JOIN and decide channel-operator status.
///
/// Without an org account: legacy rule, op iff `first` member. With one: the
/// account becomes a member (its invite is used up); the account that
/// `created` the channel becomes an operator account; op iff the account is
/// an operator account.
pub fn join_grants_op(
    ch: &mut ChannelState,
    account: Option<&str>,
    created: bool,
    first: bool,
) -> bool {
    let Some(a) = account else {
        return first;
    };
    ch.accounts.members.insert(a.to_string());
    ch.accounts.invites.remove(a);
    if created {
        ch.accounts.ops.insert(a.to_string());
    }
    ch.accounts.ops.contains(a)
}

/// PART or KICK: the account stops being a member. Operator status is kept,
/// so an operator account that rejoins is opped again.
pub fn on_leave(ch: &mut ChannelState, account: Option<&str>) {
    if let Some(a) = account {
        ch.accounts.members.remove(a);
    }
}

/// `MODE +o` / `-o` on a connection: mirror it onto the operator accounts.
pub fn set_op(ch: &mut ChannelState, account: Option<&str>, op: bool) {
    if let Some(a) = account {
        if op {
            ch.accounts.ops.insert(a.to_string());
        } else {
            ch.accounts.ops.remove(a);
        }
    }
}

/// INVITE: remember the account so it passes `+i` later, even after reconnect.
pub fn on_invite(ch: &mut ChannelState, account: Option<&str>) {
    if let Some(a) = account {
        ch.accounts.invites.insert(a.to_string());
    }
}

/// Whether `viewer` may see that `ch` exists (LIST, CHATHISTORY TARGETS).
/// `None` (org mode off) sees everything, as before.
pub fn visible_to(ch: &ChannelState, viewer: Option<&str>) -> bool {
    viewer.is_none() || !ch.mode_i || admits_invite_only(ch, viewer)
}

/// LIST rows, without `+i` channels the viewer is neither a member of nor
/// invited to.
pub fn list_rows(
    g: &Shared,
    filter: Option<&str>,
    viewer: Option<&str>,
) -> Vec<(String, usize, String)> {
    let mut rows = g.list_rows(filter);
    if viewer.is_some() {
        rows.retain(|(name, _, _)| {
            g.channel(name)
                .map(|ch| visible_to(ch, viewer))
                .unwrap_or(false)
        });
    }
    rows
}

/// CHATHISTORY TARGETS filter. Legacy: channels this connection is on. Org
/// mode: also channels the account is a member of (it reconnected and has not
/// rejoined yet), never a `+i` channel it may not see.
pub fn history_target_visible(
    g: &Shared,
    channel: &str,
    joined: &HashSet<String>,
    viewer: Option<&str>,
) -> bool {
    let Some(account) = viewer else {
        return joined.contains(channel);
    };
    g.channel(channel)
        .map(|ch| {
            visible_to(ch, viewer)
                && (joined.contains(channel) || ch.accounts.members.contains(account))
        })
        .unwrap_or(false)
}

/// Canonical name of the configured account matching `name` (ASCII
/// case-insensitive).
pub fn configured_account<'a>(accounts: &'a [AccountSection], name: &str) -> Option<&'a str> {
    accounts
        .iter()
        .find(|a| a.name.eq_ignore_ascii_case(name))
        .map(|a| a.name.as_str())
}

/// Offline direct message: when org mode and the event log are both on and
/// `target` names a configured account, the account to record as
/// `target_account`. `None` means "unknown target" (`401`).
pub fn offline_dm_account(
    enabled: bool,
    log_on: bool,
    accounts: &[AccountSection],
    target: &str,
) -> Option<String> {
    if !(enabled && log_on) {
        return None;
    }
    configured_account(accounts, target).map(str::to_string)
}

/// Whether the raw inbound tag block carries `key` (with or without a value).
pub fn has_client_tag(tags: Option<&str>, key: &str) -> bool {
    tags.map(|block| {
        block
            .split(';')
            .any(|part| part.split_once('=').map(|(k, _)| k).unwrap_or(part) == key)
    })
    .unwrap_or(false)
}

/// A `PRIVMSG` carrying `+dsc/edit` in org mode: relayed and logged, never
/// appended to channel history.
pub fn is_edit(enabled: bool, tags: Option<&str>) -> bool {
    enabled && has_client_tag(tags, EDIT_TAG)
}

/// Org-mode registration gate outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegCheck {
    Ready,
    /// No SASL login yet: refuse with `ERROR`.
    NeedSasl,
    /// Logged in, but the nick is not the account name (carried here).
    NickMismatch(String),
}

pub fn registration_check(account: Option<&str>, nick: &str) -> RegCheck {
    match account {
        None => RegCheck::NeedSasl,
        Some(a) if nick.eq_ignore_ascii_case(a) => RegCheck::Ready,
        Some(a) => RegCheck::NickMismatch(a.to_string()),
    }
}

/// `432` text for a nick that is not the account name.
pub fn nick_mismatch_reason(account: &str) -> String {
    format!("Nickname must match your account name ({account})")
}

/// `NICK` in org mode: `Some(reason)` when a logged-in client asks for a nick
/// other than its account name. Before SASL the nick is checked at
/// registration instead.
pub fn nick_refusal(account: Option<&str>, nick: &str) -> Option<String> {
    match registration_check(account, nick) {
        RegCheck::NickMismatch(a) => Some(nick_mismatch_reason(&a)),
        _ => None,
    }
}

/// Result of binding a nick at org-mode registration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NickClaim {
    /// Bound; `evicted` is the older connection of the same account, if any.
    Claimed { evicted: Option<ClientId> },
    /// Held by a connection of another account (`433`).
    Taken,
}

/// Bind `nick` to `conn_id`. If another connection of the same `account`
/// holds it (a browser reload), that connection is disconnected first.
pub fn claim_nick(g: &mut Shared, conn_id: ClientId, nick: &str, account: &str) -> NickClaim {
    let mut evicted = None;
    if let Some(holder) = g.nick_id(&ascii_casefold(nick)) {
        if holder != conn_id {
            let same_account = g
                .account_name(holder)
                .map(|a| a.eq_ignore_ascii_case(account))
                .unwrap_or(false);
            if !same_account {
                return NickClaim::Taken;
            }
            evict(g, holder, TAKEOVER_REASON);
            evicted = Some(holder);
        }
    }
    g.set_nick(conn_id, nick.to_string());
    NickClaim::Claimed { evicted }
}

/// Disconnect `victim` now, under the caller's lock: channel peers get one
/// `QUIT`, the victim gets `ERROR` (its session closes on it), and its nick,
/// live memberships, and outbox are released. Account membership is kept.
fn evict(g: &mut Shared, victim: ClientId, reason: &str) {
    let nick = g.display_nick(victim).unwrap_or("*").to_string();
    let user = g.username(victim).unwrap_or("user").to_string();
    let quit = format!(":{nick}!{user}@dsc.local QUIT :{reason}\r\n");
    let chans = g.channels_containing(victim);
    let mut peers = HashSet::new();
    for chan in &chans {
        peers.extend(g.channel_member_ids(chan, victim));
    }
    let peers: Vec<ClientId> = peers.into_iter().collect();
    let _ = g.fanout_ids(&peers, &quit);
    let error = format!("ERROR :Closing Link: {nick} ({reason})\r\n");
    let _ = g.fanout_ids(&[victim], &error);
    for chan in &chans {
        if let Some(ch) = g.channel_mut(chan) {
            ch.remove_member(victim);
        }
    }
    let _ = g.clear_nick(victim);
    g.unregister_outbox(victim);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::Arc;
    use tokio::sync::mpsc;

    fn acct(name: &str) -> AccountSection {
        AccountSection {
            name: name.into(),
            password: "pw".into(),
        }
    }

    fn org_cfg() -> Arc<Config> {
        let mut cfg = Config::default();
        cfg.org.enabled = true;
        cfg.accounts = vec![acct("alice"), acct("bob")];
        Arc::new(cfg)
    }

    fn sample(name: &str) -> PersistedChannel {
        let mut ch = PersistedChannel {
            name: name.into(),
            topic: Some("plans".into()),
            mode_n: true,
            mode_t: false,
            mode_i: true,
            ..PersistedChannel::default()
        };
        ch.bans.insert("spam!*@*".into());
        ch.accounts.members.insert("alice".into());
        ch.accounts.members.insert("bob".into());
        ch.accounts.ops.insert("alice".into());
        ch.accounts.invites.insert("carol".into());
        ch
    }

    #[test]
    fn store_round_trips_and_survives_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("data").join("org.sqlite3");
        let store = OrgStore::open(&path).unwrap();
        assert_eq!(store.path(), path.as_path());
        assert!(format!("{store:?}").contains("org.sqlite3"));
        assert!(store.load().unwrap().is_empty());

        store.save(sample("#lab"));
        let mut empty = PersistedChannel {
            name: "#empty".into(),
            ..PersistedChannel::default()
        };
        store.save(empty.clone());
        assert_eq!(store.load().unwrap(), vec![empty.clone(), sample("#lab")]);

        // A later snapshot replaces every row of that channel.
        let mut changed = sample("#lab");
        changed.topic = None;
        changed.bans.clear();
        changed.accounts.members.remove("bob");
        changed.accounts.invites.clear();
        store.save(changed.clone());
        empty.mode_t = true;
        store.save(empty.clone());
        drop(store);

        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let dmode = fs::metadata(path.parent().unwrap())
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dmode, 0o700);

        let store = OrgStore::open(&path).unwrap();
        assert_eq!(store.load().unwrap(), vec![empty, changed]);
    }

    #[test]
    fn store_refuses_loose_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("org.sqlite3");
        fs::write(&path, b"").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        let err = OrgStore::open(&path).unwrap_err();
        assert!(format!("{err:#}").contains("group/world"), "{err:#}");
    }

    #[test]
    fn load_skips_rows_of_unknown_channels_and_roles() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("org.sqlite3");
        drop(OrgStore::open(&path).unwrap());
        {
            let db = Connection::open(&path).unwrap();
            db.execute_batch(
                "INSERT INTO org_channel VALUES ('#a', NULL, 1, 1, 0);
                 INSERT INTO org_channel_account VALUES ('#a', 'alice', 'weird');
                 INSERT INTO org_channel_account VALUES ('#gone', 'alice', 'member');
                 INSERT INTO org_channel_ban VALUES ('#gone', 'x');",
            )
            .unwrap();
        }
        let store = OrgStore::open(&path).unwrap();
        let got = store.load().unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].name, "#a");
        assert_eq!(got[0].accounts, AccountSets::default());
        assert!(got[0].bans.is_empty());
    }

    #[test]
    fn closed_store_reports_and_drops_writes() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = OrgStore::open(&dir.path().join("org.sqlite3")).unwrap();
        store.tx.get_mut().unwrap().take();
        store.save(sample("#x")); // logged, not panicking
        let err = store.load().unwrap_err().to_string();
        assert!(err.contains("stopped"), "{err}");
    }

    #[test]
    fn snapshot_state_round_trip() {
        let mut ch = ChannelState::default();
        ch.members.insert(7);
        ch.ops.insert(7);
        ch.topic = Some("t".into());
        ch.mode_i = true;
        ch.bans.insert("m".into());
        ch.accounts.members.insert("alice".into());
        let snap = PersistedChannel::from_state("#c", &ch);
        assert_eq!(snap.name, "#c");
        let back = snap.clone().into_state();
        assert!(back.members.is_empty(), "connections are not persisted");
        assert!(back.ops.is_empty());
        assert_eq!(back.topic.as_deref(), Some("t"));
        assert!(back.mode_n && back.mode_t && back.mode_i);
        assert!(back.bans.contains("m"));
        assert_eq!(PersistedChannel::from_state("#c", &back), snap);
    }

    #[test]
    fn account_hooks_are_noops_without_org_account() {
        assert_eq!(org_account(false, Some("alice")), None);
        assert_eq!(org_account(true, Some("")), None);
        assert_eq!(org_account(true, None), None);
        assert_eq!(org_account(true, Some("alice")), Some("alice"));

        let mut ch = ChannelState::default();
        assert!(join_grants_op(&mut ch, None, true, true));
        assert!(!join_grants_op(&mut ch, None, false, false));
        on_leave(&mut ch, None);
        set_op(&mut ch, None, true);
        on_invite(&mut ch, None);
        assert_eq!(ch.accounts, AccountSets::default());
        assert!(!admits_invite_only(&ch, None));
        ch.mode_i = true;
        assert!(visible_to(&ch, None));
    }

    #[test]
    fn join_leave_op_invite_rules() {
        let mut ch = ChannelState::default();
        // Creator becomes the operator account.
        assert!(join_grants_op(&mut ch, Some("alice"), true, true));
        // A non-operator account is not opped, even on an empty channel.
        assert!(!join_grants_op(&mut ch, Some("bob"), false, true));
        assert!(ch.accounts.members.contains("bob"));
        on_leave(&mut ch, Some("alice"));
        assert!(!ch.accounts.members.contains("alice"));
        assert!(ch.accounts.ops.contains("alice"), "op account kept");
        assert!(join_grants_op(&mut ch, Some("alice"), false, false));

        set_op(&mut ch, Some("bob"), true);
        assert!(ch.accounts.ops.contains("bob"));
        set_op(&mut ch, Some("bob"), false);
        assert!(!ch.accounts.ops.contains("bob"));

        ch.mode_i = true;
        assert!(admits_invite_only(&ch, Some("bob")), "member");
        assert!(!admits_invite_only(&ch, Some("carol")));
        assert!(!visible_to(&ch, Some("carol")));
        on_invite(&mut ch, Some("carol"));
        assert!(admits_invite_only(&ch, Some("carol")), "invited");
        assert!(visible_to(&ch, Some("carol")));
        assert!(!join_grants_op(&mut ch, Some("carol"), false, false));
        assert!(!ch.accounts.invites.contains("carol"), "invite used up");
        ch.mode_i = false;
        assert!(visible_to(&ch, Some("dave")));
    }

    #[test]
    fn list_and_history_targets_hide_invite_only() {
        let mut s = Shared::new(org_cfg(), None);
        s.channel_or_default("#open".into());
        let secret = s.channel_or_default("#secret".into());
        secret.mode_i = true;
        secret.accounts.members.insert("alice".into());
        secret.accounts.invites.insert("bob".into());

        let names = |rows: Vec<(String, usize, String)>| -> Vec<String> {
            rows.into_iter().map(|r| r.0).collect()
        };
        assert_eq!(names(list_rows(&s, None, None)), ["#open", "#secret"]);
        assert_eq!(names(list_rows(&s, None, Some("carol"))), ["#open"]);
        assert_eq!(
            names(list_rows(&s, None, Some("bob"))),
            ["#open", "#secret"]
        );
        assert_eq!(
            names(list_rows(&s, Some("#secret"), Some("alice"))),
            ["#secret"]
        );

        let mut joined = HashSet::new();
        joined.insert("#open".to_string());
        assert!(history_target_visible(&s, "#open", &joined, None));
        assert!(!history_target_visible(&s, "#secret", &joined, None));
        assert!(history_target_visible(
            &s,
            "#secret",
            &joined,
            Some("alice")
        ));
        assert!(!history_target_visible(&s, "#secret", &joined, Some("bob")));
        assert!(!history_target_visible(
            &s,
            "#secret",
            &joined,
            Some("carol")
        ));
        assert!(history_target_visible(&s, "#open", &joined, Some("carol")));
        assert!(!history_target_visible(&s, "#gone", &joined, Some("carol")));
        joined.insert("#secret".to_string());
        assert!(!history_target_visible(
            &s,
            "#secret",
            &joined,
            Some("carol")
        ));
    }

    #[test]
    fn account_lookup_offline_dm_and_tags() {
        let accounts = vec![acct("Alice"), acct("bob")];
        assert_eq!(configured_account(&accounts, "ALICE"), Some("Alice"));
        assert_eq!(configured_account(&accounts, "ghost"), None);
        assert_eq!(
            offline_dm_account(true, true, &accounts, "BOB").as_deref(),
            Some("bob")
        );
        assert_eq!(offline_dm_account(true, true, &accounts, "ghost"), None);
        assert_eq!(offline_dm_account(true, false, &accounts, "bob"), None);
        assert_eq!(offline_dm_account(false, true, &accounts, "bob"), None);

        assert!(has_client_tag(Some("+dsc/edit=dsc4"), EDIT_TAG));
        assert!(has_client_tag(Some("label=x;+dsc/edit"), EDIT_TAG));
        assert!(!has_client_tag(
            Some("+dsc/editx=1;+dsc/delete=2"),
            EDIT_TAG
        ));
        assert!(has_client_tag(Some("+dsc/delete=2"), DELETE_TAG));
        assert!(!has_client_tag(None, EDIT_TAG));
        assert!(is_edit(true, Some("+dsc/edit=dsc4")));
        assert!(!is_edit(false, Some("+dsc/edit=dsc4")));
        assert!(!is_edit(true, Some("+draft/reply=dsc4")));
    }

    #[test]
    fn registration_and_nick_rules() {
        assert_eq!(registration_check(None, "alice"), RegCheck::NeedSasl);
        assert_eq!(registration_check(Some("alice"), "ALICE"), RegCheck::Ready);
        assert_eq!(
            registration_check(Some("alice"), "bob"),
            RegCheck::NickMismatch("alice".into())
        );
        assert_eq!(nick_refusal(None, "bob"), None);
        assert_eq!(nick_refusal(Some("alice"), "Alice"), None);
        let reason = nick_refusal(Some("alice"), "bob").unwrap();
        assert!(reason.contains("account name (alice)"), "{reason}");
    }

    #[tokio::test]
    async fn claim_nick_evicts_same_account_only() {
        let mut s = Shared::new(org_cfg(), None);
        let (old_tx, mut old_rx) = mpsc::channel(8);
        let (peer_tx, mut peer_rx) = mpsc::channel(8);
        s.register_outbox(1, old_tx);
        s.register_outbox(2, peer_tx);
        s.set_nick(1, "alice".into());
        s.set_account(1, "alice".into());
        s.set_username(1, "a".into());
        s.set_nick(2, "bob".into());
        s.set_account(2, "bob".into());
        for id in [1, 2] {
            s.channel_or_default("#lab".into()).members.insert(id);
        }
        s.channel_mut("#lab").unwrap().ops.insert(1);

        // A different account cannot take "bob".
        assert_eq!(claim_nick(&mut s, 3, "bob", "alice"), NickClaim::Taken);
        assert_eq!(s.nick_id("bob"), Some(2));

        // Same account (any case) replaces the stale connection.
        assert_eq!(
            claim_nick(&mut s, 3, "Alice", "ALICE"),
            NickClaim::Claimed { evicted: Some(1) }
        );
        assert_eq!(s.nick_id("alice"), Some(3));
        assert_eq!(s.display_nick(3), Some("Alice"));
        assert_eq!(s.display_nick(1), None);
        assert_eq!(s.account_name(1), None);
        let ch = s.channel("#lab").unwrap();
        assert!(!ch.members.contains(&1) && !ch.ops.contains(&1));
        assert_eq!(
            &*peer_rx.try_recv().unwrap(),
            ":alice!a@dsc.local QUIT :Session replaced by a new connection\r\n"
        );
        let err = old_rx.try_recv().unwrap();
        assert!(err.starts_with("ERROR :Closing Link: alice ("), "{err}");
        // Outbox released: the old session sees end-of-stream after ERROR.
        assert!(old_rx.recv().await.is_none());

        // Free nick, or one already held by this connection: no eviction.
        assert_eq!(
            claim_nick(&mut s, 4, "carol", "carol"),
            NickClaim::Claimed { evicted: None }
        );
        assert_eq!(
            claim_nick(&mut s, 4, "carol", "carol"),
            NickClaim::Claimed { evicted: None }
        );
    }

    #[test]
    fn persist_queues_snapshot_only_with_store() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(OrgStore::open(&dir.path().join("org.sqlite3")).unwrap());
        let mut s = Shared::new(org_cfg(), None);
        s.channel_or_default("#a".into()).topic = Some("x".into());
        persist(&s, "#a"); // no store attached yet: nothing
        assert!(store.load().unwrap().is_empty());
        s.set_org_store(Some(Arc::clone(&store))).unwrap();
        persist(&s, "#missing");
        persist(&s, "#a");
        let got = store.load().unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].topic.as_deref(), Some("x"));
    }
}
