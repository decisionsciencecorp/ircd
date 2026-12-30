//! Opt-in org-chat mode (`[org] enabled`; docs/protocol.md § Org mode).
//!
//! With the section off (the default) nothing here changes behavior: every
//! session hook receives `None` for the org account and returns early.
//!
//! With it on:
//!
//! - registration requires a SASL login, and the nick must equal the account
//!   name; several connections of one account may be signed in at once and
//!   share that nick ([`claim_nick`], [`join_sibling_channels`]);
//! - channels are persistent: name, topic, `+n` / `+t` / `+i`, the archived
//!   flag (`+A`, read-only), bans, member accounts, operator accounts, and
//!   invited accounts live in a SQLite file and are loaded at startup;
//! - a channel operator may `KICK` a member account that is offline
//!   ([`offline_kick_account`]);
//! - `PRIVMSG` / `TAGMSG` to a configured but offline account is accepted and
//!   written to the event log (when it is on) with `target_account` set;
//! - a channel `PRIVMSG` tagged `+dsc/edit` is relayed and logged but not
//!   appended to channel history;
//! - with `session_secret_file` set, SASL PLAIN also accepts an HMAC session
//!   ticket in place of the password ([`SessionKey`], [`ticket_login`]);
//! - a channel operator may `RENAME` a channel (IRCv3 `draft/channel-rename`,
//!   [`check_rename`], [`rename`]); old names stay reserved and redirect
//!   `JOIN` ([`join_redirect`]).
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
use ircd_core::{ascii_casefold, valid_channel_name};
use rusqlite::{params, Connection};
use tracing::{info, warn};

use crate::config::AccountSection;
use crate::fs_perms::{ensure_private_dir, ensure_private_file, read_private_file};
use crate::state::{ChannelState, ClientId, NamesThin, Shared};

/// Client tag marking a channel or direct `PRIVMSG` as an edit of `<msgid>`.
pub const EDIT_TAG: &str = "+dsc/edit";
/// Client tag marking a `TAGMSG` as a delete of `<msgid>`.
pub const DELETE_TAG: &str = "+dsc/delete";
/// Group direct message channels: never renamed, on either side of a `RENAME`.
pub const GDM_PREFIX: &str = "#gdm-";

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
    /// `+A`: read-only. Column `org_channel.archived`.
    pub archived: bool,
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
            archived: ch.archived,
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
            archived: self.archived,
            bans: self.bans.into_iter().collect(),
            accounts: self.accounts,
            ..ChannelState::default()
        }
    }
}

type LoadReply = std::result::Result<Vec<PersistedChannel>, String>;

type AliasReply = std::result::Result<Vec<(String, String)>, String>;

enum Op {
    Save(PersistedChannel),
    /// Channel `old` is now `channel.name`: rows and aliases in one transaction.
    Rename {
        old: String,
        channel: PersistedChannel,
    },
    Load(SyncSender<LoadReply>),
    LoadAliases(SyncSender<AliasReply>),
}

const SCHEMA: &str = "
PRAGMA journal_mode=WAL;
PRAGMA synchronous=NORMAL;
CREATE TABLE IF NOT EXISTS org_channel (
    name TEXT PRIMARY KEY,
    topic TEXT,
    mode_n INTEGER NOT NULL,
    mode_t INTEGER NOT NULL,
    mode_i INTEGER NOT NULL,
    archived INTEGER NOT NULL DEFAULT 0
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
);
CREATE TABLE IF NOT EXISTS org_channel_alias (
    old_key TEXT PRIMARY KEY,
    channel TEXT NOT NULL
);";

/// Add `org_channel.archived` to a store created before it existed. SQLite has
/// no `ADD COLUMN IF NOT EXISTS`, so look first.
fn migrate(db: &Connection) -> rusqlite::Result<()> {
    let has_archived = db
        .prepare("SELECT 1 FROM pragma_table_info('org_channel') WHERE name = 'archived'")?
        .exists([])?;
    if !has_archived {
        db.execute_batch(
            "ALTER TABLE org_channel ADD COLUMN archived INTEGER NOT NULL DEFAULT 0;",
        )?;
    }
    Ok(())
}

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
        migrate(&db).with_context(|| format!("org schema migrate {}", path.display()))?;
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

    /// Queue a rename: `old`'s rows are replaced by `channel` (whose `name`
    /// is the new name) and the old name is reserved for it, all in one
    /// SQLite transaction. Never blocks.
    pub fn rename(&self, old: &str, channel: PersistedChannel) {
        let op = Op::Rename {
            old: old.to_string(),
            channel,
        };
        if !self.send(op) {
            warn!(path = %self.path.display(), "org store writer stopped; rename not persisted");
        }
    }

    /// Reserved old names: `(casefolded old name, current channel name)`, in
    /// key order. Blocking like [`Self::load`].
    pub fn load_aliases(&self) -> Result<Vec<(String, String)>> {
        let (reply_tx, reply_rx) = sync_channel(1);
        if !self.send(Op::LoadAliases(reply_tx)) {
            bail!("org store writer stopped");
        }
        reply_rx
            .recv()
            .context("org store writer stopped")?
            .map_err(|e| anyhow!("org store load aliases {}: {e}", self.path.display()))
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
            Op::Rename { old, channel } => {
                if let Err(e) = rename_channel(&mut db, &old, &channel) {
                    warn!(channel = %old, new = %channel.name, error = %e, "org store rename failed");
                }
            }
            Op::Load(reply) => {
                let _ = reply.send(load_channels(&db).map_err(|e| e.to_string()));
            }
            Op::LoadAliases(reply) => {
                let _ = reply.send(load_aliases(&db).map_err(|e| e.to_string()));
            }
        }
    }
}

fn save_channel(db: &mut Connection, ch: &PersistedChannel) -> rusqlite::Result<()> {
    let tx = db.transaction()?;
    write_channel(&tx, ch)?;
    tx.commit()
}

/// Replace every row of `ch.name` with `ch`. Runs inside the caller's
/// transaction.
fn write_channel(tx: &Connection, ch: &PersistedChannel) -> rusqlite::Result<()> {
    tx.execute(
        "INSERT OR REPLACE INTO org_channel (name, topic, mode_n, mode_t, mode_i, archived)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            ch.name,
            ch.topic,
            ch.mode_n,
            ch.mode_t,
            ch.mode_i,
            ch.archived
        ],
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
    Ok(())
}

/// One transaction: drop `old`'s rows, write `ch` under its new name, and
/// update the reserved names exactly as [`Shared::rename_channel`] does in
/// memory (aliases of `old` follow it, the new name stops being reserved, the
/// old name becomes reserved for the channel).
fn rename_channel(db: &mut Connection, old: &str, ch: &PersistedChannel) -> rusqlite::Result<()> {
    let tx = db.transaction()?;
    for table in ["org_channel_account", "org_channel_ban"] {
        tx.execute(
            &format!("DELETE FROM {table} WHERE channel = ?1"),
            params![old],
        )?;
    }
    tx.execute("DELETE FROM org_channel WHERE name = ?1", params![old])?;
    write_channel(&tx, ch)?;
    tx.execute(
        "UPDATE org_channel_alias SET channel = ?2 WHERE channel = ?1",
        params![old, ch.name],
    )?;
    tx.execute(
        "DELETE FROM org_channel_alias WHERE old_key = ?1",
        params![ascii_casefold(&ch.name)],
    )?;
    tx.execute(
        "INSERT OR REPLACE INTO org_channel_alias (old_key, channel) VALUES (?1, ?2)",
        params![ascii_casefold(old), ch.name],
    )?;
    tx.commit()
}

fn load_aliases(db: &Connection) -> rusqlite::Result<Vec<(String, String)>> {
    let mut stmt = db.prepare("SELECT old_key, channel FROM org_channel_alias ORDER BY old_key")?;
    let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}

fn load_channels(db: &Connection) -> rusqlite::Result<Vec<PersistedChannel>> {
    let mut out: BTreeMap<String, PersistedChannel> = BTreeMap::new();
    {
        let mut stmt =
            db.prepare("SELECT name, topic, mode_n, mode_t, mode_i, archived FROM org_channel")?;
        let rows = stmt.query_map([], |r| {
            Ok(PersistedChannel {
                name: r.get(0)?,
                topic: r.get(1)?,
                mode_n: r.get(2)?,
                mode_t: r.get(3)?,
                mode_i: r.get(4)?,
                archived: r.get(5)?,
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

/// Org mode JOIN, right after the joiner entered `ch`: the account's other
/// live connections (`siblings`) follow it in, as operators when `op`, up to
/// `limit` members. Returns whether one of them was already in the channel
/// (then peers already see the nick and get no `JOIN`), and the ones added.
pub fn join_siblings(
    ch: &mut ChannelState,
    siblings: &[ClientId],
    op: bool,
    limit: usize,
) -> (bool, Vec<ClientId>) {
    let present = siblings.iter().any(|s| ch.members.contains(s));
    let mut added = Vec::new();
    for s in siblings {
        if ch.members.contains(s) || ch.members.len() >= limit {
            continue;
        }
        ch.members.insert(*s);
        ch.invites.remove(s);
        if op {
            ch.ops.insert(*s);
        }
        added.push(*s);
    }
    (present, added)
}

/// PART or KICK: the account stops being a member. Operator status is kept,
/// so an operator account that rejoins is opped again.
pub fn on_leave(ch: &mut ChannelState, account: Option<&str>) {
    if let Some(a) = account {
        ch.accounts.members.remove(a);
    }
}

/// `KICK #c <account>` in org mode when no connection holds that nick: the
/// canonical configured account to kick, if it is a member account of `ch`.
/// `None` (org off, unknown account, not a member) keeps the `441` reply.
/// Call only after the live-nick lookup failed.
pub fn offline_kick_account(
    enabled: bool,
    ch: &ChannelState,
    accounts: &[AccountSection],
    target: &str,
) -> Option<String> {
    if !enabled {
        return None;
    }
    configured_account(accounts, target)
        .filter(|a| ch.accounts.members.contains(*a))
        .map(str::to_string)
}

/// Offline KICK: the account stops being a member and loses its operator
/// account, so a later JOIN (if `+i` allows it) is not opped. Returns whether
/// it was a member.
pub fn on_offline_kick(ch: &mut ChannelState, account: &str) -> bool {
    ch.accounts.ops.remove(account);
    ch.accounts.invites.remove(account);
    ch.accounts.members.remove(account)
}

/// Whether a `PRIVMSG` / `NOTICE` / `TAGMSG` to `ch` must be refused with
/// `404` because the channel is archived (`+A`). Never true with org off.
pub fn send_blocked(ch: &ChannelState) -> bool {
    ch.archived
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

/// A `#gdm-…` group direct message channel (ASCII case-insensitive prefix).
pub fn is_gdm(name: &str) -> bool {
    name.get(..GDM_PREFIX.len())
        .is_some_and(|p| p.eq_ignore_ascii_case(GDM_PREFIX))
}

/// One `RENAME <old> <new>` request, as checked by [`check_rename`].
#[derive(Debug, Clone, Copy)]
pub struct RenameRequest<'a> {
    pub conn_id: ClientId,
    /// IRC operator (`OPER`): may rename like a channel op, but must be on it.
    pub is_oper: bool,
    /// The requester's account ([`org_account`]).
    pub viewer: Option<&'a str>,
    pub old: &'a str,
    pub new: &'a str,
    pub max_channel_length: usize,
}

/// Why a `RENAME` was refused. Checked in this order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RenameError {
    /// `403`: no channel `old`, or one the requester may not see.
    NoSuchChannel,
    /// `442`
    NotOnChannel,
    /// `482`
    NotOperator,
    /// `FAIL RENAME CANNOT_RENAME`, with the description.
    CannotRename(&'static str),
    /// `FAIL RENAME CHANNEL_NAME_IN_USE`
    InUse,
}

/// Decide a `RENAME`. Call with the `Shared` lock held and, on `Ok`, apply it
/// under the same lock with [`rename`].
pub fn check_rename(g: &Shared, r: &RenameRequest<'_>) -> Result<(), RenameError> {
    let Some(ch) = g.channel(r.old) else {
        return Err(RenameError::NoSuchChannel);
    };
    let member = ch.members.contains(&r.conn_id);
    if !member && !visible_to(ch, r.viewer) {
        return Err(RenameError::NoSuchChannel);
    }
    if !member {
        return Err(RenameError::NotOnChannel);
    }
    if !(r.is_oper || ch.is_op(r.conn_id)) {
        return Err(RenameError::NotOperator);
    }
    if is_gdm(r.old) || is_gdm(r.new) {
        return Err(RenameError::CannotRename(
            "Group direct message channels cannot be renamed",
        ));
    }
    if ch.archived {
        return Err(RenameError::CannotRename(
            "Archived channels cannot be renamed",
        ));
    }
    if !valid_channel_name(r.new, r.max_channel_length) {
        return Err(RenameError::CannotRename("Invalid channel name"));
    }
    if r.new == r.old {
        return Err(RenameError::CannotRename(
            "The channel already has that name",
        ));
    }
    if g.rename_target_taken(r.new, r.old) {
        return Err(RenameError::InUse);
    }
    Ok(())
}

/// Apply a checked rename under the `Shared` lock: move the live channel,
/// reserve the old name, and queue the store transaction.
pub fn rename(g: &mut Shared, old: &str, new: &str) -> bool {
    if !g.rename_channel(old, new) {
        return false;
    }
    if let (Some(store), Some(ch)) = (g.org_store(), g.channel(new)) {
        store.rename(old, PersistedChannel::from_state(new, ch));
    }
    true
}

/// `JOIN` of a reserved old name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JoinRedirect {
    /// The channel is now called this, and the joiner may see it.
    Renamed(String),
    /// The joiner may not see the channel: answer `403` as for a free name
    /// that cannot be created, so the old name is neither leaked nor taken.
    Hidden,
}

/// `None` when `chan` exists or was never renamed away; then `JOIN` behaves
/// as before.
pub fn join_redirect(g: &Shared, chan: &str, viewer: Option<&str>) -> Option<JoinRedirect> {
    if g.has_channel(chan) {
        return None;
    }
    let target = g.renamed_to(chan)?;
    let ch = g.channel(target)?;
    Some(if visible_to(ch, viewer) {
        JoinRedirect::Renamed(target.to_string())
    } else {
        JoinRedirect::Hidden
    })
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
    /// Bound. `others` is how many other live connections of the same
    /// account already held it; they stay connected and share the nick.
    Claimed { others: usize },
    /// Held by a connection of another account (`433`).
    Taken,
}

/// Bind `nick` to `conn_id`. Connections of the same `account` that already
/// hold it (another device, a browser reload whose old socket has not timed
/// out yet) keep it too: nobody is disconnected. A holder of any other
/// account makes the nick [`NickClaim::Taken`].
pub fn claim_nick(g: &mut Shared, conn_id: ClientId, nick: &str, account: &str) -> NickClaim {
    let mut others = 0;
    for holder in g.nick_ids(&ascii_casefold(nick)) {
        if holder == conn_id {
            continue;
        }
        let same_account = g
            .account_name(holder)
            .map(|a| a.eq_ignore_ascii_case(account))
            .unwrap_or(false);
        if !same_account {
            return NickClaim::Taken;
        }
        others += 1;
    }
    g.share_nick(conn_id, nick.to_string());
    NickClaim::Claimed { others }
}

/// One channel a newly registered connection joined because another
/// connection of its account was already in it ([`join_sibling_channels`]).
#[derive(Debug, Clone)]
pub struct SiblingJoin {
    pub channel: String,
    pub topic: Option<String>,
    pub names: NamesThin,
}

/// Org mode, right after [`claim_nick`] under the same lock: add `conn_id`
/// to every channel that another live connection of its account is in, as
/// an operator where one of them is. Peers see no `JOIN` (the nick is
/// already there) and nothing is persisted or logged (account membership is
/// unchanged). The caller sends each returned channel's `JOIN`, topic, and
/// `NAMES` to the new connection only. Channels at `max_members_per_channel`
/// are skipped. In name order.
pub fn join_sibling_channels(g: &mut Shared, conn_id: ClientId) -> Vec<SiblingJoin> {
    let siblings = g.nick_siblings(conn_id);
    let mut wanted: BTreeMap<String, bool> = BTreeMap::new();
    for s in &siblings {
        for chan in g.channels_containing(*s) {
            let op = g.channel(&chan).map(|c| c.is_op(*s)).unwrap_or(false);
            *wanted.entry(chan).or_insert(false) |= op;
        }
    }
    let limit = g.config().limits.max_members_per_channel;
    let mut out = Vec::with_capacity(wanted.len());
    for (chan, op) in wanted {
        let topic = match g.channel_mut(&chan) {
            Some(ch) if ch.members.contains(&conn_id) => continue,
            Some(ch) if ch.members.len() >= limit => continue,
            Some(ch) => {
                ch.members.insert(conn_id);
                ch.invites.remove(&conn_id);
                if op {
                    ch.ops.insert(conn_id);
                }
                ch.topic.clone()
            }
            None => continue,
        };
        if let Some(names) = g.names_thin(&chan) {
            out.push(SiblingJoin {
                channel: chan,
                topic,
                names,
            });
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Session tickets (`[org] session_secret_file`; docs/protocol.md § Session
// tickets). A sidecar holding the same secret mints
//
//     dsc-t1.<account>.<exp_unix>.<sig>
//
// with `sig` = lowercase hex HMAC-SHA256(secret, account || 0x00 || exp),
// where `account` and `exp` are the exact bytes between the dots. When the
// revocation nonce file exists, `|| 0x00 || nonce` is appended to the signed
// message, so changing the nonce (and restarting) invalidates every ticket
// issued before. The browser sends the ticket as the SASL PLAIN password.
// ---------------------------------------------------------------------------

/// Ticket format version tag (first dot-separated field).
pub const TICKET_PREFIX: &str = "dsc-t1";
/// Minimum `session_secret_file` length in bytes.
pub const SESSION_SECRET_MIN_BYTES: usize = 32;
/// Appended to the secret's file name to find the optional revocation nonce.
pub const NONCE_SUFFIX: &str = ".nonce";
const SIG_HEX_LEN: usize = 64;

/// Why a ticket was refused (logged; the client only ever sees `904`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TicketError {
    Malformed,
    BadSignature,
    Expired,
}

/// HMAC key loaded from `session_secret_file`, plus the optional nonce.
pub struct SessionKey {
    key: ring::hmac::Key,
    nonce: Option<Vec<u8>>,
}

impl std::fmt::Debug for SessionKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionKey")
            .field("key", &"<redacted>")
            .field("nonce", &self.nonce.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

/// `<secret>.nonce`, next to the secret file.
pub fn nonce_path(secret: &Path) -> PathBuf {
    let mut name = secret.file_name().unwrap_or_default().to_os_string();
    name.push(NONCE_SUFFIX);
    secret.with_file_name(name)
}

impl SessionKey {
    /// `secret` must be at least [`SESSION_SECRET_MIN_BYTES`]; `nonce`, when
    /// given, must be non-empty.
    pub fn new(secret: &[u8], nonce: Option<&[u8]>) -> Result<Self> {
        if secret.len() < SESSION_SECRET_MIN_BYTES {
            bail!(
                "session secret is {} bytes; need at least {SESSION_SECRET_MIN_BYTES} random bytes",
                secret.len()
            );
        }
        if nonce.is_some_and(<[u8]>::is_empty) {
            bail!("revocation nonce is empty");
        }
        Ok(Self {
            key: ring::hmac::Key::new(ring::hmac::HMAC_SHA256, secret),
            nonce: nonce.map(<[u8]>::to_vec),
        })
    }

    /// Load the secret (exact file bytes) and, if `<secret>.nonce` exists,
    /// the nonce (surrounding ASCII whitespace trimmed). Both files must be
    /// `0600` regular files; any problem is an error, so startup refuses.
    pub fn load(secret_path: &Path) -> Result<Self> {
        let secret = read_private_file(secret_path)?;
        let np = nonce_path(secret_path);
        let nonce = match fs::symlink_metadata(&np) {
            Ok(_) => {
                let raw = read_private_file(&np)?;
                let start = raw.iter().position(|b| !b.is_ascii_whitespace());
                let end = raw.iter().rposition(|b| !b.is_ascii_whitespace());
                let trimmed = match (start, end) {
                    (Some(s), Some(e)) => raw[s..=e].to_vec(),
                    _ => Vec::new(),
                };
                if trimmed.is_empty() {
                    bail!("{} is empty", np.display());
                }
                Some(trimmed)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(e).with_context(|| format!("stat {}", np.display())),
        };
        Self::new(&secret, nonce.as_deref())
            .with_context(|| format!("session secret {}", secret_path.display()))
    }

    pub fn has_nonce(&self) -> bool {
        self.nonce.is_some()
    }

    fn message(&self, account: &str, exp: &str) -> Vec<u8> {
        let mut msg = Vec::with_capacity(account.len() + exp.len() + 2);
        msg.extend_from_slice(account.as_bytes());
        msg.push(0);
        msg.extend_from_slice(exp.as_bytes());
        if let Some(n) = &self.nonce {
            msg.push(0);
            msg.extend_from_slice(n);
        }
        msg
    }

    /// Mint a ticket (sidecar side; also used by tests).
    pub fn sign(&self, account: &str, exp_unix: u64) -> String {
        let exp = exp_unix.to_string();
        let tag = ring::hmac::sign(&self.key, &self.message(account, &exp));
        let mut sig = String::with_capacity(SIG_HEX_LEN);
        for b in tag.as_ref() {
            sig.push_str(&format!("{b:02x}"));
        }
        format!("{TICKET_PREFIX}.{account}.{exp}.{sig}")
    }

    /// Check a ticket at time `now_unix`; on success, the account it names
    /// (as written in the ticket). Signature is compared in constant time
    /// (`ring::hmac::verify`) and checked before expiry.
    pub fn verify<'t>(&self, ticket: &'t str, now_unix: u64) -> Result<&'t str, TicketError> {
        let (account, exp, sig) = parse_ticket(ticket).ok_or(TicketError::Malformed)?;
        ring::hmac::verify(&self.key, &self.message(account, exp.0), &sig)
            .map_err(|_| TicketError::BadSignature)?;
        if exp.1 <= now_unix {
            return Err(TicketError::Expired);
        }
        Ok(account)
    }
}

/// Split `dsc-t1.<account>.<exp>.<sig>`. `exp` must be canonical decimal (no
/// sign, no leading zeros) so one expiry has exactly one signed form; `sig`
/// must be 64 hex digits.
fn parse_ticket(ticket: &str) -> Option<(&str, (&str, u64), Vec<u8>)> {
    let rest = ticket.strip_prefix(TICKET_PREFIX)?.strip_prefix('.')?;
    let mut parts = rest.split('.');
    let (account, exp, sig) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some() || account.is_empty() {
        return None;
    }
    let canonical = !exp.is_empty()
        && exp.bytes().all(|b| b.is_ascii_digit())
        && (exp == "0" || !exp.starts_with('0'));
    if !canonical {
        return None;
    }
    let exp_n: u64 = exp.parse().ok()?;
    Some((account, (exp, exp_n), decode_hex(sig)?))
}

fn decode_hex(s: &str) -> Option<Vec<u8>> {
    if s.len() != SIG_HEX_LEN {
        return None;
    }
    let digits: Option<Vec<u8>> = s
        .bytes()
        .map(|c| (c as char).to_digit(16).map(|d| d as u8))
        .collect();
    Some(digits?.chunks(2).map(|p| (p[0] << 4) | p[1]).collect())
}

/// Seconds since the Unix epoch (0 if the clock is before 1970).
pub fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// SASL PLAIN ticket path: the configured account for `authcid` when
/// `password` is a valid, unexpired ticket naming that same account. Callers
/// pass `key` only when org mode is on and the secret loaded
/// ([`crate::config::OrgSection::session_key`]).
pub fn ticket_login<'a>(
    key: &SessionKey,
    accounts: &'a [AccountSection],
    authcid: &str,
    password: &str,
    now_unix: u64,
) -> Option<&'a AccountSection> {
    if !password.starts_with(TICKET_PREFIX) {
        return None;
    }
    let ticket_account = match key.verify(password, now_unix) {
        Ok(a) => a,
        Err(why) => {
            info!(authcid = %authcid, reason = ?why, "SASL ticket refused");
            return None;
        }
    };
    if !ticket_account.eq_ignore_ascii_case(authcid) {
        info!(authcid = %authcid, "SASL ticket refused: names another account");
        return None;
    }
    accounts
        .iter()
        .find(|a| a.name.eq_ignore_ascii_case(ticket_account))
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
            archived: true,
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
                "INSERT INTO org_channel (name, topic, mode_n, mode_t, mode_i)
                     VALUES ('#a', NULL, 1, 1, 0);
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
        assert!(!got[0].archived, "column default");
    }

    #[test]
    fn open_adds_archived_column_to_older_store() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("org.sqlite3");
        {
            // Schema as shipped before `archived` existed.
            fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)
                .unwrap();
            let db = Connection::open(&path).unwrap();
            db.execute_batch(
                "CREATE TABLE org_channel (
                     name TEXT PRIMARY KEY, topic TEXT,
                     mode_n INTEGER NOT NULL, mode_t INTEGER NOT NULL, mode_i INTEGER NOT NULL);
                 INSERT INTO org_channel VALUES ('#old', 'kept', 1, 0, 1);",
            )
            .unwrap();
        }
        let store = OrgStore::open(&path).unwrap();
        let got = store.load().unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].topic.as_deref(), Some("kept"));
        assert!(got[0].mode_i && !got[0].archived);
        let mut ch = got[0].clone();
        ch.archived = true;
        store.save(ch.clone());
        drop(store);
        // Reopening a migrated store is a no-op and keeps the flag.
        let store = OrgStore::open(&path).unwrap();
        assert_eq!(store.load().unwrap(), vec![ch]);
    }

    #[test]
    fn offline_kick_rules() {
        let accounts = vec![acct("alice"), acct("bob"), acct("carol")];
        let mut ch = ChannelState::default();
        ch.accounts.members.insert("bob".into());
        ch.accounts.ops.insert("bob".into());
        assert_eq!(
            offline_kick_account(true, &ch, &accounts, "BOB").as_deref(),
            Some("bob"),
            "canonical spelling"
        );
        assert_eq!(offline_kick_account(false, &ch, &accounts, "bob"), None);
        assert_eq!(offline_kick_account(true, &ch, &accounts, "carol"), None);
        assert_eq!(offline_kick_account(true, &ch, &accounts, "ghost"), None);

        assert!(on_offline_kick(&mut ch, "bob"));
        assert!(!ch.accounts.members.contains("bob"));
        assert!(!ch.accounts.ops.contains("bob"), "op account removed");
        assert!(!on_offline_kick(&mut ch, "bob"), "already gone");

        assert!(!send_blocked(&ch));
        ch.archived = true;
        assert!(send_blocked(&ch));
        assert_eq!(ch.mode_chars(), "+ntA");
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
        ch.archived = true;
        ch.bans.insert("m".into());
        ch.accounts.members.insert("alice".into());
        let snap = PersistedChannel::from_state("#c", &ch);
        assert_eq!(snap.name, "#c");
        let back = snap.clone().into_state();
        assert!(back.members.is_empty(), "connections are not persisted");
        assert!(back.ops.is_empty());
        assert_eq!(back.topic.as_deref(), Some("t"));
        assert!(back.mode_n && back.mode_t && back.mode_i && back.archived);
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
    async fn claim_nick_shares_with_same_account_and_refuses_others() {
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

        // A different account cannot take "bob", nor "alice".
        assert_eq!(claim_nick(&mut s, 3, "bob", "alice"), NickClaim::Taken);
        assert_eq!(s.nick_ids("bob"), vec![2]);
        assert_eq!(claim_nick(&mut s, 4, "alice", "bob"), NickClaim::Taken);

        // Same account (any case): shares the nick, nobody is disconnected.
        s.set_account(3, "ALICE".into());
        assert_eq!(
            claim_nick(&mut s, 3, "Alice", "ALICE"),
            NickClaim::Claimed { others: 1 }
        );
        assert_eq!(s.nick_ids("alice"), vec![1, 3]);
        assert_eq!(s.nick_id("alice"), Some(1), "oldest connection first");
        assert_eq!(s.nick_siblings(1), vec![3]);
        assert_eq!(s.nick_siblings(3), vec![1]);
        assert!(s.nick_siblings(2).is_empty());
        assert_eq!(s.display_nick(1), Some("alice"));
        assert_eq!(s.display_nick(3), Some("Alice"));
        assert_eq!(s.account_name(1), Some("alice"));
        assert!(s.same_account(1, 3) && !s.same_account(1, 2));
        assert!(s.channel("#lab").unwrap().members.contains(&1));
        assert!(peer_rx.try_recv().is_err(), "no QUIT to peers");
        assert!(old_rx.try_recv().is_err(), "no ERROR to the older one");

        // The new connection joins the account's channels, as op.
        let joined = join_sibling_channels(&mut s, 3);
        assert_eq!(joined.len(), 1);
        assert_eq!(joined[0].channel, "#lab");
        let lab = s.channel("#lab").unwrap();
        assert!(lab.members.contains(&3) && lab.ops.contains(&3));
        let names = joined[0].names.clone().into_names_snapshot();
        assert_eq!(names.format_prefixed(), "@alice bob", "alice listed once");
        assert_eq!(s.list_rows(None)[0].1, 2, "LIST counts alice once");
        // Already in: nothing more.
        assert!(join_sibling_channels(&mut s, 3).is_empty());
        // A connection with no siblings joins nothing.
        assert!(join_sibling_channels(&mut s, 2).is_empty());

        // One connection leaves: the other keeps the nick.
        assert_eq!(s.clear_nick(1).as_deref(), Some("alice"));
        assert_eq!(s.nick_ids("alice"), vec![3]);
        assert_eq!(s.clear_nick(3).as_deref(), Some("Alice"));
        assert!(!s.has_nick_key("alice"));

        // Free nick, or one already held by this connection.
        assert_eq!(
            claim_nick(&mut s, 4, "carol", "carol"),
            NickClaim::Claimed { others: 0 }
        );
        assert_eq!(
            claim_nick(&mut s, 4, "carol", "carol"),
            NickClaim::Claimed { others: 0 }
        );
        assert_eq!(s.nick_ids("carol"), vec![4]);
    }

    #[test]
    fn join_sibling_channels_respects_member_limit() {
        let mut cfg = Config::default();
        cfg.org.enabled = true;
        cfg.limits.max_members_per_channel = 1;
        let mut s = Shared::new(Arc::new(cfg), None);
        for id in [1, 2] {
            s.set_account(id, "alice".into());
            assert!(matches!(
                claim_nick(&mut s, id, "alice", "alice"),
                NickClaim::Claimed { .. }
            ));
        }
        s.channel_or_default("#full".into()).members.insert(1);
        assert!(join_sibling_channels(&mut s, 2).is_empty());
        assert!(!s.channel("#full").unwrap().members.contains(&2));
    }

    const SECRET: &[u8] = b"test-only-secret-0123456789abcdefABCDEF";

    fn key(nonce: Option<&[u8]>) -> SessionKey {
        SessionKey::new(SECRET, nonce).unwrap()
    }

    #[test]
    fn ticket_sign_verify_round_trip_and_format() {
        let k = key(None);
        let t = k.sign("alice", 2_000_000_000);
        let parts: Vec<&str> = t.split('.').collect();
        assert_eq!(parts[..3], ["dsc-t1", "alice", "2000000000"]);
        assert_eq!(parts[3].len(), 64);
        assert!(parts[3]
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
        assert_eq!(k.verify(&t, 1_999_999_999), Ok("alice"));
        // Expiry is exclusive: a ticket is dead at exp.
        assert_eq!(k.verify(&t, 2_000_000_000), Err(TicketError::Expired));
        assert_eq!(k.verify(&t, u64::MAX), Err(TicketError::Expired));
        // Uppercase hex is the same MAC.
        let upper = format!("dsc-t1.alice.2000000000.{}", parts[3].to_ascii_uppercase());
        assert_eq!(k.verify(&upper, 0), Ok("alice"));
        assert!(format!("{k:?}").contains("redacted"));
        assert!(!format!("{k:?}").contains("test-only"));
    }

    #[test]
    fn ticket_matches_reference_hmac_sha256() {
        // Independent of `sign`: HMAC-SHA256(secret, "alice\0" "2000000000").
        let mac = ring::hmac::sign(
            &ring::hmac::Key::new(ring::hmac::HMAC_SHA256, SECRET),
            b"alice\x002000000000",
        );
        let hex: String = mac.as_ref().iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            key(None).sign("alice", 2_000_000_000),
            format!("dsc-t1.alice.2000000000.{hex}")
        );
        // With a nonce: "alice\0" "2000000000" "\0" "epoch-2".
        let mac = ring::hmac::sign(
            &ring::hmac::Key::new(ring::hmac::HMAC_SHA256, SECRET),
            b"alice\x002000000000\x00epoch-2",
        );
        let hex: String = mac.as_ref().iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            key(Some(b"epoch-2")).sign("alice", 2_000_000_000),
            format!("dsc-t1.alice.2000000000.{hex}")
        );
    }

    #[test]
    fn ticket_rejects_tampering_and_malformed_input() {
        let k = key(None);
        let t = k.sign("alice", 2_000_000_000);
        let sig = t.rsplit('.').next().unwrap();
        let mut flipped = t.clone();
        let last = flipped.pop().unwrap();
        flipped.push(if last == '0' { '1' } else { '0' });
        assert_eq!(k.verify(&flipped, 0), Err(TicketError::BadSignature));
        // Same sig, other account or later expiry.
        for forged in [
            format!("dsc-t1.bob.2000000000.{sig}"),
            format!("dsc-t1.alice.2000000001.{sig}"),
            format!("dsc-t1.Alice.2000000000.{sig}"),
        ] {
            assert_eq!(
                k.verify(&forged, 0),
                Err(TicketError::BadSignature),
                "{forged}"
            );
        }
        // Another secret, or a nonce the ticket was not signed with.
        let other = SessionKey::new(&[7u8; 32], None).unwrap();
        assert_eq!(other.verify(&t, 0), Err(TicketError::BadSignature));
        assert_eq!(
            key(Some(b"epoch-2")).verify(&t, 0),
            Err(TicketError::BadSignature)
        );
        let with_nonce = key(Some(b"epoch-2")).sign("alice", 2_000_000_000);
        assert_eq!(k.verify(&with_nonce, 0), Err(TicketError::BadSignature));
        assert_eq!(key(Some(b"epoch-2")).verify(&with_nonce, 0), Ok("alice"));

        for bad in [
            String::new(),
            "dsc-t1".into(),
            format!("dsc-t2.alice.2000000000.{sig}"),
            format!("dsc-t1alice.2000000000.{sig}"),
            format!("dsc-t1..2000000000.{sig}"),
            format!("dsc-t1.alice..{sig}"),
            format!("dsc-t1.alice.02000000000.{sig}"),
            format!("dsc-t1.alice.+2000000000.{sig}"),
            format!("dsc-t1.alice.-1.{sig}"),
            format!("dsc-t1.alice.99999999999999999999.{sig}"),
            format!("dsc-t1.alice.2000000000.{}", &sig[..63]),
            format!("dsc-t1.alice.2000000000.{sig}0"),
            format!("dsc-t1.alice.2000000000.{}g", &sig[..63]),
            format!("dsc-t1.alice.2000000000.{sig}.x"),
            format!("dsc-t1.a.b.2000000000.{sig}"),
        ] {
            assert_eq!(k.verify(&bad, 0), Err(TicketError::Malformed), "{bad:?}");
        }
    }

    #[test]
    fn session_key_requires_32_bytes_and_nonempty_nonce() {
        assert!(SessionKey::new(&[1u8; 31], None).is_err());
        assert!(SessionKey::new(&[1u8; 32], None).is_ok());
        assert!(SessionKey::new(&[1u8; 32], Some(b"")).is_err());
        assert!(SessionKey::new(&[1u8; 32], Some(b"n")).unwrap().has_nonce());
    }

    #[test]
    fn ticket_login_needs_matching_configured_account() {
        let k = key(None);
        let accounts = vec![acct("Alice"), acct("bob")];
        let t = k.sign("alice", 2_000_000_000);
        let got = ticket_login(&k, &accounts, "ALICE", &t, 0).unwrap();
        assert_eq!(got.name, "Alice", "canonical configured name");
        assert!(ticket_login(&k, &accounts, "bob", &t, 0).is_none());
        assert!(ticket_login(&k, &accounts, "alice", &t, 2_000_000_000).is_none());
        assert!(ticket_login(&k, &accounts, "alice", "pw", 0).is_none());
        let ghost = k.sign("ghost", 2_000_000_000);
        assert!(ticket_login(&k, &accounts, "ghost", &ghost, 0).is_none());
    }

    #[test]
    fn session_key_load_checks_files() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("session.key");
        assert_eq!(nonce_path(&path), dir.path().join("session.key.nonce"));

        assert!(SessionKey::load(&path).is_err(), "missing");
        fs::write(&path, [9u8; 32]).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        let err = format!("{:#}", SessionKey::load(&path).unwrap_err());
        assert!(err.contains("group/world"), "{err}");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let loaded = SessionKey::load(&path).unwrap();
        assert!(!loaded.has_nonce());
        let reference = SessionKey::new(&[9u8; 32], None).unwrap();
        let t = reference.sign("alice", 2_000_000_000);
        assert_eq!(loaded.verify(&t, 0), Ok("alice"));

        fs::write(&path, [9u8; 16]).unwrap();
        let err = format!("{:#}", SessionKey::load(&path).unwrap_err());
        assert!(err.contains("at least 32"), "{err}");
        fs::write(&path, [9u8; 32]).unwrap();

        let np = nonce_path(&path);
        fs::write(&np, b"  epoch-2\n").unwrap();
        fs::set_permissions(&np, fs::Permissions::from_mode(0o644)).unwrap();
        let err = format!("{:#}", SessionKey::load(&path).unwrap_err());
        assert!(err.contains("group/world"), "{err}");
        fs::set_permissions(&np, fs::Permissions::from_mode(0o600)).unwrap();
        let loaded = SessionKey::load(&path).unwrap();
        assert!(loaded.has_nonce());
        let reference = SessionKey::new(&[9u8; 32], Some(b"epoch-2")).unwrap();
        let t = reference.sign("alice", 2_000_000_000);
        assert_eq!(loaded.verify(&t, 0), Ok("alice"), "nonce is trimmed");

        fs::write(&np, b" \n").unwrap();
        let err = format!("{:#}", SessionKey::load(&path).unwrap_err());
        assert!(err.contains("empty"), "{err}");
    }

    #[test]
    fn store_rename_moves_rows_and_reserves_names_atomically() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("org.sqlite3");
        let store = OrgStore::open(&path).unwrap();
        assert!(store.load_aliases().unwrap().is_empty());
        store.save(sample("#lab"));
        store.save(PersistedChannel {
            name: "#other".into(),
            ..PersistedChannel::default()
        });
        let mut renamed = sample("#Lab2");
        renamed.topic = Some("after".into());
        store.rename("#lab", renamed.clone());
        let got = store.load().unwrap();
        assert_eq!(got.len(), 2);
        assert_eq!(got[0], renamed, "all rows under the new name");
        assert_eq!(got[1].name, "#other");
        assert_eq!(
            store.load_aliases().unwrap(),
            vec![("#lab".to_string(), "#Lab2".to_string())]
        );

        // Chain, then back to the first name: it is no longer reserved.
        let mut third = renamed.clone();
        third.name = "#third".into();
        store.rename("#Lab2", third.clone());
        assert_eq!(
            store.load_aliases().unwrap(),
            vec![
                ("#lab".to_string(), "#third".to_string()),
                ("#lab2".to_string(), "#third".to_string()),
            ]
        );
        let mut back = third.clone();
        back.name = "#lab".into();
        store.rename("#third", back.clone());
        drop(store);

        let store = OrgStore::open(&path).unwrap();
        let names: Vec<String> = store.load().unwrap().into_iter().map(|c| c.name).collect();
        assert_eq!(names, ["#lab", "#other"]);
        assert_eq!(
            store.load_aliases().unwrap(),
            vec![
                ("#lab2".to_string(), "#lab".to_string()),
                ("#third".to_string(), "#lab".to_string()),
            ]
        );
        assert_eq!(store.load().unwrap()[0], back);
    }

    #[test]
    fn closed_store_drops_rename_and_alias_load_fails() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = OrgStore::open(&dir.path().join("org.sqlite3")).unwrap();
        store.tx.get_mut().unwrap().take();
        store.rename("#a", sample("#b")); // logged, not panicking
        let err = store.load_aliases().unwrap_err().to_string();
        assert!(err.contains("stopped"), "{err}");
    }

    #[test]
    fn gdm_prefix_is_case_insensitive_and_boundary_safe() {
        assert!(is_gdm("#gdm-abc"));
        assert!(is_gdm("#GDM-x"));
        assert!(!is_gdm("#gdm"));
        assert!(!is_gdm("#gdmx-a"));
        assert!(!is_gdm("#gd\u{e9}-x"), "multi-byte char at the cut");
        assert!(!is_gdm(""));
    }

    fn req<'a>(conn_id: ClientId, old: &'a str, new: &'a str) -> RenameRequest<'a> {
        RenameRequest {
            conn_id,
            is_oper: false,
            viewer: Some("alice"),
            old,
            new,
            max_channel_length: 50,
        }
    }

    #[test]
    fn check_rename_order_and_rules() {
        let mut s = Shared::new(org_cfg(), None);
        {
            let ch = s.channel_or_default("#lab".into());
            ch.members.extend([1, 2]);
            ch.ops.insert(1);
        }
        s.channel_or_default("#secret".into()).mode_i = true;
        s.channel_or_default("#taken".into());
        {
            let gdm = s.channel_or_default("#gdm-ab".into());
            gdm.members.insert(1);
            gdm.ops.insert(1);
        }
        {
            let arch = s.channel_or_default("#arch".into());
            arch.members.insert(1);
            arch.ops.insert(1);
            arch.archived = true;
        }

        use RenameError::*;
        fn check(s: &Shared, r: RenameRequest<'_>) -> Result<(), RenameError> {
            check_rename(s, &r)
        }
        assert_eq!(check(&s, req(1, "#none", "#x")), Err(NoSuchChannel));
        assert_eq!(
            check(&s, req(1, "#secret", "#x")),
            Err(NoSuchChannel),
            "hidden"
        );
        assert_eq!(check(&s, req(1, "#taken", "#x")), Err(NotOnChannel));
        assert_eq!(check(&s, req(2, "#lab", "#x")), Err(NotOperator));
        let mut oper = req(2, "#lab", "#x");
        oper.is_oper = true;
        assert_eq!(check(&s, oper), Ok(()), "IRC operator on the channel");
        assert!(matches!(
            check(&s, req(1, "#gdm-ab", "#x")),
            Err(CannotRename(_))
        ));
        assert!(matches!(
            check(&s, req(1, "#lab", "#GDM-x")),
            Err(CannotRename(_))
        ));
        assert!(matches!(
            check(&s, req(1, "#arch", "#x")),
            Err(CannotRename(_))
        ));
        assert!(matches!(
            check(&s, req(1, "#lab", "nohash")),
            Err(CannotRename(_))
        ));
        assert!(matches!(
            check(&s, req(1, "#lab", "#a b")),
            Err(CannotRename(_))
        ));
        let mut short = req(1, "#lab", "#toolong");
        short.max_channel_length = 4;
        assert!(matches!(check(&s, short), Err(CannotRename(_))));
        assert!(matches!(
            check(&s, req(1, "#lab", "#lab")),
            Err(CannotRename(_))
        ));
        assert_eq!(check(&s, req(1, "#lab", "#TAKEN")), Err(InUse));
        assert_eq!(check(&s, req(1, "#lab", "#LAB")), Ok(()), "case-only");
        assert_eq!(check(&s, req(1, "#lab", "#new")), Ok(()));
    }

    #[test]
    fn rename_persists_and_join_redirect_hides_from_outsiders() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(OrgStore::open(&dir.path().join("org.sqlite3")).unwrap());
        let mut s = Shared::new(org_cfg(), None);
        s.set_org_store(Some(Arc::clone(&store))).unwrap();
        {
            let ch = s.channel_or_default("#lab".into());
            ch.topic = Some("t".into());
            ch.accounts.members.insert("alice".into());
        }
        persist(&s, "#lab");
        assert!(!rename(&mut s, "#none", "#x"));
        assert!(rename(&mut s, "#lab", "#new"));
        let got = store.load().unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].name, "#new");
        assert_eq!(got[0].topic.as_deref(), Some("t"));
        assert_eq!(
            store.load_aliases().unwrap(),
            vec![("#lab".to_string(), "#new".to_string())]
        );

        assert_eq!(join_redirect(&s, "#new", Some("bob")), None, "exists");
        assert_eq!(join_redirect(&s, "#free", Some("bob")), None, "never used");
        assert_eq!(
            join_redirect(&s, "#LAB", Some("bob")),
            Some(JoinRedirect::Renamed("#new".into()))
        );
        s.channel_mut("#new").unwrap().mode_i = true;
        assert_eq!(
            join_redirect(&s, "#lab", Some("bob")),
            Some(JoinRedirect::Hidden)
        );
        assert_eq!(
            join_redirect(&s, "#lab", Some("alice")),
            Some(JoinRedirect::Renamed("#new".into())),
            "member account sees it"
        );
        // A reserved name whose channel is gone (never in practice) is free.
        s.remove_channel("#new");
        assert_eq!(join_redirect(&s, "#lab", Some("alice")), None);

        // Reload: aliases come back with the channels.
        let mut s2 = Shared::new(org_cfg(), None);
        s2.set_org_store(Some(Arc::clone(&store))).unwrap();
        assert_eq!(s2.renamed_to("#lab"), Some("#new"));
        assert!(s2.has_channel("#new"));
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
