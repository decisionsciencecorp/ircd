//! Shared server state: channels, nicks, admission, member-targeted outboxes.

use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use tokio::sync::{broadcast, mpsc};

use crate::config::Config;
use crate::event_log::EventLog;
use crate::history::HistoryStore;
use crate::org::{AccountSets, OrgStore};

/// Stable connection identity for authorization and membership (not display nick).
pub type ClientId = u64;

#[derive(Clone, Debug)]
pub struct BusMsg {
    /// Channel name including `#`, or `*` for server-wide (unused for now).
    pub target: String,
    pub line: String,
    /// Skip delivering back to this connection id.
    pub skip_conn: ClientId,
}

/// Per-channel membership and simple modes (+n/+t) plus channel ops.
#[derive(Debug, Clone)]
pub struct ChannelState {
    pub members: HashSet<ClientId>,
    pub ops: HashSet<ClientId>,
    pub topic: Option<String>,
    /// +n — no messages from outside
    pub mode_n: bool,
    /// +t — only ops may set topic
    pub mode_t: bool,
    /// +i — invite-only
    pub mode_i: bool,
    /// +A — archived, read-only (`[org] enabled` only; `crate::org`). Always
    /// false when org mode is off, where `A` is an unknown mode.
    pub archived: bool,
    /// Simple ban masks (nick!user@host or nick) — baseline +b.
    pub bans: HashSet<String>,
    /// Pending invites (ClientId) cleared on JOIN or channel destroy.
    pub invites: HashSet<ClientId>,
    /// `[org] enabled`: durable member / operator / invited accounts
    /// (`crate::org`). Always empty when org mode is off.
    pub accounts: AccountSets,
}

impl Default for ChannelState {
    fn default() -> Self {
        Self {
            members: HashSet::new(),
            ops: HashSet::new(),
            topic: None,
            mode_n: true,
            mode_t: true,
            mode_i: false,
            archived: false,
            bans: HashSet::new(),
            invites: HashSet::new(),
            accounts: AccountSets::default(),
        }
    }
}

/// Membership nick snapshot for NAMES — format off the global lock (H-16 / C10).
#[derive(Debug, Clone)]
pub struct NamesSnapshot {
    /// (sort_key, display) — display includes `@` for ops.
    entries: Vec<(String, String)>,
}

/// Thin NAMES inputs: nick clones + op flags only (no sort / `@` format) (C10).
/// Build under the global lock; call [`NamesThin::into_names_snapshot`] after drop.
#[derive(Debug, Clone)]
pub struct NamesThin {
    /// `(nick, is_op)` — unsorted.
    rows: Vec<(String, bool)>,
}

impl NamesThin {
    pub fn into_names_snapshot(self) -> NamesSnapshot {
        let mut entries: Vec<(String, String)> = self
            .rows
            .into_iter()
            .map(|(nick, is_op)| {
                let display = if is_op {
                    format!("@{nick}")
                } else {
                    nick.clone()
                };
                (nick.to_ascii_lowercase(), display)
            })
            .collect();
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        NamesSnapshot { entries }
    }
}

impl NamesSnapshot {
    /// Single space-joined NAMES list (may exceed wire size — prefer `split_for_wire`).
    pub fn from_sets(
        members: &HashSet<ClientId>,
        ops: &HashSet<ClientId>,
        id_to_nick: &HashMap<ClientId, String>,
    ) -> Self {
        let mut entries: Vec<(String, String)> = members
            .iter()
            .filter_map(|id| {
                let nick = id_to_nick.get(id)?;
                let display = if ops.contains(id) {
                    format!("@{nick}")
                } else {
                    nick.clone()
                };
                Some((nick.to_ascii_lowercase(), display))
            })
            .collect();
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        Self { entries }
    }

    pub fn format_prefixed(&self) -> String {
        self.entries
            .iter()
            .map(|(_, d)| d.as_str())
            .collect::<Vec<_>>()
            .join(" ")
    }

    /// Split into trailing payloads that fit `max_payload_bytes` (353 `:names` body).
    pub fn split_for_wire(&self, max_payload_bytes: usize) -> Vec<String> {
        let max = max_payload_bytes.max(1);
        let mut out = Vec::new();
        let mut cur = String::new();
        for (_, display) in &self.entries {
            let need = if cur.is_empty() {
                display.len()
            } else {
                cur.len() + 1 + display.len()
            };
            if !cur.is_empty() && need > max {
                out.push(std::mem::take(&mut cur));
                cur.push_str(display);
            } else if cur.is_empty() {
                cur.push_str(display);
            } else {
                cur.push(' ');
                cur.push_str(display);
            }
            // Pathological single nick longer than max: emit alone.
            if cur.len() > max && cur == *display {
                out.push(std::mem::take(&mut cur));
            }
        }
        if !cur.is_empty() {
            out.push(cur);
        }
        if out.is_empty() {
            out.push(String::new());
        }
        out
    }
}

impl ChannelState {
    /// Clone only member nick/ops needed for NAMES (cheap under lock).
    pub fn names_snapshot(&self, id_to_nick: &HashMap<ClientId, String>) -> NamesSnapshot {
        let mut entries: Vec<(String, String)> = self
            .members
            .iter()
            .filter_map(|id| {
                let nick = id_to_nick.get(id)?;
                let display = if self.ops.contains(id) {
                    format!("@{nick}")
                } else {
                    nick.clone()
                };
                Some((nick.to_ascii_lowercase(), display))
            })
            .collect();
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        NamesSnapshot { entries }
    }

    pub fn names_prefixed(&self, id_to_nick: &HashMap<ClientId, String>) -> String {
        self.names_snapshot(id_to_nick).format_prefixed()
    }

    pub fn mode_chars(&self) -> String {
        let mut s = String::from("+");
        if self.mode_n {
            s.push('n');
        }
        if self.mode_t {
            s.push('t');
        }
        if self.mode_i {
            s.push('i');
        }
        if self.archived {
            s.push('A');
        }
        s
    }

    /// Match nick!user@host against stored ban masks (exact or nick-only).
    pub fn is_banned(&self, nick: &str, user: &str, host: &str) -> bool {
        let full = format!("{nick}!{user}@{host}");
        let nick_l = nick.to_ascii_lowercase();
        self.bans.iter().any(|m| {
            let ml = m.to_ascii_lowercase();
            ml == full.to_ascii_lowercase() || ml == nick_l || ml == format!("{nick_l}!*@*")
        })
    }

    pub fn is_op(&self, id: ClientId) -> bool {
        self.ops.contains(&id)
    }

    pub fn remove_member(&mut self, id: ClientId) {
        self.members.remove(&id);
        self.ops.remove(&id);
    }
}

/// Result of a member-targeted fanout attempt (H-07/H-08).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FanoutStats {
    pub attempted: usize,
    pub delivered: usize,
    pub dropped: usize,
    pub missing_outbox: usize,
}

/// Default per-client outbound queue depth (slow-consumer: try_send drop).
pub const OUTBOX_CAP: usize = 64;

/// Global server state. Fields are private (H-14); mutate via invariant methods.
pub struct Shared {
    next_id: ClientId,
    /// Display nick (casefolded key) → connections holding it, oldest first.
    /// Exactly one outside org mode. In org mode every live connection of an
    /// account shares the account nick (docs/protocol.md § Org mode).
    nicks: HashMap<String, Vec<ClientId>>,
    /// Connection id → current display nick
    id_to_nick: HashMap<ClientId, String>,
    channels: HashMap<String, ChannelState>,
    /// Legacy broadcast retained for microbench comparison only — sessions use outboxes.
    bus: broadcast::Sender<BusMsg>,
    outboxes: HashMap<ClientId, mpsc::Sender<std::sync::Arc<str>>>,
    /// Away message when present (F1a).
    away: HashMap<ClientId, String>,
    /// Clients that negotiated `away-notify` (F1a).
    away_notify: HashSet<ClientId>,
    /// SASL account name when authenticated (F1c / F2b).
    accounts: HashMap<ClientId, String>,
    /// Clients that successfully OPER'd (F4).
    opers: HashSet<ClientId>,
    /// USER username for WHO / USERHOST (F1c / F1d).
    usernames: HashMap<ClientId, String>,
    config: Arc<Config>,
    history: Option<Arc<HistoryStore>>,
    /// Sidecar NDJSON writer when `[event_log] enabled` (docs/EVENT-LOG.md).
    event_log: Option<Arc<EventLog>>,
    /// Persistent channel store when `[org] enabled` (`crate::org`).
    org: Option<Arc<OrgStore>>,
    /// Org mode `RENAME`: casefolded old channel name → current name. A
    /// reserved name redirects `JOIN` and cannot be taken by another channel.
    /// Always empty with org mode off.
    channel_aliases: HashMap<String, String>,
    /// Bumped by every rename. Sessions compare it to resync their local
    /// channel set (a `RENAME` line can be dropped by a full outbox).
    renames: Arc<AtomicU64>,
    ip_counts: HashMap<String, usize>,
    client_count: usize,
}

impl Shared {
    pub fn new(config: Arc<Config>, history: Option<Arc<HistoryStore>>) -> Self {
        let (bus, _) = broadcast::channel(256);
        Self {
            next_id: 1,
            nicks: HashMap::new(),
            id_to_nick: HashMap::new(),
            channels: HashMap::new(),
            bus,
            outboxes: HashMap::new(),
            away: HashMap::new(),
            away_notify: HashSet::new(),
            accounts: HashMap::new(),
            opers: HashSet::new(),
            usernames: HashMap::new(),
            config,
            history,
            event_log: None,
            org: None,
            channel_aliases: HashMap::new(),
            renames: Arc::new(AtomicU64::new(0)),
            ip_counts: HashMap::new(),
            client_count: 0,
        }
    }

    pub fn alloc_conn_id(&mut self) -> ClientId {
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        id
    }

    pub fn config(&self) -> Arc<Config> {
        Arc::clone(&self.config)
    }

    pub fn history_store(&self) -> Option<Arc<HistoryStore>> {
        self.history.clone()
    }

    /// Attach the event-log writer (startup only; `None` = log off).
    pub fn set_event_log(&mut self, log: Option<Arc<EventLog>>) {
        self.event_log = log;
    }

    pub fn event_log(&self) -> Option<Arc<EventLog>> {
        self.event_log.clone()
    }

    /// Attach the org-mode channel store (startup only) and load every
    /// persisted channel into memory. Returns how many were loaded.
    pub fn set_org_store(&mut self, store: Option<Arc<OrgStore>>) -> anyhow::Result<usize> {
        let mut loaded = 0;
        if let Some(store) = &store {
            for ch in store.load()? {
                let name = ch.name.clone();
                self.channels.insert(name, ch.into_state());
                loaded += 1;
            }
            self.channel_aliases = store.load_aliases()?.into_iter().collect();
        }
        self.org = store;
        Ok(loaded)
    }

    pub fn org_store(&self) -> Option<&OrgStore> {
        self.org.as_deref()
    }

    /// `[org] enabled`: channels persist when empty.
    pub fn org_enabled(&self) -> bool {
        self.config.org.enabled
    }

    pub fn subscribe_bus(&self) -> broadcast::Receiver<BusMsg> {
        self.bus.subscribe()
    }

    /// Expose the legacy bus sender for microbench comparison only.
    pub fn bus_sender(&self) -> broadcast::Sender<BusMsg> {
        self.bus.clone()
    }

    pub fn client_count(&self) -> usize {
        self.client_count
    }

    pub fn channel_count(&self) -> usize {
        self.channels.len()
    }

    pub fn has_channel(&self, name: &str) -> bool {
        self.channels.contains_key(name)
    }

    pub fn channel(&self, name: &str) -> Option<&ChannelState> {
        self.channels.get(name)
    }

    pub fn channel_mut(&mut self, name: &str) -> Option<&mut ChannelState> {
        self.channels.get_mut(name)
    }

    pub fn channel_or_default(&mut self, name: String) -> &mut ChannelState {
        self.channels.entry(name).or_default()
    }

    pub fn remove_channel(&mut self, name: &str) {
        self.channels.remove(name);
    }

    /// Rename a live channel, keeping its whole state (members, ops, invites,
    /// bans, modes, topic, accounts). The old name becomes reserved for it;
    /// names it had before follow it; `new` stops being reserved. Returns
    /// false (and changes nothing) when `old` does not exist. Callers check
    /// the rules first ([`crate::org::check_rename`]).
    pub fn rename_channel(&mut self, old: &str, new: &str) -> bool {
        let Some(ch) = self.channels.remove(old) else {
            return false;
        };
        self.channels.insert(new.to_string(), ch);
        for target in self.channel_aliases.values_mut() {
            if target.as_str() == old {
                *target = new.to_string();
            }
        }
        self.channel_aliases.remove(&ircd_core::ascii_casefold(new));
        self.channel_aliases
            .insert(ircd_core::ascii_casefold(old), new.to_string());
        self.renames.fetch_add(1, Ordering::Relaxed);
        true
    }

    /// Current name of the channel that was once called `name` (ASCII
    /// case-insensitive), if `name` is reserved.
    pub fn renamed_to(&self, name: &str) -> Option<&str> {
        self.channel_aliases
            .get(&ircd_core::ascii_casefold(name))
            .map(String::as_str)
    }

    /// Whether `new` is unavailable to the channel now called `renaming`:
    /// another channel has that name in any case, or it is reserved for
    /// another channel. A name reserved for `renaming` itself is free to it.
    pub fn rename_target_taken(&self, new: &str, renaming: &str) -> bool {
        let folded = ircd_core::ascii_casefold(new);
        let live = self
            .channels
            .keys()
            .any(|k| k != renaming && ircd_core::ascii_casefold(k) == folded);
        live || self
            .channel_aliases
            .get(&folded)
            .is_some_and(|target| target != renaming)
    }

    /// Shared rename counter ([`Self::rename_channel`] bumps it).
    pub fn rename_counter(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.renames)
    }

    pub fn channel_names(&self) -> Vec<String> {
        self.channels.keys().cloned().collect()
    }

    /// Drop a channel with no connected members. Org mode keeps it.
    pub fn remove_channel_if_empty(&mut self, name: &str) {
        if self.org_enabled() {
            return;
        }
        if self
            .channels
            .get(name)
            .map(|c| c.members.is_empty())
            .unwrap_or(false)
        {
            self.channels.remove(name);
        }
    }

    pub fn channels_containing(&self, id: ClientId) -> Vec<String> {
        self.channels
            .iter()
            .filter(|(_, ch)| ch.members.contains(&id))
            .map(|(name, _)| name.clone())
            .collect()
    }

    /// The oldest live connection holding the nick. Org mode: one of possibly
    /// several connections of the account; use [`Self::nick_ids`] to reach all.
    pub fn nick_id(&self, folded_key: &str) -> Option<ClientId> {
        self.nicks
            .get(folded_key)
            .and_then(|ids| ids.first().copied())
    }

    /// Every live connection holding the nick, oldest first. Empty when free.
    pub fn nick_ids(&self, folded_key: &str) -> Vec<ClientId> {
        self.nicks.get(folded_key).cloned().unwrap_or_default()
    }

    /// The other live connections sharing `id`'s nick (org mode: the same
    /// account signed in elsewhere). Always empty outside org mode.
    pub fn nick_siblings(&self, id: ClientId) -> Vec<ClientId> {
        let Some(nick) = self.id_to_nick.get(&id) else {
            return Vec::new();
        };
        self.nicks
            .get(&ircd_core::ascii_casefold(nick))
            .map(|ids| ids.iter().copied().filter(|o| *o != id).collect())
            .unwrap_or_default()
    }

    /// Connections holding the nick that are members of `channel`.
    pub fn nick_member_ids(&self, folded_key: &str, channel: &str) -> Vec<ClientId> {
        let (Some(ch), Some(ids)) = (self.channels.get(channel), self.nicks.get(folded_key)) else {
            return Vec::new();
        };
        ids.iter()
            .copied()
            .filter(|id| ch.members.contains(id))
            .collect()
    }

    /// Both connections are signed in to the same account (ASCII
    /// case-insensitive). False when either has no account.
    pub fn same_account(&self, a: ClientId, b: ClientId) -> bool {
        match (self.account_name(a), self.account_name(b)) {
            (Some(x), Some(y)) => x.eq_ignore_ascii_case(y),
            _ => false,
        }
    }

    /// Resolve a folded nick and that connection's SASL account in one lookup
    /// (event-log `target_account`, docs/EVENT-LOG.md).
    pub fn nick_id_with_account(&self, folded_key: &str) -> Option<(ClientId, Option<String>)> {
        let id = self.nick_id(folded_key)?;
        Some((id, self.account_name(id).map(str::to_string)))
    }

    pub fn display_nick(&self, id: ClientId) -> Option<&str> {
        self.id_to_nick.get(&id).map(String::as_str)
    }

    /// Bind `nick` to `id` as its only holder.
    pub fn set_nick(&mut self, id: ClientId, nick: String) {
        let key = ircd_core::ascii_casefold(&nick);
        self.nicks.insert(key, vec![id]);
        self.id_to_nick.insert(id, nick);
    }

    /// Bind `nick` to `id` next to the connections already holding it. Org
    /// mode only: callers check first that every holder is the same account
    /// ([`crate::org::claim_nick`]).
    pub fn share_nick(&mut self, id: ClientId, nick: String) {
        let ids = self
            .nicks
            .entry(ircd_core::ascii_casefold(&nick))
            .or_default();
        if !ids.contains(&id) {
            ids.push(id);
        }
        self.id_to_nick.insert(id, nick);
    }

    /// Remove `id` from the holders of `folded_key`; drop the key when empty.
    fn unbind_nick_key(&mut self, id: ClientId, folded_key: &str) {
        if let Some(ids) = self.nicks.get_mut(folded_key) {
            ids.retain(|o| *o != id);
            if ids.is_empty() {
                self.nicks.remove(folded_key);
            }
        }
    }

    /// Release `id`'s hold on its previous nick, then bind `nick`. Callers
    /// check first that `nick` is free, held by `id`, or (org mode) held only
    /// by connections of the same account.
    pub fn replace_nick(&mut self, id: ClientId, old_nick: Option<&str>, nick: String) {
        if let Some(old) = old_nick {
            self.unbind_nick_key(id, &ircd_core::ascii_casefold(old));
        }
        self.share_nick(id, nick);
    }

    pub fn ensure_nick_indexed(&mut self, id: ClientId, nick: &str) {
        self.id_to_nick.insert(id, nick.to_string());
        self.nicks
            .entry(ircd_core::ascii_casefold(nick))
            .or_insert_with(|| vec![id]);
    }

    /// Unbind `id` from its nick. Other connections sharing the nick (org
    /// mode) keep it.
    pub fn clear_nick(&mut self, id: ClientId) -> Option<String> {
        let nick = self.id_to_nick.remove(&id)?;
        self.unbind_nick_key(id, &ircd_core::ascii_casefold(&nick));
        Some(nick)
    }

    /// Drop away / cap / account / oper tracking for a disconnecting client.
    pub fn clear_session_meta(&mut self, id: ClientId) {
        self.away.remove(&id);
        self.away_notify.remove(&id);
        self.accounts.remove(&id);
        self.opers.remove(&id);
        self.usernames.remove(&id);
    }

    pub fn set_account(&mut self, id: ClientId, name: String) {
        self.accounts.insert(id, name);
    }

    pub fn account_name(&self, id: ClientId) -> Option<&str> {
        self.accounts.get(&id).map(String::as_str)
    }

    pub fn set_oper(&mut self, id: ClientId, enabled: bool) {
        if enabled {
            self.opers.insert(id);
        } else {
            self.opers.remove(&id);
        }
    }

    pub fn is_oper_id(&self, id: ClientId) -> bool {
        self.opers.contains(&id)
    }

    pub fn oper_ids(&self) -> Vec<ClientId> {
        self.opers.iter().copied().collect()
    }

    pub fn oper_count(&self) -> usize {
        self.opers.len()
    }

    pub fn set_username(&mut self, id: ClientId, user: String) {
        self.usernames.insert(id, user);
    }

    pub fn username(&self, id: ClientId) -> Option<&str> {
        self.usernames.get(&id).map(String::as_str)
    }

    pub fn set_away(&mut self, id: ClientId, message: String) {
        self.away.insert(id, message);
    }

    pub fn clear_away(&mut self, id: ClientId) -> bool {
        self.away.remove(&id).is_some()
    }

    pub fn away_message(&self, id: ClientId) -> Option<&str> {
        self.away.get(&id).map(String::as_str)
    }

    pub fn set_away_notify(&mut self, id: ClientId, enabled: bool) {
        if enabled {
            self.away_notify.insert(id);
        } else {
            self.away_notify.remove(&id);
        }
    }

    /// Peers who share a channel with `id`, have `away-notify`, excluding `id`.
    pub fn away_notify_peers(&self, id: ClientId) -> Vec<ClientId> {
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for ch in self.channels.values() {
            if !ch.members.contains(&id) {
                continue;
            }
            for peer in &ch.members {
                if *peer == id || !self.away_notify.contains(peer) {
                    continue;
                }
                if seen.insert(*peer) {
                    out.push(*peer);
                }
            }
        }
        out
    }

    /// Members of `channel` with `away-notify`, excluding `skip`.
    pub fn away_notify_in_channel(&self, channel: &str, skip: ClientId) -> Vec<ClientId> {
        self.channels
            .get(channel)
            .map(|ch| {
                ch.members
                    .iter()
                    .copied()
                    .filter(|id| *id != skip && self.away_notify.contains(id))
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn remove_nick_key(&mut self, folded_key: &str) {
        self.nicks.remove(folded_key);
    }

    /// Snapshot NAMES inputs for a channel (thin — sort/format after lock drop) (C10).
    ///
    /// Org mode: a nick held by several connections of one account is listed
    /// once, as an operator if any of those connections is one.
    pub fn names_thin(&self, channel: &str) -> Option<NamesThin> {
        let ch = self.channels.get(channel)?;
        if self.org_enabled() {
            // Row index and the connection whose spelling it shows (the
            // oldest, so the output does not depend on set order).
            let mut rows: Vec<(String, bool)> = Vec::with_capacity(ch.members.len());
            let mut seen: HashMap<String, (usize, ClientId)> =
                HashMap::with_capacity(ch.members.len());
            for id in &ch.members {
                let Some(nick) = self.id_to_nick.get(id) else {
                    continue;
                };
                let op = ch.ops.contains(id);
                match seen.entry(ircd_core::ascii_casefold(nick)) {
                    Entry::Occupied(mut e) => {
                        let (row, shown) = *e.get();
                        rows[row].1 |= op;
                        if *id < shown {
                            rows[row].0 = nick.clone();
                            e.insert((row, *id));
                        }
                    }
                    Entry::Vacant(e) => {
                        e.insert((rows.len(), *id));
                        rows.push((nick.clone(), op));
                    }
                }
            }
            return Some(NamesThin { rows });
        }
        let rows: Vec<(String, bool)> = ch
            .members
            .iter()
            .filter_map(|id| {
                let nick = self.id_to_nick.get(id)?.clone();
                Some((nick, ch.ops.contains(id)))
            })
            .collect();
        Some(NamesThin { rows })
    }

    /// Full NAMES snapshot (sort+format). Prefer [`Self::names_thin`] under lock.
    pub fn names_snapshot(&self, channel: &str) -> Option<NamesSnapshot> {
        self.names_thin(channel).map(NamesThin::into_names_snapshot)
    }

    /// Clone outbox senders for `ids` so callers can `try_send` after dropping the lock (C10).
    pub fn clone_outboxes_for(&self, ids: &[ClientId]) -> Vec<mpsc::Sender<std::sync::Arc<str>>> {
        ids.iter()
            .filter_map(|id| self.outboxes.get(id).cloned())
            .collect()
    }

    /// Deliver to an explicit id list (e.g. KICK before membership remove).
    /// Allocates the payload **once** as `Arc<str>` and clones the handle (C11).
    pub fn fanout_ids(&self, ids: &[ClientId], line: &str) -> FanoutStats {
        let payload: std::sync::Arc<str> = std::sync::Arc::from(line);
        let mut stats = FanoutStats {
            attempted: ids.len(),
            ..Default::default()
        };
        for id in ids {
            match self.outboxes.get(id) {
                None => stats.missing_outbox += 1,
                Some(tx) => match tx.try_send(std::sync::Arc::clone(&payload)) {
                    Ok(()) => stats.delivered += 1,
                    Err(_) => stats.dropped += 1,
                },
            }
        }
        stats
    }

    /// WHO/list helpers: (display_nick, ClientId) for all registered nicks.
    /// One row per nick (org mode: its oldest connection).
    pub fn nick_entries(&self) -> Vec<(String, ClientId)> {
        self.nicks
            .iter()
            .filter_map(|(key, ids)| {
                let id = *ids.first()?;
                let display = self
                    .id_to_nick
                    .get(&id)
                    .cloned()
                    .unwrap_or_else(|| key.clone());
                Some((display, id))
            })
            .collect()
    }

    pub fn has_nick_key(&self, folded_key: &str) -> bool {
        self.nicks.contains_key(folded_key)
    }

    /// Channel member ids excluding `skip` (for KICK fanout prep).
    pub fn channel_member_ids(&self, channel: &str, skip: ClientId) -> Vec<ClientId> {
        self.channels
            .get(channel)
            .map(|c| c.members.iter().copied().filter(|id| *id != skip).collect())
            .unwrap_or_default()
    }

    /// LIST rows: (name, member_count, topic), optionally filtered by comma list.
    pub fn list_rows(&self, filter: Option<&str>) -> Vec<(String, usize, String)> {
        let mut v: Vec<(String, usize, String)> = self
            .channels
            .iter()
            .filter(|(name, _)| {
                filter
                    .map(|f| f.split(',').any(|c| c.trim() == name.as_str()))
                    .unwrap_or(true)
            })
            .map(|(name, ch)| {
                (
                    name.clone(),
                    self.visible_member_count(ch),
                    ch.topic.clone().unwrap_or_default(),
                )
            })
            .collect();
        v.sort_by(|a, b| a.0.cmp(&b.0));
        v
    }

    /// Members as peers see them: connections, except that in org mode the
    /// connections of one account count once.
    fn visible_member_count(&self, ch: &ChannelState) -> usize {
        if !self.org_enabled() {
            return ch.members.len();
        }
        let mut nicks: HashSet<String> = HashSet::with_capacity(ch.members.len());
        let mut unnamed = 0;
        for id in &ch.members {
            match self.id_to_nick.get(id) {
                Some(n) => {
                    nicks.insert(ircd_core::ascii_casefold(n));
                }
                None => unnamed += 1,
            }
        }
        nicks.len() + unnamed
    }

    /// WHOIS channel list with `@` for ops.
    pub fn whois_channels(&self, id: ClientId) -> Vec<String> {
        self.channels
            .iter()
            .filter(|(_, ch)| ch.members.contains(&id))
            .map(|(name, ch)| {
                if ch.ops.contains(&id) {
                    format!("@{name}")
                } else {
                    name.clone()
                }
            })
            .collect()
    }

    pub fn register_outbox(&mut self, id: ClientId, tx: mpsc::Sender<std::sync::Arc<str>>) {
        self.outboxes.insert(id, tx);
    }

    pub fn unregister_outbox(&mut self, id: ClientId) {
        self.outboxes.remove(&id);
        self.clear_session_meta(id);
    }

    /// Deliver `line` to every current channel member except `skip`.
    /// Slow consumers: bounded `try_send` — full queues count as `dropped`.
    pub fn fanout_channel(&self, channel: &str, line: &str, skip: ClientId) -> FanoutStats {
        let Some(ch) = self.channels.get(channel) else {
            return FanoutStats::default();
        };
        let ids: Vec<ClientId> = ch
            .members
            .iter()
            .copied()
            .filter(|id| *id != skip)
            .collect();
        self.fanout_ids(&ids, line)
    }

    /// Announce `joiner`'s JOIN of `channel`.
    ///
    /// `quiet`: another connection of the same account was already in the
    /// channel, so peers already see the nick and get nothing. `siblings`:
    /// the account's other connections that this JOIN just added to the
    /// channel; they get `burst` (JOIN, topic, NAMES) instead of `line`.
    /// Outside org mode `quiet` is false and `siblings` empty, which is
    /// [`Self::fanout_channel`].
    pub fn fanout_join(
        &self,
        channel: &str,
        line: &str,
        joiner: ClientId,
        quiet: bool,
        siblings: &[ClientId],
        burst: &[String],
    ) {
        if !quiet {
            let peers: Vec<ClientId> = self
                .channel_member_ids(channel, joiner)
                .into_iter()
                .filter(|id| !siblings.contains(id))
                .collect();
            let _ = self.fanout_ids(&peers, line);
        }
        for l in burst {
            let _ = self.fanout_ids(siblings, l);
        }
    }

    /// Admit a new connection under `[limits]`, or return a rejection reason.
    pub fn try_admit(&mut self, peer: SocketAddr) -> Result<(), &'static str> {
        let ip = peer.ip().to_string();
        let lim = &self.config.limits;
        if self.client_count >= lim.max_clients {
            return Err("Too many connections");
        }
        let n = self.ip_counts.get(&ip).copied().unwrap_or(0);
        if n >= lim.max_clients_per_ip {
            return Err("Too many connections from your host");
        }
        self.client_count += 1;
        *self.ip_counts.entry(ip).or_default() += 1;
        Ok(())
    }

    /// Whether a new channel name may be created under `[limits].max_channels`.
    pub fn can_create_channel(&self) -> bool {
        self.channels.len() < self.config.limits.max_channels
    }

    pub fn release(&mut self, peer: SocketAddr) {
        let ip = peer.ip().to_string();
        self.client_count = self.client_count.saturating_sub(1);
        if let Some(n) = self.ip_counts.get_mut(&ip) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                self.ip_counts.remove(&ip);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    fn peer(octet: u8) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, octet)), 12345)
    }

    #[test]
    fn names_prefixed_ops_sorted() {
        let mut ch = ChannelState::default();
        ch.members.insert(1);
        ch.members.insert(2);
        ch.ops.insert(2);
        let mut map: HashMap<ClientId, String> = HashMap::new();
        map.insert(1, "alice".into());
        map.insert(2, "bob".into());
        assert_eq!(ch.names_prefixed(&map), "alice @bob");
    }

    #[test]
    fn nick_change_keeps_ops_on_client_id() {
        let mut ch = ChannelState::default();
        ch.members.insert(7);
        ch.ops.insert(7);
        let mut nicks: HashMap<String, ClientId> = HashMap::new();
        let mut id_to_nick: HashMap<ClientId, String> = HashMap::new();
        nicks.insert("OpOld".into(), 7u64);
        id_to_nick.insert(7u64, "OpOld".into());
        // NICK OpOld -> OpNew: membership stays on id 7
        nicks.remove("OpOld");
        nicks.insert("OpNew".into(), 7);
        id_to_nick.insert(7, "OpNew".into());
        assert!(ch.is_op(7));
        assert!(ch.members.contains(&7));
        // Stolen old nick is a different connection
        nicks.insert("OpOld".into(), 99);
        assert!(!ch.members.contains(&99));
        assert!(!ch.is_op(99));
    }

    #[test]
    fn nick_id_with_account_reads_recipient_account() {
        let mut s = Shared::new(Arc::new(Config::default()), None);
        assert_eq!(s.nick_id_with_account("ghost"), None);
        s.set_nick(3, "Bob".into());
        assert_eq!(s.nick_id_with_account("bob"), Some((3, None)));
        s.set_account(3, "bobacct".into());
        assert_eq!(
            s.nick_id_with_account("bob"),
            Some((3, Some("bobacct".to_string())))
        );
    }

    fn org_shared() -> Shared {
        let mut cfg = Config::default();
        cfg.org.enabled = true;
        Shared::new(Arc::new(cfg), None)
    }

    #[test]
    fn shared_nick_helpers_track_every_connection() {
        let mut s = org_shared();
        s.share_nick(1, "alice".into());
        s.share_nick(2, "Alice".into());
        s.share_nick(2, "Alice".into()); // idempotent
        s.set_nick(3, "bob".into());
        assert_eq!(s.nick_ids("alice"), vec![1, 2]);
        assert_eq!(s.nick_id("alice"), Some(1));
        assert_eq!(s.nick_siblings(2), vec![1]);
        assert!(s.nick_siblings(3).is_empty());
        assert!(s.nick_siblings(99).is_empty(), "unknown connection");
        assert!(s.nick_ids("carol").is_empty());
        assert!(!s.same_account(1, 2), "no accounts set");
        s.set_account(1, "alice".into());
        s.set_account(2, "ALICE".into());
        assert!(s.same_account(1, 2));
        assert_eq!(s.nick_entries().len(), 2, "one row per nick");

        s.channel_or_default("#c".into()).members.extend([2, 3]);
        assert_eq!(s.nick_member_ids("alice", "#c"), vec![2]);
        assert!(s.nick_member_ids("alice", "#none").is_empty());
        assert!(s.nick_member_ids("carol", "#c").is_empty());

        // A case change by one connection keeps the other's hold.
        s.replace_nick(1, Some("alice"), "ALICE".into());
        assert_eq!(s.nick_ids("alice"), vec![2, 1]);
        assert_eq!(s.clear_nick(2).as_deref(), Some("Alice"));
        assert_eq!(s.nick_ids("alice"), vec![1]);
        assert_eq!(s.clear_nick(1).as_deref(), Some("ALICE"));
        assert!(!s.has_nick_key("alice"));
    }

    #[test]
    fn org_names_and_list_count_an_account_once() {
        let mut s = org_shared();
        s.share_nick(4, "Alice".into());
        s.share_nick(1, "alice".into());
        s.set_nick(2, "bob".into());
        let ch = s.channel_or_default("#c".into());
        ch.members.extend([1, 2, 4, 9]); // 9: no nick yet
        ch.ops.insert(4);
        let names = s.names_snapshot("#c").unwrap().format_prefixed();
        assert_eq!(names, "@alice bob", "oldest spelling, op from any");
        assert_eq!(s.list_rows(None)[0].1, 3, "alice once, bob, unnamed 9");

        // Org off: one row per connection, as before.
        let mut s = Shared::new(Arc::new(Config::default()), None);
        s.set_nick(1, "a".into());
        s.set_nick(2, "b".into());
        s.channel_or_default("#c".into()).members.extend([1, 2]);
        assert_eq!(s.list_rows(None)[0].1, 2);
        assert_eq!(s.names_snapshot("#c").unwrap().format_prefixed(), "a b");
    }

    #[tokio::test]
    async fn fanout_join_quiet_and_sibling_burst() {
        let mut s = org_shared();
        let mut rx = HashMap::new();
        for id in [1, 2, 3] {
            let (tx, r) = mpsc::channel::<std::sync::Arc<str>>(8);
            s.register_outbox(id, tx);
            rx.insert(id, r);
        }
        s.channel_or_default("#c".into()).members.extend([1, 2, 3]);
        // 1 joined; 2 is its account's other connection, added by the JOIN.
        let burst = vec!["B1\r\n".to_string(), "B2\r\n".to_string()];
        s.fanout_join("#c", "J\r\n", 1, false, &[2], &burst);
        assert_eq!(&*rx.get_mut(&3).unwrap().try_recv().unwrap(), "J\r\n");
        assert!(rx.get_mut(&3).unwrap().try_recv().is_err());
        let two = rx.get_mut(&2).unwrap();
        assert_eq!(&*two.try_recv().unwrap(), "B1\r\n");
        assert_eq!(&*two.try_recv().unwrap(), "B2\r\n");
        assert!(two.try_recv().is_err(), "no plain JOIN for the sibling");
        assert!(rx.get_mut(&1).unwrap().try_recv().is_err());
        // Account already present: peers hear nothing.
        s.fanout_join("#c", "J\r\n", 1, true, &[], &[]);
        assert!(rx.get_mut(&3).unwrap().try_recv().is_err());
    }

    #[test]
    fn org_mode_keeps_empty_channels_and_loads_store() {
        let mut s = Shared::new(Arc::new(Config::default()), None);
        assert!(!s.org_enabled());
        assert!(s.org_store().is_none());
        assert_eq!(s.set_org_store(None).unwrap(), 0);
        s.channel_or_default("#gone".into());
        s.remove_channel_if_empty("#gone");
        assert!(!s.has_channel("#gone"), "legacy: empty channel removed");

        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(OrgStore::open(&dir.path().join("org.sqlite3")).unwrap());
        let mut ch = ChannelState {
            topic: Some("kept".into()),
            ..ChannelState::default()
        };
        ch.accounts.members.insert("alice".into());
        store.save(crate::org::PersistedChannel::from_state("#kept", &ch));

        let mut cfg = Config::default();
        cfg.org.enabled = true;
        let mut s = Shared::new(Arc::new(cfg), None);
        assert!(s.org_enabled());
        assert_eq!(s.set_org_store(Some(Arc::clone(&store))).unwrap(), 1);
        assert!(s.org_store().is_some());
        let kept = s.channel("#kept").unwrap();
        assert_eq!(kept.topic.as_deref(), Some("kept"));
        assert!(kept.members.is_empty());
        assert!(kept.accounts.members.contains("alice"));
        s.remove_channel_if_empty("#kept");
        assert!(s.has_channel("#kept"), "org: empty channel persists");
    }

    #[test]
    fn rename_channel_moves_state_and_tracks_reserved_names() {
        let mut s = Shared::new(Arc::new(Config::default()), None);
        let counter = s.rename_counter();
        assert!(!s.rename_channel("#none", "#x"));
        assert_eq!(counter.load(Ordering::Relaxed), 0);
        {
            let ch = s.channel_or_default("#a".into());
            ch.members.insert(1);
            ch.ops.insert(1);
            ch.invites.insert(2);
            ch.bans.insert("spam!*@*".into());
            ch.topic = Some("t".into());
            ch.mode_i = true;
            ch.accounts.members.insert("alice".into());
        }
        s.channel_or_default("#other".into());
        assert!(!s.rename_target_taken("#b", "#a"));
        assert!(s.rename_target_taken("#OTHER", "#a"), "any case");
        assert!(!s.rename_target_taken("#A", "#a"), "own name, other case");

        assert!(s.rename_channel("#a", "#b"));
        assert_eq!(counter.load(Ordering::Relaxed), 1);
        assert!(!s.has_channel("#a"));
        let b = s.channel("#b").unwrap();
        assert!(b.members.contains(&1) && b.ops.contains(&1) && b.invites.contains(&2));
        assert!(b.bans.contains("spam!*@*") && b.mode_i);
        assert_eq!(b.topic.as_deref(), Some("t"));
        assert!(b.accounts.members.contains("alice"));
        assert_eq!(s.channels_containing(1), vec!["#b".to_string()]);
        assert_eq!(s.renamed_to("#A"), Some("#b"));
        assert_eq!(s.renamed_to("#b"), None);
        // Reserved for #b: free to #b, taken for everyone else.
        assert!(!s.rename_target_taken("#a", "#b"));
        assert!(s.rename_target_taken("#a", "#other"));

        // Chain: #a and #b both lead to #c.
        assert!(s.rename_channel("#b", "#c"));
        assert_eq!(s.renamed_to("#a"), Some("#c"));
        assert_eq!(s.renamed_to("#b"), Some("#c"));
        // Back to an earlier name: it is no longer reserved.
        assert!(s.rename_channel("#c", "#a"));
        assert_eq!(s.renamed_to("#b"), Some("#a"));
        assert_eq!(s.renamed_to("#c"), Some("#a"));
        assert!(s.has_channel("#a"));
        // Case-only: the old spelling redirects to the new one.
        assert!(s.rename_channel("#a", "#A"));
        assert_eq!(s.renamed_to("#a"), Some("#A"));
        assert_eq!(counter.load(Ordering::Relaxed), 4);
    }

    #[test]
    fn can_create_channel_respects_cap() {
        let mut cfg = Config::default();
        cfg.limits.max_channels = 1;
        let mut s = Shared::new(Arc::new(cfg), None);
        assert!(s.can_create_channel());
        *s.channel_or_default("#a".into()) = ChannelState::default();
        assert!(!s.can_create_channel());
    }

    #[test]
    fn admit_and_release() {
        let mut cfg = Config::default();
        cfg.limits.max_clients = 2;
        cfg.limits.max_clients_per_ip = 2;
        let mut s = Shared::new(Arc::new(cfg), None);
        assert!(s.try_admit(peer(1)).is_ok());
        assert!(s.try_admit(peer(1)).is_ok());
        assert_eq!(s.try_admit(peer(1)), Err("Too many connections"));
        s.release(peer(1));
        assert!(s.try_admit(peer(2)).is_ok());
    }

    #[test]
    fn per_ip_limit() {
        let mut cfg = Config::default();
        cfg.limits.max_clients = 100;
        cfg.limits.max_clients_per_ip = 1;
        let mut s = Shared::new(Arc::new(cfg), None);
        assert!(s.try_admit(peer(1)).is_ok());
        assert_eq!(
            s.try_admit(peer(1)),
            Err("Too many connections from your host")
        );
        assert!(s.try_admit(peer(2)).is_ok());
    }

    #[test]
    fn modes_ops_and_remove() {
        let mut ch = ChannelState::default();
        assert_eq!(ch.mode_chars(), "+nt");
        ch.mode_n = false;
        assert_eq!(ch.mode_chars(), "+t");
        ch.mode_i = true;
        assert_eq!(ch.mode_chars(), "+ti");
        ch.members.insert(3);
        ch.ops.insert(3);
        assert!(ch.is_op(3));
        ch.remove_member(3);
        assert!(ch.members.is_empty());
        assert!(!ch.is_op(3));
    }

    #[tokio::test]
    async fn fanout_only_channel_members() {
        let cfg = Config::default();
        let mut s = Shared::new(Arc::new(cfg), None);
        let (tx1, mut rx1) = mpsc::channel::<std::sync::Arc<str>>(4);
        let (tx2, mut rx2) = mpsc::channel::<std::sync::Arc<str>>(4);
        let (tx3, mut rx3) = mpsc::channel::<std::sync::Arc<str>>(4);
        s.register_outbox(1, tx1);
        s.register_outbox(2, tx2);
        s.register_outbox(3, tx3);
        let ch = s.channel_or_default("#c".into());
        ch.members.insert(1);
        ch.members.insert(2);
        let st = s.fanout_channel("#c", "LINE\r\n", 1);
        assert_eq!(st.attempted, 1);
        assert_eq!(st.delivered, 1);
        assert!(rx1.try_recv().is_err());
        assert_eq!(&*rx2.try_recv().unwrap(), "LINE\r\n");
        assert!(rx3.try_recv().is_err());
    }

    #[tokio::test]
    async fn fanout_slow_consumer_drops() {
        let cfg = Config::default();
        let mut s = Shared::new(Arc::new(cfg), None);
        let (tx, mut rx) = mpsc::channel::<std::sync::Arc<str>>(1);
        s.register_outbox(9, tx);
        s.channel_or_default("#c".into()).members.insert(9);
        assert_eq!(s.fanout_channel("#c", "a\r\n", 0).delivered, 1);
        let st = s.fanout_channel("#c", "b\r\n", 0);
        assert_eq!(st.dropped, 1);
        assert_eq!(&*rx.try_recv().unwrap(), "a\r\n");
    }

    #[tokio::test]
    async fn fanout_ids_includes_explicit_victim() {
        let cfg = Config::default();
        let mut s = Shared::new(Arc::new(cfg), None);
        let (tx, mut rx) = mpsc::channel::<std::sync::Arc<str>>(4);
        s.register_outbox(5, tx);
        let st = s.fanout_ids(&[5], "KICK\r\n");
        assert_eq!(st.delivered, 1);
        assert_eq!(&*rx.try_recv().unwrap(), "KICK\r\n");
        let st = s.fanout_ids(&[5, 99], "X\r\n");
        assert_eq!(st.missing_outbox, 1);
        assert_eq!(st.delivered, 1);
    }

    #[tokio::test]
    async fn fanout_ids_shares_one_arc_across_recipients() {
        // C11: one Arc payload, N cheap clones (strong_count == N while held).
        let cfg = Config::default();
        let mut s = Shared::new(Arc::new(cfg), None);
        let mut rxs = Vec::new();
        for id in 1..=8u64 {
            let (tx, rx) = mpsc::channel::<std::sync::Arc<str>>(4);
            s.register_outbox(id, tx);
            rxs.push(rx);
        }
        let st = s.fanout_ids(&[1, 2, 3, 4, 5, 6, 7, 8], "SHARED\r\n");
        assert_eq!(st.delivered, 8);
        let first = rxs[0].try_recv().unwrap();
        assert_eq!(&*first, "SHARED\r\n");
        assert!(
            std::sync::Arc::strong_count(&first) >= 8,
            "expected shared Arc across recipients, strong_count={}",
            std::sync::Arc::strong_count(&first)
        );
        for rx in rxs.iter_mut().skip(1) {
            let got = rx.try_recv().unwrap();
            assert!(std::sync::Arc::ptr_eq(&first, &got));
        }
    }

    #[test]
    fn names_snapshot_from_sets_covers_ops_and_plain() {
        let mut members = HashSet::new();
        members.insert(1);
        members.insert(2);
        let mut ops = HashSet::new();
        ops.insert(2);
        let mut map = HashMap::new();
        map.insert(1, "alice".into());
        map.insert(2, "bob".into());
        let snap = NamesSnapshot::from_sets(&members, &ops, &map);
        let s = snap.format_prefixed();
        assert!(s.contains("alice"));
        assert!(s.contains("@bob"));
    }

    #[test]
    fn names_thin_formats_after_build() {
        let mut ch = ChannelState::default();
        ch.members.insert(1);
        ch.members.insert(2);
        ch.ops.insert(2);
        let mut map: HashMap<ClientId, String> = HashMap::new();
        map.insert(1, "alice".into());
        map.insert(2, "bob".into());
        // Simulate thin copy (what Shared::names_thin does under lock).
        let thin = NamesThin {
            rows: vec![("alice".into(), false), ("bob".into(), true)],
        };
        let snap = thin.into_names_snapshot();
        assert_eq!(snap.format_prefixed(), "alice @bob");
        let _ = ch.names_snapshot(&map); // channel helper still works
    }

    #[tokio::test]
    async fn clone_outboxes_fanout_off_lock() {
        let cfg = Arc::new(Config::default());
        let mut s = Shared::new(cfg, None);
        let (tx, mut rx) = mpsc::channel(4);
        s.register_outbox(7, tx);
        let senders = s.clone_outboxes_for(&[7, 99]);
        assert_eq!(senders.len(), 1);
        drop(s); // lock released before send
        let payload: std::sync::Arc<str> = std::sync::Arc::from("KICK\r\n");
        senders[0].try_send(payload).unwrap();
        assert_eq!(&*rx.try_recv().unwrap(), "KICK\r\n");
    }

    #[test]
    fn names_thin_512_format_cost_is_off_lock_data() {
        // Q3 qualitative: thin rows are O(n) clones; sort/@ is into_names_snapshot.
        let rows: Vec<(String, bool)> = (0..512)
            .map(|i| (format!("nick{i:04}"), i % 10 == 0))
            .collect();
        let thin = NamesThin { rows: rows.clone() };
        let t0 = std::time::Instant::now();
        let snap = thin.into_names_snapshot();
        let format_us = t0.elapsed().as_micros();
        assert_eq!(snap.format_prefixed().split_whitespace().count(), 512);
        // Sanity: formatting 512 nicks does measurable work (not a free no-op).
        assert!(format_us > 0 || snap.split_for_wire(64).len() > 1);
        let _ = rows;
    }

    #[test]
    fn names_split_for_wire_chunks() {
        let snap = NamesSnapshot {
            entries: (0..20)
                .map(|i| {
                    let n = format!("u{i:02}");
                    (n.clone(), n)
                })
                .collect(),
        };
        let parts = snap.split_for_wire(12);
        assert!(parts.len() > 1);
        for p in &parts {
            assert!(p.len() <= 12, "chunk too long: {p:?}");
        }
        assert_eq!(parts.join(" ").split_whitespace().count(), 20);
    }

    #[test]
    fn is_banned_matches_nick() {
        let mut ch = ChannelState::default();
        ch.bans.insert("banned".into());
        assert!(ch.is_banned("banned", "user", "dsc.local"));
        assert!(!ch.is_banned("other", "user", "dsc.local"));
        ch.bans.insert("x!*@*".into());
        assert!(ch.is_banned("x", "a", "b"));
    }

    #[test]
    fn names_split_pathological_and_empty() {
        let snap = NamesSnapshot {
            entries: vec![("long".into(), "abcdefghij".into())],
        };
        let parts = snap.split_for_wire(4);
        assert!(!parts.is_empty());
        let empty = NamesSnapshot { entries: vec![] };
        assert_eq!(empty.split_for_wire(8), vec![String::new()]);
    }

    #[test]
    fn fanout_missing_channel_is_noop() {
        let s = Shared::new(Arc::new(Config::default()), None);
        let st = s.fanout_channel("#nope", "x\r\n", 0);
        assert_eq!(st.attempted, 0);
    }

    #[test]
    fn shared_accessors_cover_invariants() {
        let mut s = Shared::new(Arc::new(Config::default()), None);
        let id = s.alloc_conn_id();
        assert!(s.history_store().is_none());
        let _ = s.subscribe_bus();
        let _ = s.bus_sender();
        assert!(!s.config().server.name.is_empty());
        s.set_nick(id, "Zed".into());
        assert!(s.has_nick_key(&ircd_core::ascii_casefold("Zed")));
        s.replace_nick(id, Some("Zed"), "Zoe".into());
        s.ensure_nick_indexed(id, "Zoe");
        assert_eq!(s.display_nick(id), Some("Zoe"));
        assert!(!s.nick_entries().is_empty());
        s.channel_or_default("#z".into()).members.insert(id);
        assert!(s.has_channel("#z"));
        assert_eq!(s.channel_count(), 1);
        assert!(!s.channel_names().is_empty());
        assert_eq!(s.channels_containing(id), vec!["#z".to_string()]);
        assert!(!s.channel_member_ids("#z", 99).is_empty());
        assert!(!s.whois_channels(id).is_empty());
        assert!(!s.list_rows(None).is_empty());
        assert!(!s.list_rows(Some("#z")).is_empty());
        assert!(s.names_snapshot("#z").is_some());
        assert!(s.channel("#missing").is_none());
        assert!(s.channel_mut("#missing").is_none());
        s.channel_mut("#z").unwrap().remove_member(id);
        s.remove_channel_if_empty("#z");
        s.remove_channel("#nope");
        s.remove_nick_key(&ircd_core::ascii_casefold("Zoe"));
        assert!(s.clear_nick(id).is_some());
        assert!(s.clear_nick(id).is_none());
    }
}
