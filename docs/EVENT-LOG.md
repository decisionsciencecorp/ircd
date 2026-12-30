# Event log (sidecar feed)

Status: **implemented** (v1). This document is the contract for the local, append-only event log that dsc-ircd writes and sidecars read. The writer is `crates/ircd/src/event_log.rs`, hooked into `PRIVMSG`, `NOTICE`, `TAGMSG`, `JOIN`, `PART`, `KICK`, org-mode `MODE +A` / `-A` and `+o` / `-o`, and SASL success in `crates/ircd/src/session/` (helpers in `session/message.rs`) and opened at startup in `main.rs`. Tests: `event_log.rs` and `session/message.rs` unit tests, `crates/ircd/tests/event_log_e2e.rs`, (echo, org mode) `crates/ircd/tests/org_mode_e2e.rs`, and (multiline) `crates/ircd/tests/multiline_e2e.rs`.

Everything here is written so that a sidecar author can work from it without guessing. Where the code shapes a decision, the relevant file is named.

## 1. Purpose and non-goals

Extras for dsc-ircd (search, DM archive, reactions, notifications, bridges) run **beside** the daemon as separate processes. A sidecar cannot store a direct message or a reaction it never sees. Today:

- channel `PRIVMSG` is stored in SQLite history (`crates/ircd/src/history.rs`);
- nick-to-nick `PRIVMSG`, all `NOTICE`, and all `TAGMSG` are delivered live and then forgotten;
- client-only (`+`) tags are relayed live and never stored.

The event log closes that gap. The daemon appends one line per accepted message to a local file. Sidecars tail it. Operator steps for turning the log on and installing the org-chat sidecar are in [SIDECARS.md](SIDECARS.md).

A sidecar that serves stored messages back (history, DM archive) must also know **who may read what**. IRC nicks are not bound to accounts, so the log carries SASL account names for the sender (`account`), for the recipient of a direct message (`target_account`), and for channel membership changes (`JOIN` / `PART` / `KICK` records, [section 4.1](#41-membership-records)). The sidecar authorizes by account, never by nick.

The event log is **not**:

- **A plugin or module API.** Nothing is loaded into the daemon. There are no callbacks, no hooks, no `dlopen`, no IPC socket. The daemon writes a file; that is the whole interface.
- **A replacement for `CHATHISTORY`.** SQLite history, JOIN auto-replay, and `CHATHISTORY` keep their current behavior. Clients never read the event log. See [section 10](#10-relation-to-history-sqlite).
- **A server-to-server link.** dsc-ircd has no S2S protocol and this does not add one. The log is local to one host and one daemon.
- **A write path into the daemon.** Sidecars cannot inject messages through it. A sidecar that wants to speak does so as an ordinary IRC client.
- **An audit log of everything.** Only the message commands, membership records, and org-mode archive and operator records in [section 4](#4-events-that-are-written) are written.

## 2. File format

- **NDJSON**: one JSON object per line.
- **UTF-8.** IRC lines that reach this point are already valid UTF-8 strings in the daemon.
- Every record ends with a single `\n` (LF, `0x0A`). No `\r`. No blank lines between records.
- A record never contains a raw newline. JSON string escaping (`\n`, `\u0000`, …) covers anything that would otherwise break a line. Message text cannot carry CR/NUL or other control characters because `field_has_control` rejects or drops them first. The one exception is LF inside the `text` of an org-mode multiline message ([section 13](#13-org-mode-multiline-messages)), which JSON writes as `\n`.
- **Append-only.** The daemon opens the file with `O_APPEND` and only ever adds lines at the end. It never rewrites, reorders, or deletes earlier lines.
- **One record per `write`.** The writer serializes the full record including the trailing `\n` into one buffer and appends it in one write call, so a reader does not see half a record under normal operation.
- **File order is authoritative.** Records appear in the order the daemon accepted the messages. `ts` is not guaranteed to be strictly increasing (wall-clock steps, millisecond collisions). Use file order, not `ts`, to sequence events.
- **Torn tail after a crash.** If the daemon dies mid-write, the file may end without a `\n`. On the next start the writer appends a lone `\n` before its first record, so the fragment becomes its own line. Readers must skip any line that does not parse as a JSON object (see [section 11](#11-sidecar-contract)).
- Field order inside an object is not significant. The examples below use a fixed order for readability only.

Record size is bounded by existing limits: `max_line_bytes` for the IRC line plus the 4096-byte tag block cap in `ircd_core::tags::MAX_TAG_BLOCK_BYTES`, plus JSON overhead. An org-mode multiline message has at most 16384 bytes of `text` (`max-bytes`), plus the same tag block cap.

## 3. Record fields

Every record has exactly these fields in v1. All are always present, in message and membership records alike. Later versions may add fields; they will not remove or retype these. `target_account` was added after the first v1 release; because it is additive, `v` stays `1` (sidecar rule 4: ignore unknown fields).

| Field | JSON type | Meaning |
|-------|-----------|---------|
| `v` | number | Record format version. `1` for everything in this document. |
| `ts` | string | Time the daemon accepted the message. RFC3339 UTC, millisecond precision, `Z` suffix: `2026-12-28T15:04:05.123Z`. This is the exact output of `ircd_core::tags::unix_ms_to_rfc3339`, the same formatter that produces the IRCv3 `time=` tag and history timestamps. |
| `msgid` | string | Message id. See [3.1](#31-msgid). |
| `command` | string | `"PRIVMSG"`, `"NOTICE"`, or `"TAGMSG"` for messages; `"JOIN"`, `"PART"`, or `"KICK"` for membership records ([4.1](#41-membership-records)); `"ARCHIVE"` or `"UNARCHIVE"` for org-mode archive records ([4.2](#42-archive-records)); `"OP"` or `"DEOP"` for org-mode operator records ([4.3](#43-operator-records)); `"RENAME"` for org-mode rename records ([4.4](#44-rename-records)). Upper case. |
| `prefix` | string | Prefix of the client that acted, as the daemon puts it on the wire, without the leading `:`. Form `nick!user@host`. For messages, `JOIN`, and `PART` this is the sender / member. For `KICK` it is the **kicker**. For `ARCHIVE` / `UNARCHIVE` and `OP` / `DEOP` it is the operator who set the mode. For `RENAME` it is the operator who renamed the channel. |
| `account` | string or `null` | Messages: SASL account name of the sender, `null` when the sender did not authenticate. Recorded for all three message commands, including `NOTICE` (which today does not carry the `account` tag on the wire). Membership records: the account **whose membership changed** (the joiner, the leaver, the kicked account), never `null`. Archive records: the **operator** who set `+A` / `-A`, never `null`. Rename records: the **operator** who renamed the channel, never `null`. Never the empty string. |
| `target_account` | string or `null` | SASL account of the **recipient connection** for nick-target `PRIVMSG`, `NOTICE`, and `TAGMSG`, read under the same state lock that resolves the nick to a connection. In [org mode](#12-org-mode-offline-messages-edits-and-deletes), a `PRIVMSG` or `TAGMSG` to a configured account that is **offline** records that account (canonical spelling from `[[accounts]]`). `null` when the recipient did not authenticate, for every channel target, and for every membership, archive, operator, and rename record. Never the empty string. |
| `target` | string | Channel name or nick exactly as the sender wrote it. Not case-folded. Compare with ASCII case-folding (`CASEMAPPING=ascii`). A target starting with `#` is a channel; anything else is a nick. Membership and archive records: the channel. Rename records: the channel's **old** name. |
| `text` | string | Message text: the final parameter, without the leading `:`. For an org-mode multiline message, the combined value with lines joined by `\n` ([section 13](#13-org-mode-multiline-messages)). Always `""` for `TAGMSG`, even if the client sent a trailing parameter. Always `""` for membership and archive records (no part or kick reason). Rename records: the channel's **new** name (no reason). |
| `tags` | object | Client-only tags the sender attached. See [3.2](#32-tags). `{}` when there are none. Always `{}` for membership, archive, and rename records. |

`v` is not in the card's field list. It is included because the sidecar contract says to ignore unknown fields; a version number is the one field a sidecar can use to refuse a format it does not understand instead of misreading it.

### 3.1 msgid

There are two msgid forms. Both are opaque strings to a sidecar; it should never parse them.

| Event | msgid | Source |
|-------|-------|--------|
| Channel `PRIVMSG`, history enabled and the SQLite append succeeded | `dsc{id}`, e.g. `dsc4182` | `HistMsg::msgid()`. Unchanged from today. `ts` in the log is the same `ts_ms` stored in the SQLite row. |
| Everything else: nick `PRIVMSG`, channel `PRIVMSG` with history off or after a failed SQLite append, all `NOTICE`, all `TAGMSG`, all membership and archive records | `dse-{boot}-{seq}`, e.g. `dse-1798470000000-17` | Assigned by the event-log writer. Messages and membership records share one counter. |

For the `dse` form:

- `{boot}` is the daemon start time in unix milliseconds, decimal, fixed for the life of the process.
- `{seq}` is a per-process counter, decimal, starting at `1`, incremented for every `dse` id handed out.
- Together they are unique per log file as long as only one daemon writes that file, which the startup lock in [section 7](#7-permissions-and-startup-refusal) guarantees.
- The prefix is deliberately not `dsc`. `HistoryStore::parse_msgid` accepts `dsc<integer>` only, so a `dse` id can never be mistaken for a SQLite row id by `CHATHISTORY`.

**Wire consistency.** A reaction or reply references its parent by msgid (`+draft/reply`). That only works if the recipient saw the same id the log recorded. Therefore, **when the event log is enabled**, the daemon also puts the assigned msgid and a matching `time=` on the relayed line for every logged event that does not already carry one (nick `PRIVMSG`, `NOTICE`, `TAGMSG`, and untagged channel `PRIVMSG`). The existing `adapt_bus_line` path then strips or keeps those tags per recipient caps, exactly as it does for history-tagged channel lines. When the event log is disabled, wire output is the same as before the log existed.

A sender that enabled `echo-message` receives its own copy of the relayed line, with the same `msgid` and `time` the recipients and the log have ([protocol.md § Echo message](protocol.md#echo-message)). That is how a client learns the id of a message it just sent, for later replies, reactions, edits, and deletes. A sender without `echo-message` never sees its own msgid.

Membership, archive, and operator records put nothing on the wire. Their `dse` id exists only in the log.

### 3.2 tags

`tags` is a **JSON object**, not the wire tag string.

- Keys are the client-only tag names including the leading `+`, e.g. `"+draft/reply"`.
- Values are the **unescaped** tag values as JSON strings (IRCv3 `\:` → `;`, `\s` → space, and so on, via `unescape_tag_value`).
- A tag sent without a value, or with an empty value, is recorded as `""`. IRCv3 treats those two forms as equivalent.
- If the client repeats a key, the last occurrence wins, as IRCv3 message-tags specifies.
- Only `+` tags are recorded: the same set `client_only_tag_payload` selects for relay today. Server-assigned tags (`msgid`, `time`, `account`) are already their own fields. Other non-`+` tags a client sends (`label`, `batch`, …) are not relayed today and are not recorded. The one non-`+` key is the server-set `dsc/op` on org-mode `JOIN` records ([4.3](#43-operator-records)).
- Tags are recorded whether or not the sender negotiated `message-tags`. If the daemon parsed them, they are recorded.
- **Wire and log agree.** Relay to `message-tags` recipients unescapes each client tag value and escapes it once (`escape_client_tag_block`), so the value a recipient unescapes equals the value in `tags`. A lone trailing `\` is dropped in both places. (Before card #9020 the relay escaped the already-escaped wire value a second time, so `+note=a\sb` arrived as `a\\sb`.)

Why an object and not the raw wire string:

1. **One escaping layer, not two.** A wire string carries IRCv3 escapes inside JSON escapes. Every sidecar would need a correct IRCv3 unescaper, and some would get it wrong. With an object, any JSON parser gives the real value.
2. **Direct lookup.** A reaction sidecar reads `tags["+draft/react"]`. It does not split on `;` and `=`.
3. **Nothing useful is lost.** IRCv3 gives tag order no meaning and defines last-wins for duplicates. The only thing the object drops is the exact client byte form, which no sidecar should depend on.

## 4. Events that are written

A record is written when the daemon **accepts** one of these for delivery, after the same permission checks that gate live fanout today:

| Command | Target | Written when |
|---------|--------|--------------|
| `PRIVMSG` | channel | The sender may speak (member, or channel not `+n`). Written whether or not SQLite history is on. |
| `PRIVMSG` | nick | The target nick exists, or (org mode) names a configured account that is offline. |
| `NOTICE` | channel | The sender may speak (same rule as `PRIVMSG`). |
| `NOTICE` | nick | The target nick exists. |
| `TAGMSG` | channel | The sender has `message-tags` and may speak. |
| `TAGMSG` | nick | The sender has `message-tags` and the target nick exists, or (org mode) names a configured account that is offline. |

A message that the daemon rejects (`401`, `404`, `421`, `461`) or silently drops (a `NOTICE` with control characters, a `NOTICE` to a missing nick) is **not** written. The log records what was delivered, not what was attempted.

One record is written per accepted message, regardless of how many recipients it reaches. A channel message to 50 members is one line.

Writes happen once per message on the sender's session, in the same place the live line is built. They do not happen per recipient in fanout.

### 4.1 Membership records

A history sidecar needs to know which **accounts** were in a channel, and when, to decide who may read its stored messages. Membership records give it that, for SASL-authenticated clients only:

| Command | Written when | `account` | `prefix` |
|---------|--------------|-----------|----------|
| `JOIN` | A SASL-authenticated client joins a channel it was not already in (after the `JOIN` succeeds). | The joiner | The joiner |
| `JOIN` | A client that is already in channels completes SASL. One record per channel it is in at that moment, in channel-name order. | The new account | The client |
| `PART` | A SASL-authenticated client parts a channel it is in. | The leaver | The leaver |
| `KICK` | A SASL-authenticated client is kicked from a channel. Whoever kicks does not need to be authenticated. | The **kicked** client | The kicker |
| `KICK` | Org mode: an op kicks a member account that is offline ([protocol.md § Offline kick](protocol.md#offline-kick)). Same shape as the row above. | The **kicked** account (canonical spelling) | The kicker |

`target` is the channel, `text` is `""`, `tags` is `{}` (except the org-mode `dsc/op` tag on `JOIN`, [4.3](#43-operator-records)), `target_account` is `null`, and `msgid` is a `dse` id.

**Not written** for membership:

- Clients without a SASL account. Their joins, parts, and kicks produce nothing. If such a client later authenticates, the SASL row above covers the channels it is in then.
- Failed or no-op attempts: `403`, `405`, `471`, `473`, `474`, a `JOIN` to a channel the client is already in, a `PART` answered with `442`, a `KICK` answered with `441` or `482`.
- `QUIT`, disconnect (EOF, timeout, flood, error), and `KILL`. These end a **connection**, not an account's membership. Membership is durable across disconnects: an account stays a member of a channel, as far as the log is concerned, until a `PART` or `KICK` record for that account and channel. A later `JOIN` by the same account is a repeat and changes nothing.
- `NICK` changes, channel mode changes (except `+A` / `-A`, [4.2](#42-archive-records), and `+o` / `-o`, [4.3](#43-operator-records)), `INVITE`, and channel removal when the last member leaves.
- Org mode channel renames. They write one `RENAME` record ([4.4](#44-rename-records)), never `PART` / `JOIN`, even for clients shown the fallback lines.
- Org mode's replacement of an older connection by a newer one of the same account. It ends a connection, like `QUIT`.

Membership records change no wire output. Clients see the same `JOIN`, `PART`, and `KICK` lines with or without the log.

**Ordering.** A membership record is queued on the acting session right after the state change (after the member is added or removed). Records from different sessions are not synchronized with each other, so a channel message accepted at the same instant as a join or part may land on either side of the membership record. A sidecar should not treat a single boundary message as a security guarantee in either direction.

### 4.2 Archive records

Org mode only ([protocol.md § Archived channels](protocol.md#archived-channels)). A channel op or IRC operator sets `MODE #c +A` to make a channel read-only and `MODE #c -A` to undo it.

| Command | Written when | `account` | `prefix` |
|---------|--------------|-----------|----------|
| `ARCHIVE` | `+A` turns the flag on (it was off). | The **operator** who set the mode | The operator |
| `UNARCHIVE` | `-A` turns the flag off (it was on). | The operator | The operator |

`target` is the channel, `text` is `""`, `tags` is `{}`, `target_account` is `null`, and `msgid` is a `dse` id. These are **not** membership records: they change no one's membership, and `account` names who acted, not who joined or left. Do not fold them into the membership set.

One `MODE` line may carry several changes (`+A-A`); each one that flips the flag writes its own record, in order. Not written: `+A` on a channel that is already archived, `-A` on one that is not, a `MODE` answered with `482`, and `A` with org mode off (`472`).

While a channel is archived the daemon refuses `PRIVMSG`, `NOTICE`, and `TAGMSG` to it with `404`, so no message records for that channel appear between an `ARCHIVE` and the next `UNARCHIVE`. Membership records still do.

### 4.3 Operator records

Org mode only. A sidecar that limits some actions to channel operators learns who they are from the log.

- Every `JOIN` record written for an org-mode join carries the server-set tag `dsc/op`: `"1"` when the joining account is a channel operator (including the account that created the channel), `"0"` otherwise. It is authoritative for that account at that point in the log. Clients cannot set it, because only `+` tags are copied from the wire. The key is absent with org mode off and in logs written by older daemons.

| Command | Written when | `account` | `prefix` |
|---------|--------------|-----------|----------|
| `OP` | `MODE #c +o <nick>` makes the account an operator. | The **member** who gained it | Who set the mode |
| `DEOP` | `MODE #c -o <nick>` takes it away. | The **member** who lost it | Who set the mode |

`target` is the channel, `text` is `""`, `tags` is `{}`, `target_account` is `null`, and `msgid` is a `dse` id. These records change no one's membership. A `MODE` that leaves the status as it was, or fails, writes nothing. After a `PART` or `KICK` the account is no longer a member; if it rejoins, the new `JOIN` record states its status again.

### 4.4 Rename records

Org mode only ([protocol.md § Channel rename](protocol.md#channel-rename)). A channel op renames a channel with `RENAME <old> <new>`.

| Command | Written when | `account` | `target` | `text` | `prefix` |
|---------|--------------|-----------|----------|--------|----------|
| `RENAME` | A `RENAME` succeeds. | The **operator** who renamed it | The **old** name | The **new** name | The operator |

`target_account` is `null`, `tags` is `{}`, and `msgid` is a `dse` id. Capable clients see the same `msgid` (and `time`) on their `RENAME` line when they have `message-tags`. The rename reason is not recorded. These records change no one's membership; `account` names who acted.

Exactly one record is written per rename. Nothing is written for a refused `RENAME` (`403`, `442`, `461`, `482`, any `FAIL RENAME`), for a `JOIN` of an old name (`FAIL JOIN CHANNEL_RENAMED`, `470`, `403`), or for the `PART` / `JOIN` lines that clients without the capability are shown. Those lines are display only, and every member stays a member.

**Ordering.** The record is queued while the daemon holds the lock that renames the channel. Every record for the channel before it in the file names the old name, and every record after it names the new name. The one exception is the same race as in [4.1](#41-membership-records): a message accepted just before the rename may be written just after the record, still naming the old name. Its SQLite row is moved to the new name anyway. A sidecar should therefore treat the old name as an alias of the channel after the record, not as a channel that ended.

**Folding renames (sidecar).** Keep a map from channel name (ASCII case-folded) to a stable channel identity. On `RENAME`, point the new name at the identity of `target` and keep the old name pointing at it too: the daemon reserves old names for good, so no other channel will ever use one. A later `RENAME` back to an earlier name is the same channel again. Membership, authorization (rule 11), and edit/delete matching (rule 14) all follow the identity, not the name.

```json
{"v":1,"ts":"2026-12-29T11:00:00.000Z","msgid":"dse-1798470000000-40","command":"RENAME","prefix":"alice!alice@dsc.local","account":"alice","target_account":null,"target":"#boaring","text":"#boring","tags":{}}
```

## 5. Events that are not written

- Connection events and the membership cases excluded in [4.1](#41-membership-records): `QUIT`, `KILL`, connect, disconnect, and `JOIN` / `PART` / `KICK` of clients without a SASL account or that failed.
- `NICK`, `MODE` (other than org-mode `+A` / `-A` and `+o` / `-o`), `TOPIC`, `INVITE`, `AWAY`.
- The `PART` / `JOIN` fallback lines a client without `draft/channel-rename` is shown for a rename, and `JOIN` redirects of an old channel name (org mode, [4.4](#44-rename-records)).
- Operator commands, registration, `CAP`, `AUTHENTICATE`, `PING`/`PONG`, and every other command not listed in [section 4](#4-events-that-are-written).
- Server-generated messages: numerics, server notices, history playback batches, the `301` away auto-reply.
- Rejected or dropped messages (see section 4).
- Anything that would carry a secret: `OPER` and `AUTHENTICATE` payloads, passwords, keys. None of the written commands carry credentials, and the `account` and `target_account` fields are account **names** only. A SASL success writes `JOIN` records, never the `AUTHENTICATE` exchange.

### Typing indicators

`TAGMSG` **is** written, including `TAGMSG` whose only tag is `+typing`. The daemon does not inspect tag names to decide whether to log; a sidecar decides what to keep.

That raw row does not change what typing means. **Typing stays ephemeral for replay.** A sidecar that replays, archives, or re-serves history must not present `+typing` as a stored event, and `+typing` never enters SQLite history or `CHATHISTORY`. A sidecar should treat a `TAGMSG` whose `tags` contain only `+typing` as noise unless it has a live-only use for it.

## 6. Configuration

A new top-level TOML section. Same conventions as the rest of `config.toml`: every key has a default, a missing section means all defaults, and unknown keys are ignored (the config structs do not use `deny_unknown_fields`).

```toml
# Local append-only NDJSON event log for sidecars. See docs/EVENT-LOG.md.
[event_log]
enabled = false
path = "./data/events.ndjson"
```

| Key | Default | Meaning |
|-----|---------|---------|
| `enabled` | `false` | `true` turns on the writer, the `dse` msgid assignment, and the matching wire tags in [3.1](#31-msgid). |
| `path` | `./data/events.ndjson` | Log file. Created if missing. Parent directory is created or forced to mode `0700`. File must not be group- or world-accessible. |

Why off by default: the file holds direct messages. An operator should opt in to keeping them on disk. `[history]` defaults on because it only stores channel traffic that every member already saw.

The default path sits beside `./data/history.sqlite3`, so the existing `0700` data directory covers both.

No CLI flag is proposed for v1. The section is config-file only.

## 7. Permissions and startup refusal

The log contains direct messages. It gets the same treatment as TLS keys and the history database ([security.md](security.md), `crates/ircd/src/fs_perms.rs`):

- **Parent directory** is created if missing and set to `0700` (`ensure_private_dir`).
- **File** is created with mode `0600`.
- An **existing file** whose mode has any group or other bit set (`mode & 0o077 != 0`, `is_world_or_group_accessible`) is **refused**. The daemon does not chmod it into compliance; an operator who loosened it on purpose has to fix it on purpose. This is the same check `ensure_private_file` performs.
- The file must be a **regular file**. A symlink, FIFO, or device at `path` is refused.

When `enabled = true` and any of these checks fail, the daemon **refuses to start**: it logs the reason and exits non-zero before binding any listener.

This is stricter than `[history]`, where an open failure logs a warning and the server runs without history (`main.rs`). The difference is deliberate. If history silently turns off, clients see less scrollback. If the event log silently turns off, sidecars lose DMs with no signal, and an operator who asked for a log would not get one.

**Single writer.** At startup the daemon takes an exclusive advisory lock (`flock(LOCK_EX | LOCK_NB)`) on the open log file and holds it for its lifetime. If the lock is held, it refuses to start. This prevents two daemons interleaving into one file and keeps `dse` ids unique. Readers do not lock.

**Who can read it.** Because the file is `0600`, a sidecar must run as the same Unix user as the daemon (or as root). v1 offers no group-read option. A sidecar that needs a different user is out of scope for v1.

**Runtime write failures** (disk full, I/O error) never block or fail message delivery. The record is dropped and the daemon logs a warning, rate-limited. v1 does not retry. A sidecar may see a gap; it has no way to detect one beyond operator logs. This is a known v1 limit. The same applies if the writer falls behind: sessions hand records to a bounded queue (4096 records) without waiting, and a record that does not fit is dropped with the same kind of warning. If a write lands only partly, the next record is preceded by a lone `\n` so it starts on its own line.

The writer follows the existing lock rule in [architecture.md](architecture.md): no `Shared` lock held across the write, and no blocking file I/O on the runtime. One dedicated writer thread owns the file and receives serialized records over a bounded channel. That satisfies both rules and gives the single total order in section 2.

No `fsync` per record in v1. Records reach the kernel on each write; a power loss may lose the last few.

## 8. Rotation and size

v1 policy: **no rotation, no size cap, no retention.** The file grows until an operator acts.

- To truncate or archive, **stop the daemon first**, then move, compress, or truncate the file, then start it. The daemon recreates the file `0600` if it is gone.
- Do not truncate or rename the file while the daemon runs. The daemon keeps its descriptor open, so a renamed file keeps receiving writes under its old name. A live truncate, including `logrotate` `copytruncate`, races the writer and can lose records written between the copy and the cut, and a sidecar mid-read cannot tell which.
- No rotation service, SIGHUP reopen, or built-in retention is added in v1. If size becomes a problem, that is a later card.

Sidecars must cope with the operator's offline truncate or replace. See section 11.

## 9. Examples

Each example is one line in the file. They are shown one per block for readability.

Channel `PRIVMSG` (history on, so the msgid is the SQLite row):

`alice` (SASL account `alice`) joins `#lab`:

```json
{"v":1,"ts":"2026-12-28T15:04:01.010Z","msgid":"dse-1798470000000-16","command":"JOIN","prefix":"alice!alice@203.0.113.7","account":"alice","target_account":null,"target":"#lab","text":"","tags":{}}
```

Channel `PRIVMSG` (history on, so the msgid is the SQLite row):

```json
{"v":1,"ts":"2026-12-28T15:04:05.123Z","msgid":"dsc4182","command":"PRIVMSG","prefix":"alice!alice@203.0.113.7","account":"alice","target_account":null,"target":"#lab","text":"build is green","tags":{}}
```

Nick `PRIVMSG` from an unauthenticated sender to `alice`, who is logged in:

```json
{"v":1,"ts":"2026-12-28T15:04:09.870Z","msgid":"dse-1798470000000-17","command":"PRIVMSG","prefix":"bob!bob@198.51.100.4","account":null,"target_account":"alice","target":"alice","text":"got a minute?","tags":{}}
```

`TAGMSG` reply marker pointing at the channel message above:

```json
{"v":1,"ts":"2026-12-28T15:04:11.002Z","msgid":"dse-1798470000000-18","command":"TAGMSG","prefix":"bob!bob@198.51.100.4","account":null,"target_account":null,"target":"#lab","text":"","tags":{"+draft/reply":"dsc4182"}}
```

`TAGMSG` reaction to the DM above (`bob` is not logged in, so `target_account` is `null`):

```json
{"v":1,"ts":"2026-12-28T15:04:14.551Z","msgid":"dse-1798470000000-19","command":"TAGMSG","prefix":"alice!alice@203.0.113.7","account":"alice","target_account":null,"target":"bob","text":"","tags":{"+draft/react":"👍","+draft/reply":"dse-1798470000000-17"}}
```

Typing indicator (written, and ephemeral for replay, per section 5):

```json
{"v":1,"ts":"2026-12-28T15:04:15.300Z","msgid":"dse-1798470000000-20","command":"TAGMSG","prefix":"alice!alice@203.0.113.7","account":"alice","target_account":null,"target":"#lab","text":"","tags":{"+typing":"active"}}
```

`carol` (account `carol`, op) kicks `alice` from `#lab`. `prefix` is the kicker, `account` the kicked account:

```json
{"v":1,"ts":"2026-12-28T15:04:20.004Z","msgid":"dse-1798470000000-21","command":"KICK","prefix":"carol!carol@192.0.2.9","account":"alice","target_account":null,"target":"#lab","text":"","tags":{}}
```

`dave` was in `#lab` and `#ops` before authenticating as account `dave`; SASL success writes one `JOIN` per channel:

```json
{"v":1,"ts":"2026-12-28T15:04:25.700Z","msgid":"dse-1798470000000-22","command":"JOIN","prefix":"dave!dave@192.0.2.40","account":"dave","target_account":null,"target":"#lab","text":"","tags":{}}
{"v":1,"ts":"2026-12-28T15:04:25.700Z","msgid":"dse-1798470000000-23","command":"JOIN","prefix":"dave!dave@192.0.2.40","account":"dave","target_account":null,"target":"#ops","text":"","tags":{}}
```

`dave` parts `#ops`:

```json
{"v":1,"ts":"2026-12-28T15:04:30.115Z","msgid":"dse-1798470000000-24","command":"PART","prefix":"dave!dave@192.0.2.40","account":"dave","target_account":null,"target":"#ops","text":"","tags":{}}
```

In org mode, `carol` kicks `bob` while `bob` is offline. Same shape as any `KICK`:

```json
{"v":1,"ts":"2026-12-28T15:04:32.500Z","msgid":"dse-1798470000000-25","command":"KICK","prefix":"carol!carol@dsc.local","account":"bob","target_account":null,"target":"#lab","text":"","tags":{}}
```

`carol` archives `#lab`, then unarchives it. `account` is the operator:

```json
{"v":1,"ts":"2026-12-28T15:04:40.000Z","msgid":"dse-1798470000000-26","command":"ARCHIVE","prefix":"carol!carol@dsc.local","account":"carol","target_account":null,"target":"#lab","text":"","tags":{}}
{"v":1,"ts":"2026-12-28T15:09:12.250Z","msgid":"dse-1798470000000-27","command":"UNARCHIVE","prefix":"carol!carol@dsc.local","account":"carol","target_account":null,"target":"#lab","text":"","tags":{}}
```

A file holding these events is those lines in that order, each ending in `\n`.

## 10. Relation to `[history]` SQLite

The two stores are independent and both may be on.

| | `[history]` SQLite | `[event_log]` NDJSON |
|---|---|---|
| Stores | Channel `PRIVMSG` only | Channel and nick `PRIVMSG`, `NOTICE`, `TAGMSG`; account `JOIN` / `PART` / `KICK`; org `ARCHIVE` / `UNARCHIVE`, `OP` / `DEOP`, `RENAME` |
| Client tags | Not stored | Stored (`tags`) |
| Readers | The daemon (`CHATHISTORY`, JOIN replay) | Sidecars only |
| Retention | `max_per_channel`, `max_total_rows` | None in v1 |
| Default | On | Off |
| Open failure | Warn, run without history | Refuse to start |

- Channel `PRIVMSG` still goes to SQLite exactly as today. The event log is **additional**: the same message is also written to the log, with the same `dsc{id}` msgid and the same timestamp.
- The writer runs after the SQLite append so it can reuse that row's id and `ts_ms`. If the append fails, the log still gets the record with a `dse` id.
- Nothing is backfilled. Turning the log on does not copy existing SQLite rows into it.
- In org mode a channel `PRIVMSG` tagged `+dsc/edit` is **not** appended to SQLite; it is logged with a `dse` msgid ([section 12](#12-org-mode-offline-messages-edits-and-deletes)).
- In org mode the author's channel delete (`+dsc/delete` naming a `dsc` msgid) blanks that SQLite row in place: same id and timestamp, empty text, marked deleted. `CHATHISTORY` and JOIN replay show `[message deleted]` for it. The event log is not touched: the original record keeps its text and the delete is one more `TAGMSG` record ([section 12](#12-org-mode-offline-messages-edits-and-deletes)).
- `CHATHISTORY` does not read the log and cannot resolve a `dse` msgid. DMs, notices, and tag-only messages remain unavailable through `CHATHISTORY`. Serving them to clients is a sidecar's job, not the daemon's.
- `[history] enabled = false` with `[event_log] enabled = true` is valid. Every record then has a `dse` msgid.
- An org-mode `RENAME` moves the channel's SQLite rows to the new name and keeps their ids. A `dsc` msgid written under the old name stays valid. `CHATHISTORY` serves it under the new name.

## 11. Sidecar contract

A sidecar that reads the event log:

1. **Tails from its last byte offset.** Persist the offset of the end of the last complete line processed. On restart, seek there and continue. Read forward; process only up to the last `\n`. A trailing fragment without `\n` is incomplete: wait for more data.
2. **Detects replacement.** If the file is shorter than the saved offset, or its inode changed (operator truncate or swap while the daemon was stopped), start again at offset `0`. De-duplicate on `msgid` if re-processing matters.
3. **Never writes to the log.** No appends, no truncation, no locks, no `chmod`. Open it read-only. The daemon is the only writer.
4. **Ignores unknown fields.** New fields may appear in any record. Do not fail on them.
5. **Checks `v`.** Process records with `v` equal to `1`. Skip records with a version you do not know, and say so in your own log.
6. **Skips lines that are not a JSON object.** That covers a torn tail after a crash (section 2). Do not stop reading.
7. **Treats `msgid` as opaque.** Do not parse `dsc` or `dse` ids. Compare them as strings.
8. **Sequences by file order.** Use `ts` for display, not ordering.
9. **Keeps typing ephemeral.** Do not replay or archive `+typing` as a stored event (section 5).
10. **Protects what it copies.** Anything a sidecar derives from the log holds the same DMs. Store it with the same `0600` / `0700` posture.
11. **Authorizes by account, never by nick.** Nicks are not bound to accounts; anyone can take a nick after its owner leaves. Serve a stored record only to a client authenticated (to the sidecar) as an account the record names:
    - **Direct message** (nick `target`): the sender `account` or the recipient `target_account`. A side whose account is `null` was not logged in and cannot be authorized later for that message.
    - **Channel message** (`#` `target`): an account that was a member of that channel when the message was written, per the membership records before it in file order.
12. **Tracks membership from records, not connections.** Fold `JOIN`, `PART`, and `KICK` records into a per-channel set of accounts (compare channel names with ASCII case-folding). `JOIN` adds `account`; `PART` and `KICK` remove `account` (for `KICK` that is the kicked account, not the `prefix`). A repeat `JOIN` is a no-op. There are no `QUIT` or disconnect records: an account stays a member until a `PART` or `KICK` (section 4.1). Apply the ordering caveat in 4.1 at join and part boundaries. `ARCHIVE` / `UNARCHIVE` (4.2), `OP` / `DEOP` (4.3), and `RENAME` (4.4) are not membership changes; never add or remove their `account`. In org mode, key the set by channel identity and fold `RENAME` records into it (4.4), so a rename keeps the members.
13. **Ignores unknown `command` values.** Process the commands it knows and skip the rest, so a later card can add record kinds without breaking it.
14. **Enforces edit and delete authorship.** The daemon routes `+dsc/edit` and `+dsc/delete` without checking who wrote the original, and logs them whether or not they are authorized ([section 12](#12-org-mode-offline-messages-edits-and-deletes)). Its own channel history applies only the author's deletes, but that does not change what is logged. Apply one only when its `account` is non-`null` and equals the `account` of the record whose `msgid` it names, and that record's `target` matches (ASCII case-insensitively for channels, and through any `RENAME` between them, 4.4). Ignore the rest.

The log is the only interface. A sidecar must not depend on daemon internals, the SQLite schema, or process memory.

## 12. Org mode: offline messages, edits, and deletes

`[org] enabled = true` ([configuration.md](configuration.md#org), [protocol.md § Org mode](protocol.md#org-mode)) changes what a sidecar sees in the ways below. The record format is the same; `v` stays `1`.

**Nicks are accounts.** Every registered client has a SASL account and its nick equals that account name (ASCII case-insensitively). So in org mode `account` is never `null` on message records, and a nick `target` names an account. Rule 11 (authorize by account) still applies unchanged.

**Offline direct messages.** A `PRIVMSG` or `TAGMSG` to a nick that is a configured account with no live connection is accepted, written with `target_account` set to that account, and delivered to no one. The sender sees it only through `echo-message`. A DM-archive sidecar is how the recipient reads it later. `NOTICE` to an offline account is not written. A target that is not a configured account is `401` and not written. These records exist only while the event log is on; with the log off the daemon answers `401`, because there would be nowhere to put the message.

```json
{"v":1,"ts":"2026-12-28T15:05:02.410Z","msgid":"dse-1798470000000-30","command":"PRIVMSG","prefix":"alice!alice@dsc.local","account":"alice","target_account":"bob","target":"bob","text":"call me when you're back","tags":{}}
```

**Edits and deletes.** Two client tags, defined by dsc-ircd:

| Tag | On | Value | Meaning |
|-----|----|-------|---------|
| `+dsc/edit` | `PRIVMSG` | msgid of the message being edited | `text` is the full replacement text. |
| `+dsc/delete` | `TAGMSG` | msgid of the message being deleted | The message should no longer be shown. |

The daemon relays both to the same recipients as any message to that target and writes one record each, with the tag in `tags`. Before it relays and logs them it does **not** check that the sender wrote the original, that the msgid exists, or that the target matches: for the history a sidecar serves, that is the sidecar's job (rule 14). Two differences in the daemon's own SQLite history ([section 10](#10-relation-to-history-sqlite)):

- An edit to a channel is not appended to SQLite history, so `CHATHISTORY` and JOIN replay keep serving the original text and the edit's msgid is a `dse` id.
- A delete to a channel, after it is relayed and logged, blanks the named SQLite row when the msgid is a `dsc` id, the row is in that channel (through any `RENAME`), and the nick in the row's prefix equals the sender's `account`. `CHATHISTORY` and JOIN replay then show `[message deleted]` with the same msgid and time. Other deletes leave SQLite unchanged. This never changes the event log: the original record keeps its text, and the log stays append-only. A failure to update SQLite is logged as a rate-limited warning and never blocks delivery or the record.

With org mode off, `+dsc/edit` and `+dsc/delete` are ordinary client tags: an edited channel message is stored like any other and a delete changes nothing in SQLite.

```json
{"v":1,"ts":"2026-12-28T15:05:10.002Z","msgid":"dse-1798470000000-31","command":"PRIVMSG","prefix":"alice!alice@dsc.local","account":"alice","target_account":null,"target":"#lab","text":"build is green (for real)","tags":{"+dsc/edit":"dsc4182"}}
{"v":1,"ts":"2026-12-28T15:05:20.517Z","msgid":"dse-1798470000000-32","command":"TAGMSG","prefix":"alice!alice@dsc.local","account":"alice","target_account":null,"target":"#lab","text":"","tags":{"+dsc/delete":"dsc4182"}}
```

A sidecar that serves history should present the latest authorized edit in place of the original text and hide a message after an authorized delete. Edits of an edit should reference the **original** msgid, so a client can always fold edits onto one message; a sidecar may accept either.

**Membership.** Org mode keeps channel membership by account, and so does the log ([section 4.1](#41-membership-records)): `JOIN` adds, `PART` and `KICK` remove, disconnects change nothing. The two agree. A `KICK` of an offline account is the same record as any other `KICK`. An `INVITE` is not a membership record.

**Archived channels.** `ARCHIVE` / `UNARCHIVE` records ([section 4.2](#42-archive-records)) mark when a channel became read-only and when it stopped. History written before stays authorized exactly as before; a sidecar should keep serving it.

**Renamed channels.** A `RENAME` record ([section 4.4](#44-rename-records)) says that `target` is now called `text`. Records before it name the old name. Membership, history, and edits carry over. An archived channel cannot be renamed, and neither can a `#gdm-…` channel.

## 13. Org mode: multiline messages

In org mode a client may send one message as an IRCv3 `draft/multiline` batch ([protocol.md § Multiline messages](protocol.md#multiline-messages)). The log sees the finished message, never the batch:

- **One record per batch**, written when the batch closes and is accepted. A refused batch (`FAIL BATCH …`, `404`, `401`), a batch dropped because the client disconnected before `BATCH -`, and the individual lines of a batch write nothing.
- `command` is `PRIVMSG` or `NOTICE` (every line of a batch has the same command). `target` is the batch target as the client wrote it on the opening `BATCH`.
- `text` is the **combined value**: the lines in order, joined by one `\n` (LF), except that a line sent with `draft/multiline-concat` is joined to the previous one with nothing in between. Blank lines are kept (so `\n\n` appears), and leading and trailing spaces on every line are kept. There is no trailing `\n`. At most 16384 bytes.
- `tags` are the client-only tags of the opening `BATCH` line. Lines inside a batch cannot carry client tags.
- `msgid` and `ts` are those of the whole message, the same ones clients see on the opening `BATCH` (or on the first line, for clients without the capability). A channel message stored in history has a `dsc` id like any other; its SQLite row holds the same combined text.
- Every other rule is unchanged: `+dsc/edit` on the opening `BATCH` makes the record an edit whose `text` is the full combined replacement text ([section 12](#12-org-mode-offline-messages-edits-and-deletes)); a batch to an offline account is an offline DM with `target_account` set; an archived channel refuses it.

A sidecar that displays `text` should treat `\n` as a line break. A delete (`+dsc/delete`) names the single msgid and removes the whole message.

```json
{"v":1,"ts":"2026-12-29T10:00:00.000Z","msgid":"dsc4190","command":"PRIVMSG","prefix":"alice!alice@dsc.local","account":"alice","target_account":null,"target":"#lab","text":"  hello  \n\nhow is everyone?","tags":{"+note":"x"}}
```
