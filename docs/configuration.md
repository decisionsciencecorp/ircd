# Configuration

dsc-ircd reads one TOML file (`--config`) plus optional CLI listen overrides. The annotated lab file is `config.example.toml` at the repository root.

Missing sections use the defaults below. Extra keys are ignored. `ircd` calls `Config::validate` before it listens, and that check is what rejects an empty server name, a nick length outside 1–50, a TLS listen without a cert and key, a plaintext listen while `production` is on, or a handshake cap of zero.

## CLI

```text
ircd [--config FILE]
     [--bind HOST:PORT]
     [--tls-bind HOST:PORT]
     [--ws-bind HOST:PORT]
     [--wss-bind HOST:PORT]
     [--tls-cert FILE --tls-key FILE]

ircd gen-cert [--out DIR] [--cn NAME]
```

| Flag | Effect |
|------|--------|
| `--config` | Load this TOML file. Without it, built-in defaults are used. |
| `--bind` | Add a plaintext TCP listen. |
| `--tls-bind` | Add a TLS TCP listen. Requires `--tls-cert` and `--tls-key`. |
| `--ws-bind` | Add a plaintext WebSocket listen. |
| `--wss-bind` | Add a TLS WebSocket listen. Uses the same cert and key flags. |
| `--tls-cert` / `--tls-key` | PEM certificate and private key for every TLS listen added on the CLI. |
| `gen-cert` | Write a self-signed lab cert. Default directory `./certs`, default CN `ircd.dsc.local`. |

If **any** listen flag is present, those flags become the entire `[[listen]]` list. The file's listen blocks are not merged in. Other sections (`[server]`, `[limits]`, accounts, and so on) still come from the file.

Help: `ircd --help`.

## `[server]`

| Key | Default | Meaning |
|-----|---------|---------|
| `name` | `ircd.dsc.local` | Name used as the prefix on server numerics. Must be non-empty. |
| `motd` | A one-line welcome | Message of the day. Multi-line strings are sent as one `372` per line. |
| `admin_name` | empty | Shown by `ADMIN`. |
| `admin_email` | empty | Shown by `ADMIN`. |
| `max_nick_length` | `30` | Nick octet cap. Valid range is 1 through 50. Advertised as `NICKLEN`. |
| `max_channel_length` | `50` | Channel name octet cap, including `#`. Advertised as `CHANNELLEN`. |
| `password` | empty | Connection password. Empty means `PASS` is not required. A wrong `PASS` fails registration with `464`. |

Nicks are ASCII letters, digits, `_`, and `-`. Channels start with `#` and cannot contain spaces, commas, or control characters. Identity comparison uses ASCII case-folding (`CASEMAPPING=ascii`).

## `[[listen]]`

One block per socket.

| Key | Default | Meaning |
|-----|---------|---------|
| `bind` | required | `host:port`. Empty bind is rejected. |
| `tls` | `false` | TLS on this socket. Requires `cert` and `key`. |
| `websocket` | `false` | IRC-over-WebSocket text frames instead of raw TCP lines. |
| `cert` | unset | PEM certificate path. Required when `tls = true`. |
| `key` | unset | PEM private key path. Required when `tls = true`. |

A WebSocket block with `tls = true` is WSS. Certificate and key files must not be group- or world-readable. The server refuses to start if they are. See [security.md](security.md).

Default with no file and no CLI flags: one plaintext listen on `127.0.0.1:6667`.

## `[oper]`

One operator line. Disabled unless you turn it on.

| Key | Default | Meaning |
|-----|---------|---------|
| `enabled` | `false` | `false` makes every `OPER` fail with `491`. |
| `name` | empty | O-line name compared to the first `OPER` parameter. |
| `password` | empty | Plaintext compare against the second parameter. |

This password is not hashed. Keep the config file mode `0600`. On a public host, set `[security] require_tls_for_auth` or `production` so `OPER` is rejected on plaintext sockets.

There is one O-line, not a list.

## `[history]`

SQLite channel history for `CHATHISTORY` and for JOIN auto-replay.

| Key | Default | Meaning |
|-----|---------|---------|
| `enabled` | `true` | `false` hides the `draft/chathistory` capability and the `CHATHISTORY` verb. |
| `path` | `./data/history.sqlite3` | Database file. Parent directory is created mode `0700`. The file must not be group- or world-readable. |
| `max_per_channel` | `1000` | Rows kept per channel. |
| `max_total_rows` | `0` | Global cap across channels. `0` means no global cap. |
| `auto_replay_on_join` | `50` | How many recent messages to replay on JOIN. Clamped to 200, which is also the per-query `CHATHISTORY` maximum. |
| `max_age_days` | `0` | Remove rows older than this many whole days. `0` means keep forever. See [Age retention](#age-retention-max_age_days). |

When history is enabled, registration advertises `CHATHISTORY=200` and `MSGREFTYPES=msgid,timestamp`, and `CAP LS` includes `draft/chathistory`.

A client that negotiates `draft/chathistory` does **not** get JOIN auto-replay. It is expected to ask with `CHATHISTORY`.

### Age retention (`max_age_days`)

With `max_age_days = N`, the server removes every channel history row accepted more than N days ago. Age counts from the row's own timestamp, the time the server accepted the message. A rename does not restart it.

- **When.** One sweep runs at startup, after the database opens and before any listener binds, then one every hour. A row is served for at most about N days plus an hour. Say "about N days", not "exactly".
- **What clients see.** Expired rows are gone from JOIN replay and from every `CHATHISTORY` subcommand. A channel with no rows left drops out of `TARGETS`. Surviving rows keep their `dsc` msgids. An expired msgid still works as a `BEFORE`, `AFTER`, `AROUND`, or `BETWEEN` bound, because ids only grow: `AROUND` it returns the surviving neighbours without the pivot. Nothing replaces the removed rows: no placeholder, no `[message deleted]`. Retention is not a user delete.
- **Caps still apply.** `max_per_channel` and `max_total_rows` keep working. Whichever removes a row first wins, so a busy channel can hold fewer than N days. Raise `max_per_channel` too if you want a full N days of scrollback. After a sweep that removed rows, the in-memory row counts restart from zero, as after the global cap or a restart, so a channel can briefly hold more than `max_per_channel` rows until the cap next fires.
- **Failure.** A failed sweep logs a warning, at most once every six hours while it keeps failing, and the next hourly sweep tries again. It never stops the server or delays delivery.
- **Changing N.** Lowering it takes effect at the next sweep or restart. Raising it does not bring removed rows back.
- **Org mode not required.** It works with `[org]` on or off.
- **Direct messages** are never in this database. Their retention belongs to the sidecar that serves them.

Deleting a row frees its pages in the SQLite file. It does not overwrite them, and the file does not shrink. The [event log](EVENT-LOG.md#8-rotation-and-size) is **not** changed: every expired message is still in it until the operator archives the file offline. Backups taken earlier still hold the rows too. So "expired" means "no longer served", not "erased".

The first sweep after turning this on for an old database can take a while. It removes rows in batches of 5000 and releases the store between batches. The first start of this version on an existing database also builds a new index on `channel_history(ts_ms)`.

## `[event_log]`

Local append-only NDJSON file for sidecars: one line per accepted `PRIVMSG`, `NOTICE`, and `TAGMSG`, channel and nick targets, with client `+` tags, plus `JOIN` / `PART` / `KICK` records for SASL-authenticated clients and, in org mode, `ARCHIVE` / `UNARCHIVE` and `OP` / `DEOP` records. Record format, msgid rules, and the sidecar contract are in [EVENT-LOG.md](EVENT-LOG.md).

| Key | Default | Meaning |
|-----|---------|---------|
| `enabled` | `false` | `true` turns on the writer, `dse-…` msgids for messages that have no history row, and `msgid` / `time` tags on every logged line relayed to recipients. |
| `path` | `./data/events.ndjson` | Log file. Created `0600` if missing. Parent directory is created or set to `0700`. |

A missing section means `enabled = false`. With the log off, wire output and msgids are the same as before the log existed.

The file holds direct messages, which is why it is off by default. When `enabled = true` the server **refuses to start** (logs the reason, exits non-zero, binds nothing) if the file is group- or world-accessible, is not a regular file (symlink, FIFO, directory), or is locked by another running daemon. It does not chmod a loose file for you. This is stricter than `[history]`, which logs a warning and runs without history.

There is no rotation, size cap, or reload. Stop the daemon before moving or truncating the file.

How to run this daemon with a sidecar, and the list of sidecars, is in [SIDECARS.md](SIDECARS.md).

## `[org]`

Opt-in org-chat mode for a closed group whose members all have `[[accounts]]` entries. The client-visible rules are in [protocol.md § Org mode](protocol.md#org-mode).

```toml
[org]
enabled = false
path = "./data/org.sqlite3"
# session_secret_file = "/etc/dsc-ircd/session.key"   # optional; see below
```

| Key | Default | Meaning |
|-----|---------|---------|
| `enabled` | `false` | `true` requires SASL, binds each nick to its account, makes channels persistent, lets ops `KICK` offline member accounts and archive channels read-only (`+A`), accepts DMs to offline accounts (with `[event_log]` on), and routes `+dsc/edit` messages outside history. |
| `path` | `./data/org.sqlite3` | SQLite file for persistent channels. Created `0600` if missing. Parent directory is created or set to `0700`. |
| `session_secret_file` | unset | HMAC-SHA256 key for SASL session tickets ([protocol.md § Session tickets](protocol.md#session-tickets)). Unset: SASL accepts only account passwords. |

A missing section means `enabled = false`, and the server behaves exactly as it does without the section.

With `enabled = true`, config load fails unless:

- `[[accounts]]` has at least one entry (SASL is mandatory, so no one could log in otherwise);
- every account `name` is a valid nick: ASCII letters, digits, `_`, `-`, at most `max_nick_length` characters;
- no two account names are equal under ASCII case-folding.

At startup the server opens the store and loads every channel into memory. If the file cannot be opened, or exists and is group- or world-accessible, the server **refuses to start**, the same policy as `[event_log]`.

The store holds, per channel: name, topic, `+n` / `+t` / `+i`, the archived flag (`+A`, column `org_channel.archived`), ban masks, member accounts, operator accounts, and invited accounts. A store written before `archived` existed gets the column (default not archived) the first time this version opens it. An older binary still opens the migrated file, but it does not know the flag: it serves the channel as writable and clears `archived` the next time it saves that channel. Session code never writes the file itself: it queues a snapshot of the changed channel to one writer thread, so no lock is held across disk I/O. Stop the daemon before copying or editing the file.

Archiving and offline kick need no extra key: they are on whenever `enabled = true` ([protocol.md § Offline kick](protocol.md#offline-kick), [§ Archived channels](protocol.md#archived-channels)). With `enabled = false`, `+A` is an unknown mode, `005` keeps `CHANMODES=b,,,nti`, and `KICK` needs the nick online.

Offline direct messages are only accepted when `[event_log] enabled = true`, because the event log is the only place they go. Without it, a message to an offline account is `401` as before.

### Session ticket secret

`session_secret_file` lets a sidecar sign a browser back in without storing the account password. The daemon reads it only when `enabled = true`. With org mode off the key is ignored, the file is never opened, and tickets are refused like any wrong password.

The file:

- must already exist. The daemon never creates it;
- must be a regular file with no group or other permission bits (`0600`; `0400` is also accepted). A looser file is refused, not chmodded;
- must hold at least 32 random bytes. The key is the file's exact bytes, including any trailing newline, so the sidecar must read it the same way.

Create one with:

```bash
(umask 077; head -c 32 /dev/urandom > /etc/dsc-ircd/session.key)
```

An optional **revocation nonce** file sits next to it, named after the secret with `.nonce` appended (`/etc/dsc-ircd/session.key.nonce`). It must also be `0600`. Surrounding whitespace is trimmed, and what remains must not be empty. When the file exists, the nonce is part of every ticket signature, so writing a new nonce and restarting the daemon invalidates every ticket signed before. The file is read only at startup.

If `session_secret_file` is set and the secret is missing, group- or world-accessible, shorter than 32 bytes, or a nonce file exists but is loose or empty, the server **refuses to start**.

Never commit either file, or paste a real key into a config example.

## `[[accounts]]`

Built-in SASL PLAIN accounts. Repeat the block per account.

| Key | Meaning |
|-----|---------|
| `name` | Account name. |
| `password` | Plaintext password. |

An empty list means SASL is not advertised. A non-empty list adds `sasl=PLAIN` to `CAP LS`.

These accounts are a bootstrap. They are not NickServ. Passwords are not hashed. Do not reuse them on a public hostname. Production networks should run Atheme or Anope beside this daemon and treat this table as empty. See [OPS-HANDBOOK.md](OPS-HANDBOOK.md).

## `[limits]`

| Key | Default | Meaning |
|-----|---------|---------|
| `max_clients` | `256` | Concurrent connections. |
| `max_clients_per_ip` | `32` | Concurrent connections from one IP. |
| `flood_lines_per_window` | `30` | Inbound lines allowed per client per window. |
| `flood_window_secs` | `10` | Flood window length. Values below 1 are treated as 1 second. |
| `max_line_bytes` | `8192` | Maximum IRC line size including CR/LF. A longer line closes the connection. A tag block over 4096 octets, or a malformed tag block, is numeric `417` and the connection stays up. |
| `max_channels` | `1024` | Channels that may exist at once. |
| `max_channels_per_client` | `64` | Channels one client may join. |
| `max_members_per_channel` | `512` | Members in one channel. |
| `max_topic_bytes` | `390` | Topic text octet cap. Control characters in topics are rejected. |

Exceeding a connection cap closes the socket with `ERROR` before registration. Flood violations disconnect the client.

## `[security]`

| Key | Default | Meaning |
|-----|---------|---------|
| `production` | `false` | When `true`, every listen must be TLS, at least one listen must exist, and SASL / `OPER` require TLS. |
| `require_tls_for_auth` | `false` | Reject `AUTHENTICATE` and `OPER` on non-TLS connections. Implied by `production`. |
| `registration_timeout_secs` | `60` | Disconnect if `NICK` + `USER` (and `CAP END`, if negotiating) do not finish in time. `0` disables the timer. |
| `idle_timeout_secs` | `0` | Disconnect a registered client with no input for this long. `0` disables it. |
| `handshake_timeout_secs` | `15` | Deadline for the TLS or WebSocket handshake. |
| `max_handshake_inflight` | `64` | Concurrent handshakes. `0` is rejected at startup. |

`production = true` with any `tls = false` listen fails validation. The process does not start.

## `[websocket]`

Applies to every WebSocket listen.

| Key | Default | Meaning |
|-----|---------|---------|
| `allowed_origins` | `[]` | Exact, case-sensitive `Origin` values. An empty list **denies** every browser `Origin`. |
| `allow_missing_origin` | `true` | Allow a handshake that sends no `Origin` (typical of native clients). |
| `require_irc_subprotocol` | `true` | Require the client to offer `Sec-WebSocket-Protocol: irc`. |

Policy is checked before the upgrade completes. A denied handshake never becomes an IRC session.

## Unreal-shaped names

Operators coming from UnrealIRCd can use this sketch. The authoritative keys are the tables above.

| Unreal idea | dsc-ircd |
|-------------|----------|
| `me { name }` | `[server] name` |
| MOTD file | `[server] motd` (inline) |
| Admin block | `admin_name`, `admin_email` |
| `listen { ip; port; }` | `[[listen]] bind` |
| `options { tls; }` plus certs | `tls`, `cert`, `key` |
| `oper { }` | `[oper]` (one line) |
| Connection class / flood | `[limits]` |

There is no Unreal block language, no module list, and no `set` block.
