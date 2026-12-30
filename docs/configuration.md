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
ircd hash-password < password-file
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
| `hash-password` | Read one password from standard input and print its Argon2id hash for `[[accounts]] password`. Takes no arguments. See [Stored password forms](#stored-password-forms). |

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

When history is enabled, registration advertises `CHATHISTORY=200` and `MSGREFTYPES=msgid,timestamp`, and `CAP LS` includes `draft/chathistory`.

A client that negotiates `draft/chathistory` does **not** get JOIN auto-replay. It is expected to ask with `CHATHISTORY`.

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
| `password` | An Argon2id hash from `ircd hash-password` (recommended), or a legacy plaintext password. |

An empty list means SASL is not advertised. A non-empty list adds `sasl=PLAIN` to `CAP LS`.

### Stored password forms

A `password` value that starts with `$argon2id$` is an Argon2id hash in PHC string format. SASL PLAIN signs in when the password the client sends verifies against it. The cost parameters are read from the string, so hashes made with different parameters can sit side by side.

Any other value is a **legacy plaintext** password. It is compared with the client's password in constant time. Existing configs keep working unchanged, and plaintext and hashed accounts can be mixed in one file.

To make a hash, give the password on standard input. It is never a command-line argument, so it stays out of shell history and the process list:

```bash
ircd hash-password                       # prompts twice, input hidden
ircd hash-password < /path/to/pw-file    # or pipe it from a 0600 file
```

The command prints one line, the hash, and nothing else. A trailing newline in the input is not part of the password. Empty passwords and passwords containing a NUL byte are refused. New hashes use Argon2id v19 with the `argon2` crate defaults (19 MiB, 2 passes, 1 lane) and a random 16-byte salt. Paste the line into the config:

```toml
[[accounts]]
name = "alice"
# Placeholder shape only; not a real hash.
password = "$argon2id$v=19$m=19456,t=2,p=1$EXAMPLESALT$EXAMPLEHASHEXAMPLEHASH"
```

A value that starts with `$argon2id$` but is not a complete, valid Argon2id PHC string makes the server **refuse to start**. The error names the account, not the value. Such a value is never treated as plaintext. Other PHC prefixes (`$argon2i$`, `$2b$`, …) are not recognized and are read as plaintext, as before.

A wrong password is `904`, the same for both forms. Each Argon2 check runs off the network threads but still costs CPU and memory, so keep the flood limits in `[limits]` on.

A hash is still a secret: anyone who reads it can try passwords offline. Keep the config `0600`.

**Toight sidecar:** the sidecar reads the same `[[accounts]]` table (`accounts_file`) to sign browsers in. A sidecar build that understands `$argon2id$` values accepts the same hashes. An older sidecar still needs a legacy plaintext password for any account that signs in through Toight.

### Scope

These accounts are a bootstrap. They are not NickServ. There is no lockout, and changes need a restart. Do not reuse them on a public hostname. Production networks should run Atheme or Anope beside this daemon and treat this table as empty. See [OPS-HANDBOOK.md](OPS-HANDBOOK.md).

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
