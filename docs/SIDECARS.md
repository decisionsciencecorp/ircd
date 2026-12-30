# Sidecars

dsc-ircd stays an IRC server. Extra org-chat features run beside it as separate processes. Nothing is loaded into the daemon. There is no plugin directory, no callback hook, and no module API.

The contract is a local file. When `[event_log] enabled = true`, the daemon appends one NDJSON line per accepted message and membership change. A sidecar tails that file. The format, permissions, and reader rules are in [EVENT-LOG.md](EVENT-LOG.md).

This guide is for the `org-chat` branch. The `main` branch of this repository does not yet include the event log.

## What you can run

| Level | What is on | What you get |
|-------|------------|--------------|
| IRC only | Default config. `[event_log]` and `[org]` off | A normal IRCd. Any IRC client. No sidecar is required |
| Event log | `[event_log] enabled = true` | The daemon writes the sidecar feed. The server still speaks ordinary IRC |
| Org chat | Event log plus `[org] enabled = true`, SASL accounts, and a WSS listen | Persistent channels, nick bound to the account, offline DMs, offline kick, archived (read-only) channels. A sidecar can authorize by account |
| Sidecar installed | Org chat, plus a sidecar process reading the log | History and extras the IRC wire does not store. Today there is one sidecar |
| Web client | The sidecar's web client, on this host or on another host | Slack-like pages. The page is static. It talks to this daemon and to the sidecar |

You do not have to install a sidecar to run the daemon. You do have to turn the event log on before a sidecar has anything to read.

## List of sidecars

| Sidecar | Repository | What it adds |
|---------|------------|--------------|
| Toight: `toight-sidecar`, with the Toight web and Android clients | [decisionsciencecorp/ircd-org](https://github.com/decisionsciencecorp/ircd-org) | DM history, threads, reactions, unread, Activity, search, files, edits, pins, saves, and a Slack-like browser client |

That is the only sidecar for this daemon today.

## Prepare the daemon for this sidecar

On the `org-chat` branch, a config that can feed `toight-sidecar` and accept the web client looks like this. Replace paths, the certificate, the origin, and the account passwords.

```toml
[[listen]]
bind = "127.0.0.1:7668"
websocket = true
tls = true
cert = "/etc/dsc-ircd/certs/cert.pem"
key = "/etc/dsc-ircd/certs/key.pem"

[event_log]
enabled = true
path = "/var/lib/dsc-ircd/data/events.ndjson"

[org]
enabled = true
path = "/var/lib/dsc-ircd/data/org.sqlite3"

[security]
require_tls_for_auth = true

[websocket]
allowed_origins = ["https://chat.example.com"]
require_irc_subprotocol = true

[[accounts]]
name = "alice"
password = "replace-me"
```

`allowed_origins` is the origin of the page the browser loaded. If the web client is served from another host, that other host's origin goes here. An empty list denies every browser `Origin`. See [configuration.md](configuration.md).

The event log is created `0600`, and its parent directory is set to `0700`. The sidecar must run as the same Unix user as this daemon, or as root. Do not make the log group-readable so that a different user can open it. The daemon refuses to start if the file is group- or world-accessible.

Org mode requires every `[[accounts]]` name to be a valid nick, and the signed-in nick must equal that account name. Offline direct messages are accepted only while the event log is enabled.

Two org-mode channel controls show up in the log, and a sidecar should handle both:

- **Offline kick.** An op can `KICK` a member account that is not connected. The log gets an ordinary `KICK` membership record (`account` is the kicked account, `target_account` is `null`), so the existing membership fold drops the account. Nothing new to parse.
- **Channel operators.** Org-mode `JOIN` records carry `dsc/op` (`"1"` or `"0"`), and `MODE #c +o` / `-o` write `OP` / `DEOP` records ([EVENT-LOG.md § 4.3](EVENT-LOG.md#43-operator-records)). Use them to limit sidecar actions to operators. Treat an account with no recorded status as not an operator.
- **Archived channels.** `MODE #c +A` / `-A` write `ARCHIVE` / `UNARCHIVE` records ([EVENT-LOG.md § 4.2](EVENT-LOG.md#42-archive-records)). The daemon refuses new `PRIVMSG`, `NOTICE`, and `TAGMSG` to an archived channel (`404`), including edits, deletes, and reactions, so none reach the log. The sidecar should keep serving the channel's history and may show it as read-only. A sidecar that accepts writes through its own HTTP API (pins, saves, uploads) decides itself whether to refuse them for an archived channel. A sidecar that ignores unknown commands (rule 13) keeps working, but does not learn the channel is archived.

## Session tickets

A sidecar that signs a browser back in after a reload does not need to keep the password. Give the daemon and the sidecar one shared secret, and the sidecar mints short-lived tickets that the browser sends as its SASL PLAIN password. The full rules are in [protocol.md § Session tickets](protocol.md#session-tickets).

On the daemon:

```toml
[org]
enabled = true
path = "/var/lib/dsc-ircd/data/org.sqlite3"
session_secret_file = "/etc/dsc-ircd/session.key"
```

```bash
(umask 077; head -c 32 /dev/urandom > /etc/dsc-ircd/session.key)
```

The file must be `0600`, hold at least 32 bytes, and exist before the daemon starts, or the daemon refuses to start. The sidecar reads the same file, so it runs as the same Unix user, as with the event log. Do not copy the key into a config file, a repository, or this documentation.

A ticket is:

```text
dsc-t1.<account>.<exp_unix>.<sig>
sig = hex(HMAC-SHA256(key = <secret file bytes>, msg = <account> 0x00 <exp_unix>))
```

Minting one in Python, for reference:

```python
import hashlib, hmac, time

secret = open("/etc/dsc-ircd/session.key", "rb").read()   # exact bytes, no strip
account = "alice"
exp = str(int(time.time()) + 8 * 3600)
msg = account.encode() + b"\0" + exp.encode()
# If /etc/dsc-ircd/session.key.nonce exists: msg += b"\0" + nonce.strip()
sig = hmac.new(secret, msg, hashlib.sha256).hexdigest()
ticket = f"dsc-t1.{account}.{exp}.{sig}"
```

The browser then sends `AUTHENTICATE PLAIN` with `\0alice\0<ticket>`, base64-encoded, and must still use `alice` as its nick. Only issue a ticket to someone the sidecar has already authenticated as that account.

To revoke every outstanding ticket, write a new value to `session.key.nonce` (also `0600`) and restart the daemon. Afterwards the sidecar must include the new nonce when it signs. Passwords keep working throughout.

## Install the sidecar

Clone Toight ([ircd-org](https://github.com/decisionsciencecorp/ircd-org)) and follow that repository's guides, or hand [AGENTS.md](../AGENTS.md) to an AI agent:

1. [Requirements](https://github.com/decisionsciencecorp/ircd-org/blob/main/docs/REQUIREMENTS.md) — what this daemon must already have
2. [Install](https://github.com/decisionsciencecorp/ircd-org/blob/main/docs/INSTALL.md) — monolith on one host, or web client on a separate host

On the sidecar side the short shape is:

```bash
cd sidecar
cargo build --release
./target/release/toight-sidecar --config /etc/toight/sidecar.toml
```

The sidecar config names this daemon's event log and may point `accounts_file` at this daemon's config. It binds loopback and speaks plain HTTP. TLS in front of the sidecar is the operator's reverse proxy.

## Web client on this host, or on another host

The browser client is static files. It is not part of this daemon.

- **Same host.** One public origin serves the pages and reaches the daemon and the sidecar, usually through the gateway that ships with Toight.
- **Separate host.** Any HTTP server can serve the client files, including a multihost site. The page's `/config.json` names this daemon's `wss://` URL and the sidecar's `https://` URL. This daemon lists the page origin in `allowed_origins`. The sidecar sets `cors_origin` to that same origin.

The daemon does not serve those pages. Installing a sidecar does not change IRC client behavior for people who never open the web client.

## What a sidecar is not

- Not a loaded module. Stop the sidecar and the daemon keeps running.
- Not a writer into the daemon. A sidecar that wants to speak IRC does so as an ordinary client.
- Not a reader of the daemon's SQLite history. Channel scrollback for IRC clients stays on `CHATHISTORY`.
- Not a substitute for SASL. The sidecar authorizes by the account names in the event log. A session ticket is still a SASL login, checked by the daemon.
