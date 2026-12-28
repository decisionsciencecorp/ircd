# Sidecars

dsc-ircd stays an IRC server. Extra org-chat features run beside it as separate processes. Nothing is loaded into the daemon. There is no plugin directory, no callback hook, and no module API.

The contract is a local file. When `[event_log] enabled = true`, the daemon appends one NDJSON line per accepted message and membership change. A sidecar tails that file. The format, permissions, and reader rules are in [EVENT-LOG.md](EVENT-LOG.md).

This guide is for the `org-chat` branch. The public `main` branch of this repository does not yet include the event log.

## What you can run

| Level | What is on | What you get |
|-------|------------|--------------|
| IRC only | Default config. `[event_log]` and `[org]` off | A normal IRCd. Any IRC client. No sidecar is required |
| Event log | `[event_log] enabled = true` | The daemon writes the sidecar feed. The server still speaks ordinary IRC |
| Org chat | Event log plus `[org] enabled = true`, SASL accounts, and a WSS listen | Persistent channels, nick bound to the account, offline DMs. A sidecar can authorize by account |
| Sidecar installed | Org chat, plus a sidecar process reading the log | History and extras the IRC wire does not store. Today there is one sidecar |
| Web client | The sidecar's web client, on this host or on another host | Slack-like pages. The page is static. It talks to this daemon and to the sidecar |

You do not have to install a sidecar to run the daemon. You do have to turn the event log on before a sidecar has anything to read.

## List of sidecars

| Sidecar | Repository | What it adds |
|---------|------------|--------------|
| `ircd-history`, with the `ircd-chat` web client | [decisionsciencecorp/ircd-org](https://github.com/decisionsciencecorp/ircd-org) (private) | DM history, threads, reactions, unread, Activity, search, files, edits, pins, saves, and a Slack-like browser client |

That is the only sidecar for this daemon today.

## Prepare the daemon for this sidecar

On the `org-chat` branch, a config that can feed `ircd-history` and accept the web client looks like this. Replace paths, the certificate, the origin, and the account passwords.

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

## Install the sidecar

Clone [ircd-org](https://github.com/decisionsciencecorp/ircd-org) and follow that repository's guides:

1. [Requirements](https://github.com/decisionsciencecorp/ircd-org/blob/main/docs/REQUIREMENTS.md) — what this daemon must already have
2. [Install](https://github.com/decisionsciencecorp/ircd-org/blob/main/docs/INSTALL.md) — monolith on one host, or web client on a separate host

On the sidecar side the short shape is:

```bash
cd sidecar
cargo build --release
./target/release/ircd-history --config /etc/ircd-org/sidecar.toml
```

The sidecar config names this daemon's event log and may point `accounts_file` at this daemon's config. It binds loopback and speaks plain HTTP. TLS in front of the sidecar is the operator's reverse proxy.

## Web client on this host, or on another host

The browser client is static files. It is not part of this daemon.

- **Same host.** One public origin serves the pages and reaches the daemon and the sidecar, usually through the gateway that ships in `ircd-org`.
- **Separate host.** Any HTTP server can serve the client files, including a multihost site. The page's `/config.json` names this daemon's `wss://` URL and the sidecar's `https://` URL. This daemon lists the page origin in `allowed_origins`. The sidecar sets `cors_origin` to that same origin.

The daemon does not serve those pages. Installing a sidecar does not change IRC client behavior for people who never open the web client.

## What a sidecar is not

- Not a loaded module. Stop the sidecar and the daemon keeps running.
- Not a writer into the daemon. A sidecar that wants to speak IRC does so as an ordinary client.
- Not a reader of the daemon's SQLite history. Channel scrollback for IRC clients stays on `CHATHISTORY`.
- Not a substitute for SASL. The sidecar authorizes by the account names in the event log.
