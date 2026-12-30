# Client protocol

This is the wire behavior of dsc-ircd **0.1.0**. It is one server talking to clients. There is no server-to-server protocol.

The conformance scorecard, with test names, is [PROTOCOL-MATRIX.md](PROTOCOL-MATRIX.md). This page is the manual.

Lines are UTF-8 IRC messages terminated by CRLF on TCP. On WebSocket, one text frame is one or more lines; CR, LF, and CRLF are accepted as separators. The maximum line size, including CRLF, defaults to 8192 octets (`max_line_bytes`). A longer line closes the connection with `ERROR` and the reason `Input line too long`. A tag block over 4096 octets, or a tag block with an empty key or a broken escape, is numeric `417` and the connection stays up.

## Registration

A client is not in the network until both `NICK` and `USER` have been accepted and capability negotiation is closed.

```text
CAP LS 302
CAP REQ :message-tags server-time away-notify
CAP END
NICK ada
USER ada 0 * :Ada
```

`CAP` negotiation sets a hold. `CAP END` (or never sending `CAP LS` / `CAP REQ`) releases it. Welcome numerics then go out:

| Numeric | Meaning |
|---------|---------|
| `001`–`004` | Welcome, host, created, `RPL_MYINFO` |
| `005` | `ISUPPORT` |
| `375` / `372` / `376` | MOTD |

`004` currently advertises user-mode token `i` and channel-mode token `nt`. That line is narrower than reality. Trust `005` `CHANMODES` for channel modes. User modes are not implemented: a `MODE` aimed at a nick is ignored.

If `[server] password` is set, the client must send `PASS` before registration. A mismatch is `464`. An empty password means `PASS` is optional and ignored.

Registration must finish within `registration_timeout_secs` (default 60) or the server closes the connection.

### Nicks and channels

| Rule | Behavior |
|------|----------|
| Nick charset | ASCII letters, digits, `_`, `-` |
| Nick length | `max_nick_length` (default 30, hard cap 50) |
| Case | `CASEMAPPING=ascii` (ASCII fold only) |
| Channel prefix | `#` only (`CHANTYPES=#`) |
| Channel length | `max_channel_length` (default 50), including `#` |
| Channel charset | No spaces, commas, or control characters |

The first client to join a new channel receives channel operator (`+o`). In [org mode](#org-mode) op follows operator accounts instead. Nick changes keep the same connection identity, so ops stay with the connection rather than the old nick string.

`ISUPPORT` also includes `UTF8ONLY` and `UTF8MAPPING=rfc8265`. Nick validation is still the ASCII charset above. Do not send a non-ASCII nick and expect it to register.

## ISUPPORT (`005`)

Always:

```text
CASEMAPPING=ascii
CHANTYPES=#
PREFIX=(o)@
NICKLEN=<max_nick_length>
CHANNELLEN=<max_channel_length>
CHANMODES=b,,,nti
NETWORK=DSC
UTF8MAPPING=rfc8265
UTF8ONLY
CLIENTTAGDENY=
TARGMAX=NAMES:1,LIST:1,KICK:1,WHOIS:1,PRIVMSG:4,NOTICE:4,INVITE:0
```

`PREFIX=(o)@` means channel op is `@` and there is no voice or halfop.

`CHANMODES=b,,,nti` means:

- Type A (list): `b`
- Type B and C: none
- Type D (flag): `n`, `t`, `i`

In [org mode](#org-mode) the token is `CHANMODES=b,,,ntiA`: type D adds `A` (archived, read-only). With org mode off it is always `CHANMODES=b,,,nti` and `A` is an unknown mode.

When history is enabled, these tokens are added:

```text
CHATHISTORY=200
MSGREFTYPES=msgid,timestamp
```

`TARGMAX` is enforced. `NAMES`, `LIST`, `KICK`, and `WHOIS` take one target. `PRIVMSG` and `NOTICE` accept up to four. `INVITE:0` means the server does not advertise a multi-target invite form; send one nick and one channel.

## Capabilities

`CAP` subcommands: `LS`, `LIST`, `REQ`, `END`. Anything else is `410`.

`CAP REQ` is atomic. One unknown token, or an attempt to disable `cap-notify`, `NAK`s the whole request and changes nothing. A leading `-` disables a capability you already enabled, except `cap-notify`, which stays on.

| Capability | When advertised | What it does here |
|------------|-----------------|-------------------|
| `cap-notify` | always | New caps would be announced. Clients cannot turn this off. |
| `message-tags` | always | Tags on `PRIVMSG` / `NOTICE` / `TAGMSG`. Client-only tags (`+tag`) are relayed. A tag block that does not fit is `417`. |
| `server-time` | always | `time` tag on relayed lines, as an IRC timestamp. |
| `account-tag` | always | `account` tag on messages from a SASL-authenticated client, and WHOIS `330`. |
| `batch` | always | `CHATHISTORY` replies are wrapped in `BATCH +/-` of type `draft/chathistory`, with `@batch=` on the inner lines. In org mode, also required for [multiline messages](#multiline-messages). |
| `away-notify` | always | `AWAY` / unaway is sent to other clients who share a channel. Not echoed to yourself. |
| `echo-message` | always | You receive a copy of each `PRIVMSG`, `NOTICE`, and `TAGMSG` you send that the server accepted. See [Echo message](#echo-message). |
| `sasl=PLAIN` | at least one `[[accounts]]` entry | `AUTHENTICATE` with mechanism `PLAIN` only. |
| `draft/chathistory` | history store enabled | Negotiating it suppresses JOIN auto-replay. The `CHATHISTORY` verb itself follows the history store, not only this cap. |
| `draft/channel-rename` | [org mode](#org-mode) only | Receive `RENAME` instead of the PART / JOIN fallback, and `FAIL JOIN CHANNEL_RENAMED` instead of `470`. See [Channel rename](#channel-rename). |
| `draft/multiline=max-bytes=16384,max-lines=200` | [org mode](#org-mode) only | Send and receive one message as a `BATCH` of lines. Needs `batch` too. See [Multiline messages](#multiline-messages). |

Capabilities that are **not** advertised (`multi-prefix`, `account-notify`, `extended-join`, `labeled-response`, `setname`, `sasl` mechanisms other than PLAIN, STS, and others) `NAK` if requested. Do not treat a `NAK` as a server bug.

## Commands

Verbs are ASCII case-insensitive. An unknown verb is `421`. A known verb with too few parameters is `461`, except `NOTICE`, which stays quiet on errors.

| Command | Behavior |
|---------|----------|
| `PING` | `PONG` with the token. A bare `PING` with no token is `409`. |
| `QUIT` | Fanout includes the reason. The server sends `ERROR` and closes. |
| `JOIN` | `#` channels. Creates the channel and grants `+o` to the founder. Respects `+i`, `+b`, per-client and per-channel caps. Channel keys (`+k`) are not implemented; a key parameter is not a password check. |
| `PART` | Reason is included on the fanout. Parting a channel you are not on is `442`. |
| `PRIVMSG` | Channel or nick. Channel send requires membership when `+n` is set (the default). Unknown nick is `401`. |
| `NOTICE` | Same routing as `PRIVMSG`. Failures produce no numeric, except `404` to an [archived](#archived-channels) org-mode channel. |
| `TAGMSG` | Tag-only message. Requires `message-tags`. |
| `TOPIC` | Read with no text. Set with text. `+t` (default) limits changes to channel ops. Control characters are rejected. Length is `max_topic_bytes`. |
| `NAMES` | One channel. Ops are prefixed with `@`. Long lists are split to fit `max_line_bytes`. |
| `LIST` | Optional single channel filter. `321` / `322` / `323`. |
| `WHO` | Channel or mask. Flags include `H` or `G` (here / gone) and `@` for ops. WHOX is not advertised and not implemented. |
| `WHOIS` | `311`, `301` when away, `312`, `319`, `318`. `313` when the nick is an operator. `330` when the nick has a SASL account. |
| `INVITE` | Ops may invite. On a channel that is not `+i`, any member may invite. Success is `341` and the target receives `INVITE`. `403` unknown channel, `442` you are not on it, `482` not op when ops are required, `401` no such nick, `443` already on the channel. |
| `KICK` | Channel op or IRC operator. Not op is `482`. Target not on the channel is `441`. Reason is on the wire. Kick does not ban. In [org mode](#org-mode) the target may be a member account that is offline. |
| `MODE` | See below. |
| `AWAY` | With text: set away, reply `306`. With no text: clear, reply `305`. WHOIS and a `PRIVMSG` to an away nick include `301`. `WHO` uses `G` while away and `H` otherwise. |
| `MOTD` | `375` / `372` / `376`. |
| `VERSION` | Server version string. |
| `LUSERS` | Counts of clients and channels. |
| `ADMIN` | `257` / `258` / `259` from the admin fields. |
| `USERHOST` | `302`. |
| `ISON` | `303`. |
| `TIME` | `391`. |
| `INFO` | `371` / `374`. |
| `OPER` | See [OPS-HANDBOOK.md](OPS-HANDBOOK.md). Success `381`. Bad password `464`. O-line disabled `491`. |
| `KILL` | IRC operators only. Others get `481`. The target receives `ERROR` and is disconnected. |
| `WALLOPS` | IRC operators only. Delivered to other operators. |
| `RENAME` | [Org mode](#channel-rename) only; `421` otherwise. Channel op renames a channel and keeps its state and history. |
| `CHATHISTORY` | See below. |
| `AUTHENTICATE` | SASL. See below. |
| `PASS` | Connection password during registration. |

`PRIVMSG` and `NOTICE` to a channel you are not in fail when `+n` is set. `NOTICE` still does not send an error numeric.

## Channel modes

New channels start as `+nt`: no external messages, topic restricted to ops.

| Mode | Kind | Effect |
|------|------|--------|
| `+o` / `-o` | param, nick | Grant or remove channel operator. Target must be on the channel or the reply is `441`. |
| `+n` / `-n` | flag | External messages. On by default. |
| `+t` / `-t` | flag | Topic restricted to ops. On by default. |
| `+i` / `-i` | flag | Invite-only. Uninvited `JOIN` is `473`. |
| `+b` / `-b` | param, mask | Ban. `JOIN` of a banned nick is `474`. `MODE #chan b` (no mask) lists bans as `367` and ends with `368`. |
| `+A` / `-A` | flag | [Org mode](#org-mode) only: archived, read-only. Elsewhere `472`. |
| query | `MODE #chan` | `324` with the current mode string. |

Several parameter modes may be set in one command. `MODE #chan +oo alice bob` consumes one nick per `o`.

Ban masks are the nick, or a simple `nick!*@*` style mask. There is no `+e` exception list and no `+I` invite-exception list.

Not implemented, and not in `PREFIX` or `CHANMODES`: `+v` voice, `+h` halfop, `+k` key, `+l` limit, `+s`, `+p`, `+m`. The operations handbook used to mention voice. This server does not have it.

Only a channel op or an IRC operator may change modes. Anyone else gets `482`.

User modes (`MODE yournick +i` and similar) are ignored. No numeric is returned.

## SASL PLAIN

Advertised only when `[[accounts]]` is non-empty, as `sasl=PLAIN`.

The client must `CAP REQ sasl` before `AUTHENTICATE`. Without the cap, the server replies `904`.

`AUTHENTICATE PLAIN` starts the exchange. The payload is standard SASL PLAIN (`authorization NUL authentication NUL password`), base64-encoded. The server accepts IRCv3 chunking at 400 octets per line and rejects a total above 1024. Success is `903`. Failure is `904`. Abort is `906`. A second authentication after success is `907`. An offered mechanism other than `PLAIN` is `905`.

When `require_tls_for_auth` or `production` is set, `AUTHENTICATE` on a plaintext (or non-WSS) connection is refused.

In [org mode](#org-mode) with `session_secret_file` set, the password may also be a [session ticket](#session-tickets).

The account name is then visible to clients that enabled `account-tag`, and on `WHOIS` as `330`.

## CHATHISTORY

Available when `[history] enabled` is true. Each query returns at most 200 messages. The default limit when the client omits one is 50.

Subcommands:

| Subcommand | Shape |
|------------|--------|
| `LATEST` | `CHATHISTORY LATEST #chan [selector] [limit]` |
| `BEFORE` | `CHATHISTORY BEFORE #chan <selector> [limit]` |
| `AFTER` | `CHATHISTORY AFTER #chan <selector> [limit]` |
| `AROUND` | `CHATHISTORY AROUND #chan <selector> [limit]` — selector is required |
| `BETWEEN` | `CHATHISTORY BETWEEN #chan <a> <b> [limit]` — both selectors must be the same kind |
| `TARGETS` | `CHATHISTORY TARGETS * [limit]` — channels that have history |

Selectors are a `msgid` or a timestamp (`MSGREFTYPES=msgid,timestamp`). `*` means an open end where the subcommand allows it. `AROUND` rejects `*`. `BETWEEN` rejects mixed msgid and timestamp bounds.

The client must be on the channel. Replies are normal `PRIVMSG` lines. If the client enabled `batch`, they are wrapped:

```text
:server BATCH +chathist draft/chathistory
@batch=chathist;msgid=…;time=… :nick!user@host PRIVMSG #chan :text
:server BATCH -chathist
```

JOIN auto-replay sends the last `auto_replay_on_join` messages (default 50, max 200) to a joining client who did **not** negotiate `draft/chathistory`.

## Message tags

With `message-tags`, a client may send tags on `PRIVMSG`, `NOTICE`, and `TAGMSG`. Client-only tags (the name starts with `+`) are relayed to other clients. The server adds `time` (when `server-time` is on), `account` on `PRIVMSG` and `TAGMSG` (when `account-tag` is on and the sender authenticated), and `batch` on history playback.

`msgid` is not on every message. A channel `PRIVMSG` stored in history carries `msgid=dsc…` and its stored `time`. Nick `PRIVMSG`, `NOTICE`, and `TAGMSG` carry no `msgid` unless `[event_log] enabled = true`; then every logged message carries a `msgid` (`dsc…` or `dse-…`) and the matching `time`, so replies and reactions can reference it. A `dse-…` id cannot be used as a `CHATHISTORY` selector. See [EVENT-LOG.md](EVENT-LOG.md).

With `echo-message` on, the sender's own copy carries the same `msgid`, `time`, `account`, and client tags the recipients get. A client can match its pending message to the echo by content, then use the echoed `msgid` for later replies, reactions, edits, and deletes.

Client `+` tag values are relayed with the same meaning the sender gave them: each value is unescaped and escaped again once per the IRCv3 message-tags rules, so `+note=a\sb` arrives as `+note=a\sb`. A lone trailing `\` is dropped.

## Echo message

With `echo-message` enabled, every `PRIVMSG`, `NOTICE`, and `TAGMSG` you send that the server **accepts** comes back to you, to channels and to nicks alike. It arrives through your own outbound queue, after the server has built the line every recipient gets, so tags are filtered by your own capabilities exactly as for any other incoming line.

- A message the server rejects (`401`, `404`, `461`, a `NOTICE` dropped silently) is not echoed.
- A message to your own nick arrives once, not twice.
- A message to an offline account in [org mode](#org-mode) is echoed, though no one else receives it yet.
- Without the capability nothing changes: you do not see your own messages.

## Away notify

`AWAY :lunch` sets the status. `AWAY` with no parameter clears it. Clients who share a channel and who enabled `away-notify` see the change. The sender does not get a copy of their own notify. `WHO` and `WHOIS` reflect the same flag even for clients that did not enable the capability.

## Org mode

`[org] enabled = true` turns the server into a closed chat for the people in `[[accounts]]` ([configuration.md](configuration.md#org)). It is off by default. Everything in this section applies only when it is on.

### Login and nick

- **SASL is required.** Registration does not finish without a successful `AUTHENTICATE PLAIN`. A client that completes `NICK` / `USER` / `CAP END` without logging in receives `ERROR :Closing Link: <nick> (SASL authentication required: …)` and is disconnected. Send `CAP LS 302`, `CAP REQ :sasl …`, `AUTHENTICATE`, then `CAP END`.
- **The nick is the account name**, compared ASCII case-insensitively (`Alice` is fine for account `alice`). Before login, `NICK` is only remembered; it is checked at registration. A mismatch is `432 <nick> <nick> :Nickname must match your account name (<account>)` and the client must send `NICK` again. After login, `NICK` to anything else is the same `432`; a case-only change is allowed.
- **Several connections per account.** An account may be signed in on more than one connection at once (a laptop and a phone, a scheduled-send delivery, a browser reload whose old socket has not timed out yet). Signing in again never disconnects an earlier connection. See [below](#several-connections-per-account).
- **Another account cannot take the nick.** A nick held by a connection of a different account is `433`.

### Several connections per account

The connections of one account share the account nick. Toward everyone else they look like one user:

- **Registration.** A new connection whose account is already signed in is put in every channel the account's other connections are in, as an operator where they are. It receives `JOIN`, `332` / `331`, `353`, and `366` for each one right after the welcome burst. Peers see nothing, nothing is stored, and no event-log record is written. No history is replayed on these joins; use `CHATHISTORY`.
- **`JOIN` / `PART`.** When one connection joins a channel, the account's other connections join it too and each receives `JOIN`, topic, and `NAMES`. Peers see one `JOIN`. If a connection of the account was already in the channel, peers see nothing and no `JOIN` record is written. A `JOIN` of a channel this connection is already in still answers that connection with `JOIN`, topic, and `NAMES`, so a client that joins after sign-in is not left waiting. History is not replayed again. When one connection parts, the others leave with it and receive the same `PART`; peers see one `PART`.
- **`KICK`, `MODE +o` / `-o`, `INVITE`, `KILL`** that name the nick act on every connection of the account.
- **Messages.** A channel or direct `PRIVMSG`, `NOTICE`, or `TAGMSG` reaches every connection of the receiving account. What one connection sends also reaches the account's other connections, so a message typed on the laptop appears on the phone. The sending connection gets a copy only with `echo-message`, as before.
- **`NAMES`, `WHO #channel`, `LIST`** count the account once. `NAMES` shows `@` if any of its connections is an operator.
- **Leaving.** While another connection of the account is still in a channel, that channel's members see nothing when one connection quits or drops. `QUIT` is sent when the last connection of the account leaves. (If the account is still online but none of its connections is in a channel, that channel sees `PART` with the quit reason instead.)
- **Dead connections** are not kept on purpose. One closes when its socket closes, or after `[security] idle_timeout_secs` without input ([configuration.md](configuration.md#security); off by default). The server sends no `PING` of its own. Until it closes, a dead connection counts as one of the account's connections and its outbox fills and drops lines.
- `AWAY`, `WHOIS`, and `USERHOST` describe the account's oldest connection.

### Session tickets

With `[org] session_secret_file` set ([configuration.md](configuration.md#session-ticket-secret)), SASL PLAIN accepts either the account password **or** a session ticket in the password field. A sidecar holding the same secret mints tickets, so a browser can sign back in without the password being stored anywhere but the daemon config. With org mode off, or the key unset, a ticket is just a wrong password (`904`).

```text
dsc-t1.<account>.<exp_unix>.<sig>
```

| Field | Rule |
|-------|------|
| `dsc-t1` | Format version. Anything else is not a ticket. |
| `<account>` | Account name (a valid nick, so it never contains `.`). |
| `<exp_unix>` | Expiry, Unix seconds, plain decimal with no sign and no leading zeros. The ticket is refused once the server clock reaches it. |
| `<sig>` | 64 hex digits: HMAC-SHA256 keyed with the secret file's bytes, over `account || 0x00 || exp_unix`. Both are the exact ASCII bytes that appear in the ticket. If a revocation nonce file exists, the message is `account || 0x00 || exp_unix || 0x00 || nonce`. |

The payload is ordinary PLAIN, for example `\0alice\0dsc-t1.alice.<exp_unix>.<sig>`, base64-encoded. The server:

1. tries the account password first, exactly as without tickets;
2. otherwise, if the password starts with `dsc-t1`, checks the signature with a constant-time compare, then the expiry;
3. requires the ticket's account to equal the authentication identity (ASCII case-insensitive) and to be a configured `[[accounts]]` name.

Every failure (malformed, bad signature, expired, another account) is the same `904`. The nick rules above still apply: after a ticket login the nick must be the account name.

A ticket is a bearer credential until it expires. Keep lifetimes short, and send tickets only over TLS (`require_tls_for_auth`). To revoke all outstanding tickets at once, write a new nonce file and restart the daemon. There is no per-ticket revocation.

### Persistent channels

Channels are not destroyed when the last member leaves, and they survive a restart. The store keeps, per channel: the name, topic, `+n` / `+t` / `+i`, the archived flag `+A`, ban masks, the **member accounts**, the **operator accounts**, and the **invited accounts**. Connections are not stored; a client rejoins after it reconnects.

| Event | Effect on the channel's accounts |
|-------|----------------------------------|
| `JOIN` creates the channel | Joiner's account is a member and an operator account. |
| `JOIN` an existing channel | Account becomes a member; its invite, if any, is used up. It gets `+o` only if it is an operator account. Being first into an empty channel does **not** make it op. |
| `PART`, or `KICK` of the account's connection | Account is no longer a member. Operator status is kept. |
| `KICK` of an offline account | Account is no longer a member **and** no longer an operator account ([below](#offline-kick)). |
| `QUIT`, disconnect | Nothing. The account stays a member. |
| `MODE #c +o nick` / `-o nick` | That nick's account is added to / removed from the operator accounts. |
| `INVITE nick #c` | That account is recorded as invited. The nick may name a configured account that is offline; the inviter gets `341` and nobody receives an `INVITE` line. |
| `TOPIC`, `MODE +n/+t/+i/+b/+A` | Stored. |
| `RENAME #c #d` | Nothing. Every row moves to the new name, and `#c` is reserved ([below](#channel-rename)). |

With the event log on, each `JOIN` record states whether the account is an operator, and a change made with `MODE +o` / `-o` writes an `OP` or `DEOP` record ([EVENT-LOG.md § 4.3](EVENT-LOG.md#43-operator-records)).

`+i` admits an account that is a member or has been invited (and opers, as before). So a member can rejoin an invite-only channel after a disconnect, but not after it parts.

`LIST` omits a `+i` channel unless your account is a member or invited. `CHATHISTORY TARGETS` lists channels you are on **and** channels your account is a member of (so a reconnected client can see where it has history before rejoining), and never a `+i` channel your account may not see. Other `CHATHISTORY` subcommands still require you to be on the channel.

### Offline kick

`KICK #c <account> [:reason]` also works when no connection holds that nick, as long as `<account>` is a configured account (ASCII case-insensitive) that is a member account of `#c`. A channel op (`+o`) or an IRC operator may do it. The server:

- removes the account from the channel's member accounts and from its operator accounts, and stores the change, so the account is not opped if it joins again (and, on a `+i` channel, needs a new invite to get back in);
- sends `:<kicker> KICK #c <account> :<reason>` to the kicker and to every connection on `#c`, with the canonical account name from `[[accounts]]` as the target;
- writes an ordinary `KICK` membership record to the event log, when it is on ([EVENT-LOG.md § 4.1](EVENT-LOG.md#41-membership-records)).

An account that is not configured or not a member is still `441`, and a kicker who is not op is still `482`. A nick that is online but not on the channel is `441` as before: kick it after it joins. Kick does not ban; add `+b` to keep it out. With org mode off, `KICK` needs the nick online.

### Archived channels

`MODE #c +A` archives a channel; `MODE #c -A` unarchives it. Only a channel op or an IRC operator may change it (`482` otherwise). The flag is stored with the channel and survives a restart; `MODE #c` (`324`) shows it, for example `+ntA`.

While a channel is archived it is read-only for everyone, ops included:

- `PRIVMSG`, `NOTICE`, and `TAGMSG` to it are refused with `404 <nick> #c :Cannot send to channel`. That covers edits (`+dsc/edit`), deletes (`+dsc/delete`), reactions, and typing. This is the one case where a channel `NOTICE` gets an error numeric. Refused messages are not relayed, stored, or logged.
- `JOIN`, `PART`, `NAMES`, `TOPIC`, `MODE`, `INVITE`, and `KICK` work as usual.
- History stays readable: JOIN replay and `CHATHISTORY` serve the stored messages.

With the event log on, a change of the flag writes one `ARCHIVE` or `UNARCHIVE` record ([EVENT-LOG.md § 4.2](EVENT-LOG.md#42-archive-records)). Setting `+A` on a channel that is already archived is relayed but writes nothing.

With org mode off, `A` is not a mode: `MODE #c +A` is `472` and changes nothing.

### Channel rename

Org mode implements the IRCv3 [`draft/channel-rename`](https://ircv3.net/specs/extensions/channel-rename) work-in-progress spec under its `draft/` capability name. `CAP LS` lists:

```text
draft/channel-rename
```

With org mode off the capability is not advertised (`CAP REQ` is `NAK`) and `RENAME` is `421`.

#### Renaming

```text
RENAME <old> <new> [:<reason>]
```

A channel op on `<old>`, or an IRC operator who is on it, may rename it. Negotiating the capability is not required to send `RENAME`. Channel names are matched exactly, as for every other command. Checks run in this order; the first that applies answers and nothing changes:

| Condition | Reply |
|-----------|-------|
| Fewer than two parameters | `461 <nick> RENAME :Not enough parameters` |
| No channel `<old>`, or a `+i` channel your account is neither a member of nor invited to | `403 <nick> <old> :No such channel` |
| You are not on it | `442 <nick> <old> :You're not on that channel` |
| You are not a channel op (and not an IRC operator) | `482 <nick> <old> :You're not channel operator` |
| `<old>` or `<new>` starts with `#gdm-` (any case) | `FAIL RENAME CANNOT_RENAME <old> <new> :Group direct message channels cannot be renamed` |
| The channel is [archived](#archived-channels) (`+A`) | `FAIL RENAME CANNOT_RENAME <old> <new> :Archived channels cannot be renamed` |
| `<new>` is not a valid channel name ([rules](#nicks-and-channels)) | `FAIL RENAME CANNOT_RENAME <old> <new> :Invalid channel name` |
| `<new>` is exactly `<old>` | `FAIL RENAME CANNOT_RENAME <old> <new> :The channel already has that name` |
| Another channel is called `<new>` in any case, or `<new>` is a [reserved old name](#old-names) of another channel | `FAIL RENAME CHANNEL_NAME_IN_USE <old> <new> :The channel name is already taken` |
| The reason has control characters, or is longer than `max_topic_bytes` | `FAIL RENAME CANNOT_RENAME <old> <new> :Invalid reason` / `:Reason too long` |

`FAIL` lines come from the server (`:<server> FAIL …`). A name that cannot be sent as one middle parameter (empty, contains a space, starts with `:`) appears as `*`. `FAIL` is sent whether or not the client negotiated the capability. A case-only rename (`#lab` to `#Lab`) is allowed.

A rename keeps everything: connected members, channel ops, pending invites, bans, `+n` / `+t` / `+i`, the topic, the member / operator / invited accounts, and the channel's history. History rows move to the new name with the same `msgid`s, before any client hears of the rename, so `CHATHISTORY` and JOIN replay on the new name serve them at once. The stored channel and its reserved old name change in one SQLite transaction and survive a restart. There is no cooldown.

#### What members see

Every connection on the channel, the renamer included, gets one of two renderings.

**With `draft/channel-rename`:**

```text
[@msgid=<id>;time=<ts>] :<op>!<user>@dsc.local RENAME <old> <new> :<reason>
```

The reason parameter is always present and is empty when none was given. With the event log on, the line carries the `msgid` and `time` of the `RENAME` record ([EVENT-LOG.md § 4.4](EVENT-LOG.md#44-rename-records)). Tags follow the usual rules: `msgid` needs `message-tags`; `time` needs `server-time` or `message-tags`, and `server-time` adds it even with the log off.

**Without it**, the client is told it left and rejoined. No state changes, and nothing is logged:

```text
:<you>!<user>@dsc.local PART <old>[ :<reason>]
:<you>!<user>@dsc.local JOIN :<new>
:<server> 332 <you> <new> :<topic>        (or 331 … :No topic is set)
:<server> 353 <you> = <new> :<names>      (split like any NAMES reply)
:<server> 366 <you> <new> :End of /NAMES list
```

The prefix is the recipient's own, not the renamer's. There is no JOIN replay. This fallback is also used for a case-only rename. The spec says it should not be, but channel names here are case-exact, so the client must learn the new spelling.

After the line, the old name is gone. `PRIVMSG` / `TAGMSG` to it are `404`. `TOPIC`, `PART`, `MODE`, and the rest behave as for any channel you are not on. A multiline batch opened to the old name and closed after the rename is refused the same way.

#### Old names

Every name a channel had is **reserved** for that channel, ASCII case-insensitively, for good. Reserved names are stored and survive a restart. Renaming a channel back to one of its earlier names is allowed; that name is then no longer reserved, and the name it left becomes reserved. No other channel can take a reserved name: `RENAME` onto it is `CHANNEL_NAME_IN_USE`, and `JOIN` never creates a channel with it.

`JOIN` of a reserved name (when no channel has exactly that name) answers:

| Joiner | Reply |
|--------|-------|
| May see the channel (not `+i`, or its account is a member or invited), has the capability | `FAIL JOIN CHANNEL_RENAMED <old> <new> :The channel has been renamed`. Nothing else: the client joins `<new>` itself. |
| May see the channel, no capability | `470 <nick> <old> <new> :The channel has been renamed`, then the server joins it to `<new>` as if it had sent `JOIN <new>`. The usual checks (`+i`, `+b`, limits) apply, and their numerics name `<new>`. |
| May not see the channel | `403 <nick> <old> :No such channel`, with or without the capability. This does not reveal that the channel exists, and the name is not taken. |

`<old>` is echoed as the client sent it.

### Offline direct messages

With `[event_log] enabled = true` as well, a `PRIVMSG` or `TAGMSG` to a nick that is a configured account but not connected is accepted: it is written to the event log with `target_account` set to that account, echoed to the sender if it has `echo-message`, and delivered to no one now. A sidecar serves it later (see [EVENT-LOG.md](EVENT-LOG.md)). `NOTICE` to an offline account is dropped silently, as before. A nick that is not a configured account is still `401`. Without the event log, an offline account is `401`.

### Edits and deletes

Two client tags (they need `message-tags`) express edits and deletes. The daemon only routes them; a sidecar enforces who may edit or delete what.

| Action | Send | Daemon does |
|--------|------|-------------|
| Edit | `@+dsc/edit=<msgid> PRIVMSG <target> :<replacement text>` | Relays it like any `PRIVMSG` and logs it. A channel edit is **not** appended to channel history (`CHATHISTORY` and JOIN replay keep the original), so its `msgid` is a `dse-…` id when the event log is on, and absent when it is off. |
| Delete | `@+dsc/delete=<msgid> TAGMSG <target>` | Relays and logs it like any `TAGMSG`. |

With org mode off, `+dsc/edit` is an ordinary client tag and the message is stored in history like any other.

### Multiline messages

Org mode implements the IRCv3 [`draft/multiline`](https://ircv3.net/specs/extensions/multiline) work-in-progress spec, with the `draft/` names (`draft/multiline` capability and batch type, `draft/multiline-concat` tag). `CAP LS` lists:

```text
draft/multiline=max-bytes=16384,max-lines=200
```

A client must enable **both** `batch` and `draft/multiline` to send a batch, and receives batches only when it has both. With org mode off the capability is not advertised (`CAP REQ` is `NAK`), `BATCH` is `421`, and a `batch` tag on a message is ignored as before.

#### Sending

```text
@+draft/reply=dsc41 BATCH +b1 draft/multiline #lab
@batch=b1 PRIVMSG #lab :  hello  
@batch=b1 PRIVMSG #lab :
@batch=b1 PRIVMSG #lab :how is 
@batch=b1;draft/multiline-concat PRIVMSG #lab :everyone?
BATCH -b1
```

The combined value of this message is `"  hello  \n\nhow is everyone?"`: lines joined by one LF, except that a line tagged `draft/multiline-concat` is appended to the previous one with nothing in between. No LF follows the last line.

| Rule | Detail |
|------|--------|
| Reference | `+<ref>` opens, `-<ref>` closes. Any non-empty token; it only matches lines to the batch and never appears in what others receive. |
| One at a time | One open batch per connection. Another `BATCH +` while one is open is refused; the open one continues. |
| Target | A channel or nick, exactly as for `PRIVMSG`. Every line's target must equal it (ASCII case-insensitive). |
| Command | Every line is `PRIVMSG`, or every line is `NOTICE`. Nothing else may carry the batch tag. |
| Tags on lines | Only `batch` and `draft/multiline-concat`. Client-only tags (`+dsc/edit`, `+draft/reply`, …) go on the opening `BATCH` and apply to the whole message. |
| Text | Send it as the trailing parameter (`:text`). Leading and trailing spaces are kept exactly. Control characters are refused, as for a single `PRIVMSG`. |
| Blank lines | Allowed (`PRIVMSG #lab :`), and kept for clients that support multiline. A blank line may not carry `draft/multiline-concat`, and a batch may not be blank only. |
| `max-lines` | 200 `PRIVMSG` / `NOTICE` lines, concat lines included. |
| `max-bytes` | 16384 bytes of combined value, counting each joining LF as one byte. Exactly 16384 is accepted. |
| Wire lines | Each line is still an ordinary IRC line (server limit `max_line_bytes`, default 8192). Clients should keep each line within 512 bytes: split a long line on a UTF-8 character boundary, preferably after a space (the space stays at the end of the first piece), and send the rest with `draft/multiline-concat`. |
| Other traffic | `PING` and any other command may be sent while a batch is open; it is handled at once. Nothing of the batch is delivered before `BATCH -`. |
| Disconnect | `QUIT` or a dropped connection before `BATCH -` discards the batch: nothing is delivered, stored, or logged. |
| Flood control | The opening `BATCH` counts as one line. The batch's lines and its `BATCH -` do not count while it is being collected. After a `FAIL`, the rest of that batch counts as ordinary lines. |

#### Errors

A refused batch is answered with one standard reply and delivers nothing:

```text
:server FAIL BATCH MULTILINE_MAX_BYTES 16384 :Multiline batch max-bytes exceeded
:server FAIL BATCH MULTILINE_MAX_LINES 200 :Multiline batch max-lines exceeded
:server FAIL BATCH MULTILINE_INVALID_TARGET <batch-target> <line-target> :Invalid multiline target
:server FAIL BATCH MULTILINE_INVALID :<reason>
```

`MULTILINE_INVALID` reasons, verbatim:

| Reason | Cause |
|--------|-------|
| `Invalid multiline batch` | Mixed `PRIVMSG` / `NOTICE`, another command with the batch tag, a line without target or text, or a line refused for its tag block (`417`). |
| `Invalid multiline batch with control characters` | A line contains a control character. |
| `Invalid multiline batch with concatenated blank line` | A blank line carries `draft/multiline-concat`. |
| `Invalid multiline batch with blank lines only` | Every line is blank (sent at `BATCH -`). |
| `Invalid multiline batch with no lines` | `BATCH -` right after `BATCH +` (sent at `BATCH -`). |
| `Only batch and draft/multiline-concat tags are allowed inside a multiline batch` | A line carries another tag. |
| `Another multiline batch is already open` | A second `BATCH +`. |
| `Unsupported batch type` | `BATCH +ref <type>` with a type other than `draft/multiline`. |
| `Multiline batch needs a target` | No target on `BATCH +`. |
| `BATCH needs a reference tag` | `BATCH` without `+ref` / `-ref`. |
| `Negotiate batch and draft/multiline before sending a multiline batch` | The client lacks one of the two capabilities. |

`FAIL` is sent as soon as the error is seen, which for line errors is before `BATCH -`. The remaining lines of that batch and its `BATCH -` are then dropped without further replies. A `PRIVMSG`, `NOTICE`, or `TAGMSG` whose `batch` tag does not name the open batch (for example, a line of a refused batch) is dropped without a reply; other commands with a `batch` tag are processed normally.

A valid batch then goes through the normal `PRIVMSG` / `NOTICE` checks with its batch target, so delivery errors are the usual numerics: `404` for a channel you may not send to (including an [archived](#archived-channels) channel), `401` for an unknown nick. `NOTICE` stays silent except for an archived channel.

#### Receiving

A client with `batch` and `draft/multiline` receives the lines exactly as the sender composed them:

```text
@+draft/reply=dsc41;account=alice;msgid=dsc4190;time=2026-12-29T10:00:00.000Z :alice!alice@dsc.local BATCH +ml42 draft/multiline #lab
@batch=ml42 :alice!alice@dsc.local PRIVMSG #lab :  hello  
@batch=ml42 :alice!alice@dsc.local PRIVMSG #lab :
@batch=ml42 :alice!alice@dsc.local PRIVMSG #lab :how is 
@batch=ml42;draft/multiline-concat :alice!alice@dsc.local PRIVMSG #lab :everyone?
:alice!alice@dsc.local BATCH -ml42
```

- `msgid`, `time`, `account`, and client tags are on the opening `BATCH` only, filtered by your capabilities like any message (`msgid` and client tags need `message-tags`; tag order is not significant). Inner lines carry only `batch` and `draft/multiline-concat`. `time` is always present for clients with `server-time`. A `NOTICE` batch has no `account` tag, as for a single `NOTICE`.
- The reference (`ml<n>`) is chosen by the server. The close line carries the sender's prefix.
- The whole batch is written in one piece: no other line reaches you between the opening `BATCH` and its close.
- With `echo-message`, the sender receives the same batch, with the same `msgid`.

A client **without** both capabilities receives the component lines as separate messages, with no `BATCH` lines and **without blank lines**. Concat lines arrive as separate lines (the sender's split points, so a split after a space reads naturally). The first line carries every tag of the message (`msgid`, `time`, `account`, client tags); later lines carry only `time` and `account`:

```text
@+draft/reply=dsc41;account=alice;msgid=dsc4190;time=… :alice!alice@dsc.local PRIVMSG #lab :  hello  
@account=alice;time=… :alice!alice@dsc.local PRIVMSG #lab :how is 
@account=alice;time=… :alice!alice@dsc.local PRIVMSG #lab :everyone?
```

#### Storage, history, and the event log

- A multiline message is **one** message: one `msgid`, one SQLite history row for a channel `PRIVMSG`, and one event-log record. Both store the combined value, LFs included ([EVENT-LOG.md § 13](EVENT-LOG.md#13-org-mode-multiline-messages)).
- History keeps the text, not the line composition. `CHATHISTORY` and JOIN auto-replay rebuild lines from it: one line per LF-separated segment, and in org mode a segment longer than 350 bytes is split on a UTF-8 (preferably word) boundary into `draft/multiline-concat` lines. A capable client gets a `draft/multiline` batch; inside a `CHATHISTORY` batch it is nested, and its opening line carries `@batch=chathist` with the `msgid` and `time`. Other clients get the lines without blanks, `msgid` on the first, each tagged `@batch=chathist` when they enabled `batch`. A history row without an LF and no longer than 350 bytes replays as the single line it always was.
- A raw LF never appears inside a wire line.
- **Edit:** put `+dsc/edit=<msgid>` on the opening `BATCH`; the combined value is the full replacement text. **Delete:** `@+dsc/delete=<msgid> TAGMSG <target>` with the message's one `msgid` removes the whole message. There is no `REDACT` command.

#### Server queues

A batch is one entry in each recipient's outbound queue (64 entries). A maximal batch (200 lines, 16384 bytes, a full 4096-byte client tag block) renders below 64 KiB, the WebSocket bridge's buffer. If a recipient's queue is full, the whole batch is dropped for that recipient, never part of it, under the same slow-consumer policy as single messages.

## WebSocket

Text frames carry IRC. The subprotocol is `irc` when `require_irc_subprotocol` is true (the default). Origin policy is in [configuration.md](configuration.md). Admission limits (global clients, per-IP, handshake cap) run before the upgrade is accepted.

## Intentionally absent

These are product boundaries, not unfinished claims:

- Server-to-server linking and multi-server history
- NickServ, ChanServ, or any services protocol inside this process
- Channel keys, voice, halfop, ban exceptions, invite exceptions
- WHOX
- Any capability not listed in the table above
- Hashed passwords, multiple O-lines, and oper classes

If a client needs services, run Atheme or Anope beside this daemon. That decision is recorded in [REFERENCE.md](REFERENCE.md) and [OPS-HANDBOOK.md](OPS-HANDBOOK.md).
