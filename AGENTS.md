# AGENTS.md: set up Toight and dsc-ircd

This file tells an AI agent how to install and configure Toight and dsc-ircd for one person's needs. It is the same file in every related repository. If you are changing the code itself, go to [Changing the code](#11-changing-the-code).

**Toight** is self-hosted team chat. **dsc-ircd** is the IRC server under it. A full install has three parts:

| Part | Repository | Role |
|------|------------|------|
| dsc-ircd | https://github.com/decisionsciencecorp/ircd, branch `org-chat` | IRC server. Holds accounts and channels and writes an event log. |
| Toight sidecar | https://github.com/decisionsciencecorp/ircd-org, `sidecar/` | Rust service on the same host. Reads the event log and serves history, search, files, and notifications. |
| Toight web client | Same repository, `web/` | Static files, served by the included Python gateway or any static host. `android/` wraps it as an Android app. |

The event log and org mode exist only on dsc-ircd's `org-chat` branch. Build that branch for Toight. If `docs/EVENT-LOG.md` later appears on `main`, `main` works too. `ircd-chat` and `ircd-history` are older, superseded copies of parts of `ircd-org`. Do not install from them.

## 1. Ground rules

1. Work out what the user needs before you install anything (section 2). Reuse answers they already gave.
2. Show a short plan and get approval before you change a server, DNS, a firewall, or an existing web server, or spend money.
3. Generate every password and key on the target host. Keep them in `0600` files. Do not print them in chat, logs, or command lines, and do not commit them. Tell the user where the file is.
4. Never reuse the sample passwords from `config.example.toml` or the docs.
5. Both programs silently ignore unknown top-level config keys. Copy key names exactly and verify each feature you turned on.
6. In TOML, a key placed after a `[table]` belongs to that table. In the sidecar config, put plain keys first and tables last.
7. Outside a throwaway local trial, never set `allowInsecure`, `--allow-insecure-client`, `--allow-plain-upstream`, `--insecure-public-http`, `irc_upstream_insecure`, `[link_previews] allow_private`, or `[push] allow_insecure_endpoints`.
8. If this file and the reference docs disagree, the reference docs and the code win. Tell the user about the mismatch.

## 2. Ask what the user needs

Ask in one or two short rounds. Offer the default each time, and skip questions that do not apply.

| Question | Default | What it decides |
|----------|---------|-----------------|
| Team chat like Slack, or a plain IRC server for IRC clients? | Team chat | Plain IRC skips to [section 9](#9-plain-irc-server-only). |
| A quick trial on this machine, or a real install for other people? | Ask | A trial uses [section 4](#4-local-trial). |
| Which Linux host, and do you have sudo there? | Ask | Where everything runs. |
| What address will people open, and who controls its DNS? | Ask, for example `chat.example.com` | Certificates and allowed origins. |
| Is a web server or reverse proxy (nginx, Caddy, Traefik) already on port 443? | Check the host yourself | Reuse it or install one. |
| Should the web pages live on the same host, or on a separate static host? | Same host | [Monolith or split](#7-serve-the-web-client). |
| What is the workspace called, and which channels should everyone join? | `Toight`, `#general` | `workspace`, `defaultChannels`. |
| Who needs an account, and who should own the shared channels? | Ask | `[[accounts]]` and who signs in first. |
| Should people stay signed in after a reload? | Yes, and across restarts | `session_secret_file`, `persist_sessions`. |
| Scheduled messages? | Yes if staying signed in | `irc_upstream`. |
| Notifications while the app is closed? Which contact address? | Yes on a real install | `[push]`. |
| May the server fetch previews of posted links? | Yes | `[link_previews]`. |
| Any mention groups such as `@oncall`? | None | `[[groups]]`. |
| Largest file upload? | 20 MiB | `max_upload_bytes` and the proxy limits. |
| Android app, installed web app, or browser only? Google push acceptable? | Installed web app | [Section 8](#8-android-app-optional). |
| Will anyone also connect with an ordinary IRC client? | No | An extra TLS listener. |
| Where should encrypted backups go? | Ask | [Backups](#backups). |

### Say up front what it cannot do

If the user asks for any of these, say it is unavailable and ask whether to continue:

- Single sign-on, LDAP, self sign-up, password reset, or an admin screen. Accounts are entries in a config file. Store each password as an Argon2id hash from `ircd hash-password`; a legacy plaintext password still signs in. Changes need a restart.
- One account connected on two devices at once. The newer connection replaces the older one.
- Voice, video, screen sharing, or end-to-end encryption. The server operator can read messages.
- Retention policies or automatic deletion. Deleted messages remain in the event log and dsc-ircd's history.
- A native iOS or desktop app. Those users install the web app.
- Importing history from another chat tool, or running several servers together.

Full list: https://github.com/decisionsciencecorp/ircd-org/blob/main/docs/dev/limitations.md

### Map common needs to settings

| The user wants | Do this |
|----------------|---------|
| A typical small team | Monolith, session tickets, `persist_sessions = true`, scheduled send, push, link previews. |
| Strict privacy, little outbound traffic | `[link_previews] enabled = false`. Leave `[push]` out, or keep `push_preview = false`. For Android, build with `-Ptoight.fcm=false`. |
| Shared or kiosk computers | Leave out `session_secret_file` and `irc_upstream`, so a reload signs out. Scheduled send is then unavailable. |
| Shorter sessions | Lower `session_ttl_secs` (default 3600) and `remember_ttl_secs` (default 2592000). |
| A network with no internet access | No `[push]`, link previews off. Browsers still need a certificate they trust. |
| Only a VPN or office network can reach it | Bind the TLS terminator to that interface or restrict it in the firewall. Use a DNS challenge to get a trusted certificate. |
| Pages on an existing static host or CDN | Split layout. |
| Larger uploads | Raise `max_upload_bytes`, the gateway's `--max-body`, and the proxy's body limit together. |
| More than about 30 people | Size `[limits]` as in section 5. |
| Longer scrollback in channels | Raise `[history] max_per_channel` (default 1000). Search already covers everything. |
| Uploads on another disk | Set `files_dir` and add it to the sidecar unit's `ReadWritePaths`. |

## 3. Get and build the code

You need Linux, a recent stable Rust toolchain, a C compiler and linker (`cc`), Git, and Python 3. There are no prebuilt releases or container images. On a small server, build on another machine with the same architecture and copy the binaries over.

```bash
git clone -b org-chat https://github.com/decisionsciencecorp/ircd.git dsc-ircd
git clone https://github.com/decisionsciencecorp/ircd-org.git toight
(cd dsc-ircd && cargo build --release --locked -p ircd)   # target/release/ircd
(cd toight/sidecar && cargo build --release --locked)     # target/release/toight-sidecar
```

The web client needs no build. Record both commit hashes for the handoff.

## 4. Local trial

For a trial, run everything as the current user in a scratch directory beside the checkouts, on loopback only.

```bash
mkdir -p trial && cd trial
umask 077
../dsc-ircd/target/release/ircd gen-cert --out certs --cn localhost
head -c 32 /dev/urandom > session.key
```

Write `ircd.toml` and `sidecar.toml` from sections 5 and 6, skipping their root-only commands, with these substitutions: paths under this directory (`certs/`, `data/`, `side/`, `session.key`, `ircd.toml`), `allowed_origins = ["https://localhost:8443"]`, and no `[push]`. Then start the three processes:

```bash
../dsc-ircd/target/release/ircd --config ircd.toml &
../toight/sidecar/target/release/toight-sidecar --config sidecar.toml &
python3 ../toight/web/gateway/gateway.py \
  --listen 127.0.0.1:8443 --tls-cert certs/cert.pem --tls-key certs/key.pem \
  --irc-upstream wss://127.0.0.1:7668/ --irc-ca certs/cert.pem --irc-tls-name localhost \
  --api-upstream http://127.0.0.1:7680 --workspace "Trial" --default-channel '#general' &
```

Open `https://localhost:8443/` and accept the certificate warning. Push and offline caching do not work with this certificate. Give the user a second account to test in a private window. Continue at section 10.

## 5. Configure dsc-ircd

Commands from here on run as root on a systemd host. Adapt paths and the service manager to the user's system, and check that ports 7668, 7680, and 8080 are free.

```bash
useradd --system --user-group --no-create-home --shell /usr/sbin/nologin dsc-ircd
install -m 0755 dsc-ircd/target/release/ircd toight/sidecar/target/release/toight-sidecar /usr/local/bin/
install -d -o dsc-ircd -g dsc-ircd -m 0700 /etc/dsc-ircd /var/lib/dsc-ircd /var/lib/dsc-ircd/data /var/lib/toight-sidecar
install -d -m 0755 /etc/toight
runuser -u dsc-ircd -- ircd gen-cert --out /etc/dsc-ircd/certs --cn localhost
install -m 0644 /etc/dsc-ircd/certs/cert.pem /etc/toight/ircd-cert.pem   # certificate only
runuser -u dsc-ircd -- sh -c 'umask 077; head -c 32 /dev/urandom > /etc/dsc-ircd/session.key'
```

Skip `session.key` if the user declined staying signed in. The self-signed certificate is fine here because only local processes connect to dsc-ircd.

`/etc/dsc-ircd/config.toml`, owned by `dsc-ircd`, mode `0600`:

```toml
[server]
name = "chat.example.com"

[[listen]]
bind = "127.0.0.1:7668"
websocket = true
tls = true
cert = "/etc/dsc-ircd/certs/cert.pem"
key = "/etc/dsc-ircd/certs/key.pem"

[history]
enabled = true
path = "/var/lib/dsc-ircd/data/history.sqlite3"
max_per_channel = 1000

[event_log]
enabled = true
path = "/var/lib/dsc-ircd/data/events.ndjson"

[org]
enabled = true
path = "/var/lib/dsc-ircd/data/org.sqlite3"
session_secret_file = "/etc/dsc-ircd/session.key"   # optional

[security]
production = true

[websocket]
allowed_origins = ["https://chat.example.com"]
require_irc_subprotocol = true

[limits]
max_clients = 256
max_clients_per_ip = 256
max_members_per_channel = 512

[[accounts]]
name = "alice"
password = "GENERATED"
```

- `allowed_origins` is the exact origin in the address bar: scheme, host, and port if it is not 443, with no trailing slash.
- Behind the gateway or a proxy every connection comes from one address, so set `max_clients_per_ip` to at least the number of accounts. Keep `max_clients` and `max_members_per_channel` above that too.
- Account names allow only ASCII letters, digits, `_`, and `-`, up to 30 characters. Suggest `first-last` when given an email address.
- Leave `[server] password` unset. The web client cannot send it. Leave `[oper]` off unless asked.
- Keep `allow_missing_origin` at its default `true` when scheduled send is on.
- Give data files their own directory. dsc-ircd sets that directory to `0700`.

Generate the account blocks with a script so passwords never reach the terminal, for example with Python 3. Prefer hashing each password with `ircd hash-password` before it is written; the example below still writes a generated plaintext password, which the daemon accepts as a legacy value:

```bash
python3 - /etc/dsc-ircd/config.toml alice bob <<'PY'
import os, secrets, sys
fd = os.open(sys.argv[1], os.O_WRONLY | os.O_APPEND)
with os.fdopen(fd, "a") as f:
    for name in sys.argv[2:]:
        f.write(f'\n[[accounts]]\nname = "{name}"\npassword = "{secrets.token_urlsafe(18)}"\n')
PY
```

For ordinary IRC clients, add a second `[[listen]]` on `0.0.0.0:6697` with `tls = true` and a publicly trusted certificate. Copy the certificate and key into `/etc/dsc-ircd/certs/` as `dsc-ircd` with mode `0600`, and add a renewal hook that copies them again and restarts dsc-ircd. Those clients must use SASL PLAIN and a nick equal to the account name.

## 6. Configure the sidecar

`/etc/toight/sidecar.toml`, owned by `dsc-ircd`, mode `0600`. Include only the optional parts the user chose.

```toml
# Required
bind = "127.0.0.1:7680"
event_log = "/var/lib/dsc-ircd/data/events.ndjson"
db = "/var/lib/toight-sidecar/history.sqlite3"
accounts_file = "/etc/dsc-ircd/config.toml"

# Stay signed in
session_secret_file = "/etc/dsc-ircd/session.key"
persist_sessions = true

# Scheduled send (needs session_secret_file)
irc_upstream = "wss://127.0.0.1:7668/"
irc_ca_file = "/etc/dsc-ircd/certs/cert.pem"
irc_tls_name = "localhost"

# Tuning
max_upload_bytes = 20971520
broadcast_confirm_threshold = 20    # ask before @channel in channels this big; 0 = never
# cors_origin = "https://chat.example.com"   # split layout only

[link_previews]
enabled = true

[[groups]]
handle = "oncall"
members = ["alice", "bob"]
description = "People on call"

[push]
vapid_key_file = "/var/lib/toight-sidecar/vapid.pem"
subject = "mailto:admin@example.com"
push_preview = false
```

- The sidecar must run on the same host and as the same user as dsc-ircd. Keep `bind` on loopback.
- Push needs outbound HTTPS to the browser vendors' push services. Use the user's real contact address. The key file is created on first start; back it up.
- Define groups in `[[groups]]`. `group_admins` only grants access to the HTTP API for groups.
- Each scheduled delivery briefly replaces the author's connection. The web client reconnects.

Every key: https://github.com/decisionsciencecorp/ircd-org/blob/main/docs/dev/configuration.md

### Services

`/etc/systemd/system/dsc-ircd.service`:

```ini
[Unit]
Description=dsc-ircd
After=network.target

[Service]
User=dsc-ircd
Group=dsc-ircd
ExecStart=/usr/local/bin/ircd --config /etc/dsc-ircd/config.toml
Restart=on-failure
UMask=0077
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true
ProtectSystem=strict
ReadWritePaths=/var/lib/dsc-ircd

[Install]
WantedBy=multi-user.target
```

`/etc/systemd/system/toight-sidecar.service` is the same with these changes:

```ini
Description=Toight sidecar
After=network.target dsc-ircd.service
Wants=dsc-ircd.service
# under [Service]
ExecStart=/usr/local/bin/toight-sidecar --config /etc/toight/sidecar.toml
RestartSec=2
ReadWritePaths=/var/lib/toight-sidecar
```

```bash
systemctl daemon-reload
systemctl enable --now dsc-ircd toight-sidecar
curl -s http://127.0.0.1:7680/health    # {"ok":true}
```

## 7. Serve the web client

### Monolith (default)

One public origin serves pages, `/irc`, and `/api`.

```bash
useradd --system --user-group --no-create-home --shell /usr/sbin/nologin toight
install -d -m 0755 /srv/toight/gateway
cp -r toight/web/public /srv/toight/public
install -m 0644 toight/web/gateway/gateway.py /srv/toight/gateway/
chmod -R a+rX /srv/toight
```

`/etc/systemd/system/toight-gateway.service`:

```ini
[Unit]
Description=Toight gateway
After=network.target

[Service]
User=toight
ExecStart=/usr/bin/python3 /srv/toight/gateway/gateway.py \
  --listen 127.0.0.1:8080 \
  --public /srv/toight/public \
  --irc-upstream wss://127.0.0.1:7668/ \
  --irc-ca /etc/toight/ircd-cert.pem --irc-tls-name localhost \
  --api-upstream http://127.0.0.1:7680 \
  --workspace "Example" --default-channel "#general" \
  --allowed-origin https://chat.example.com \
  --quiet
Restart=on-failure
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true
ProtectSystem=strict

[Install]
WantedBy=multi-user.target
```

Repeat `--default-channel` for more channels. Add `--max-body BYTES` (default 26214400) for larger uploads. For other client settings, pass `--client-config FILE` with a JSON object. Start it with `systemctl daemon-reload && systemctl enable --now toight-gateway`.

Put TLS in front. With Caddy, which obtains the certificate itself:

```text
chat.example.com {
    reverse_proxy 127.0.0.1:8080
}
```

With nginx, get a certificate first (for example with certbot). `map` belongs in the `http` context:

```nginx
map $http_upgrade $connection_upgrade { default upgrade; '' close; }

server {
    listen 443 ssl;
    server_name chat.example.com;
    ssl_certificate     /etc/letsencrypt/live/chat.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/chat.example.com/privkey.pem;
    add_header Strict-Transport-Security "max-age=31536000" always;
    client_max_body_size 25m;

    location /irc {
        proxy_pass http://127.0.0.1:8080;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection $connection_upgrade;
        proxy_set_header Host $http_host;
        proxy_set_header X-Forwarded-Proto https;
        proxy_read_timeout 1h;
        proxy_send_timeout 1h;
        proxy_buffering off;
    }
    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_http_version 1.1;
        proxy_set_header Host $http_host;
        proxy_set_header X-Forwarded-Proto https;
    }
}
```

Any other proxy works if it forwards WebSocket upgrades, keeps `Origin`, `Host`, and `Sec-WebSocket-Protocol` unchanged, holds `/irc` open for an hour, waits more than 40 seconds on `/api`, and accepts bodies as large as the upload limit. Do not add a second Content-Security-Policy. Only ports 80 and 443 need to be open.

### Split

Use this when the pages live on a separate static host, such as `chat.example.com`, and the backends on `irc.example.com`. The client must sit at the root of its host.

1. Copy `web/public/` to the static host and add `config.json` beside `index.html`, served without long caching:

   ```json
   {
     "workspace": "Example",
     "ircUrl": "wss://irc.example.com/irc",
     "apiUrl": "https://irc.example.com/api",
     "defaultChannels": ["#general"],
     "allowInsecure": false,
     "apiEnabled": true,
     "sendLimit": 24
   }
   ```

2. On the backend host, keep dsc-ircd on loopback and publish `/irc` and `/api` through the gateway and a TLS proxy exactly as in the monolith, with the proxy's host name set to `irc.example.com` and `--allowed-origin https://chat.example.com`. This keeps both backends on port 443.
3. Set dsc-ircd `allowed_origins` and the sidecar's `cors_origin` to `https://chat.example.com`. The sidecar accepts one origin. Do not add CORS headers in the proxy.
4. If the static host sends a Content-Security-Policy, allow `blob:` in `img-src` and `wss://irc.example.com https://irc.example.com` in `connect-src`.

## 8. Android app (optional)

Most people can install the web app from their browser menu. Build the native app only if asked. It needs `[push]`, a publicly trusted certificate, and Android 8.0 or later. Tell the user that file downloads do not work inside it.

On a machine with JDK 17 or later and Android SDK platform 36:

```bash
cd toight/android
./gradlew :app:assembleDebug                      # Google push by default, UnifiedPush optional
./gradlew :app:assembleDebug -Ptoight.fcm=false   # or: no Google code, UnifiedPush only
adb install app/build/outputs/apk/debug/app-debug.apk
```

No Firebase project is needed. Add `-Ptoight.applicationId=com.example.chat` for a custom package name. For wide distribution, set up release signing with a keystore the user keeps.

Give each user a `toight.properties` file containing `origin=https://chat.example.com`. They pick it on the app's setup screen. UnifiedPush users also need a distributor app such as ntfy, and a self-hosted ntfy server needs a public HTTPS address.

## 9. Plain IRC server only

Build dsc-ircd alone. Leave out the sidecar, `[event_log]`, and `[org]`.

```toml
[server]
name = "irc.example.com"
motd = "Welcome"

[[listen]]
bind = "0.0.0.0:6697"
tls = true
cert = "/etc/dsc-ircd/certs/cert.pem"
key = "/etc/dsc-ircd/certs/key.pem"

[security]
production = true

[history]
enabled = true
path = "/var/lib/dsc-ircd/data/history.sqlite3"

[limits]
max_clients = 256
max_clients_per_ip = 8

[oper]
enabled = true
name = "admin"
password = "GENERATED"
```

- This config lets anyone connect. For a private group, add `[server] password`, or use the `org-chat` branch with `[org]` and `[[accounts]]` to require sign-in.
- There is no NickServ or ChanServ and no server linking, so Atheme and Anope cannot be attached. Say so if the user expects registered nicknames.
- For a browser client, add a WSS listener and list its origin in `[websocket] allowed_origins`.
- Use the service user and unit from sections 5 and 6, and a trusted certificate with a renewal hook.
- Check with `cargo run -p ircc -- --tls --host irc.example.com --port 6697 --nick check --join '#check' --quit`. `ircc` cannot send a password and ignores certificate errors, so test private servers with a real client and check the certificate with `openssl s_client -connect irc.example.com:6697 -verify_return_error </dev/null`.

Reference: https://github.com/decisionsciencecorp/ircd/blob/org-chat/docs/configuration.md and https://github.com/decisionsciencecorp/ircd/blob/org-chat/docs/security.md

## 10. Verify and hand over

Save this as `toight_check.py` (Python 3.11 or later) and run it on the server:

```bash
python3 toight_check.py https://chat.example.com /etc/dsc-ircd/config.toml alice
```

It signs in as that account, which disconnects the account if it is online. For a local trial, prefix `CHECK_CA=certs/cert.pem`.

```python
#!/usr/bin/env python3
"""Check a Toight install. Usage: toight_check.py PAGE_URL ACCOUNTS_TOML [ACCOUNT]"""
import base64, json, os, socket, ssl, struct, sys, tomllib, urllib.error, urllib.parse, urllib.request

page = sys.argv[1].rstrip("/")
accounts = tomllib.load(open(sys.argv[2], "rb"))["accounts"]
acct = next(a for a in accounts if len(sys.argv) < 4 or a["name"] == sys.argv[3])
ctx = ssl.create_default_context(cafile=os.environ.get("CHECK_CA"))
u = urllib.parse.urlsplit(page)
origin = f"{u.scheme}://{u.netloc}"

def http(method, url, body=None, token=None):
    h = {"Origin": origin, "Content-Type": "application/json"}
    if token: h["Authorization"] = "Bearer " + token
    data = json.dumps(body).encode() if body is not None else None
    try:
        with urllib.request.urlopen(urllib.request.Request(url, data, h, method=method), context=ctx, timeout=20) as r:
            raw = r.read()
            return r.status, (json.loads(raw) if raw else {}), r.headers
    except urllib.error.HTTPError as e:
        return e.code, {}, e.headers

def need(ok, what):
    print(("ok    " if ok else "FAIL  ") + what)
    if not ok: sys.exit(1)

st, cfg, _ = http("GET", page + "/config.json")
need(st == 200 and cfg.get("apiEnabled") is True and not cfg.get("allowInsecure"), "config.json enables the sidecar over TLS")
api = urllib.parse.urljoin(page + "/", cfg.get("apiUrl", "/api")).rstrip("/")
ws = urllib.parse.urlsplit(urllib.parse.urljoin(page + "/", cfg.get("ircUrl", "/irc")))
need(ws.scheme in ("https", "wss"), "IRC WebSocket uses wss")
need(http("GET", api + "/health")[0] == 200, "sidecar health through " + api)

st, s, hdr = http("POST", api + "/v1/session", {"account": acct["name"], "password": acct["password"]})
need(st == 200, f"sidecar sign-in as {acct['name']}")
tok = s["token"]
if urllib.parse.urlsplit(api).netloc != u.netloc:
    need(hdr.get("Access-Control-Allow-Origin") == origin, "CORS allows " + origin)
print("info  session tickets:", "on" if "irc_ticket" in s else "off")
print("info  scheduled send: ", "on" if http("GET", api + "/v1/scheduled", token=tok)[0] == 200 else "off")
print("info  push:           ", "on" if http("GET", api + "/v1/push/vapid-public-key", token=tok)[0] == 200 else "off")
print("info  link previews:  ", "on" if http("GET", api + "/v1/preferences/link-previews", token=tok)[1].get("available") else "off")

sock = ctx.wrap_socket(socket.create_connection((ws.hostname, ws.port or 443), 20), server_hostname=ws.hostname)
f = sock.makefile("rb")
key = base64.b64encode(os.urandom(16)).decode()
sock.sendall((f"GET {ws.path or '/'} HTTP/1.1\r\nHost: {ws.netloc}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
              f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: irc\r\nOrigin: {origin}\r\n\r\n").encode())
status = f.readline().decode().strip()
need(" 101" in status, "WebSocket upgrade from " + origin + " (" + status + ")")
while f.readline() not in (b"\r\n", b""): pass

def send(line):
    b, m = line.encode(), os.urandom(4)
    n = bytes([0x80 | len(b)]) if len(b) < 126 else bytes([0xFE]) + struct.pack(">H", len(b))
    sock.sendall(b"\x81" + n + m + bytes(c ^ m[i % 4] for i, c in enumerate(b)))

def lines():
    while True:
        head = f.read(2)
        if len(head) < 2 or head[0] & 15 == 8: need(False, "IRC connection closed early")
        n = head[1] & 127
        if n == 126: n = struct.unpack(">H", f.read(2))[0]
        elif n == 127: n = struct.unpack(">Q", f.read(8))[0]
        yield from f.read(n).decode(errors="replace").splitlines()

stream = lines()
def wait(*codes):
    for line in stream:
        p = line.split()
        if p and p[0].startswith("@"): p = p[1:]
        if p and p[0].startswith(":"): p = p[1:]
        if p and p[0] == "PING": send("PONG " + " ".join(p[1:]))
        if p and p[0] in codes: return line
        if p and p[0] in ("ERROR", "904", "432", "433"): need(False, line)

send("CAP LS 302"); send("CAP REQ :sasl")
while " LS " in (r := wait("CAP")): pass
need(" ACK " in r, "SASL offered")
send("AUTHENTICATE PLAIN"); wait("AUTHENTICATE")
secret = s.get("irc_ticket") or acct["password"]
send("AUTHENTICATE " + base64.b64encode(f"\0{acct['name']}\0{secret}".encode()).decode())
wait("903"); need(True, "IRC sign-in with " + ("a session ticket" if "irc_ticket" in s else "the password"))
send("CAP END"); send(f"NICK {acct['name']}"); send(f"USER {acct['name']} 0 * :{acct['name']}")
wait("001"); need(True, "IRC registration")
send("QUIT")
http("DELETE", api + "/v1/session", token=tok)
```

Confirm that each `info` line matches the plan. Then check in a browser, or ask the user to:

1. The person who should own the shared channels signs in first. Whoever creates a channel becomes its operator.
2. A second account signs in from another browser. Messages, a direct message, search, and a file upload work.
3. Reloading keeps the session, if that was chosen.

| Symptom | Likely cause |
|---------|--------------|
| WebSocket refused | `allowed_origins` differs from the page origin, or the proxy drops upgrade headers. |
| dsc-ircd will not start | A key or data file is readable by others, an account name is invalid, or a plaintext listener exists with `production = true`. Read `journalctl -u dsc-ircd`. |
| Sidecar will not start | Read `journalctl -u toight-sidecar`. Usually permissions or a key under the wrong table. |
| No search, files, or DM history | `apiEnabled` is not `true` in `/config.json`. |
| Nothing new in search | `event_log` does not match dsc-ircd's `[event_log] path`. |
| Reload returns to sign-in | The two `session_secret_file` settings differ. |
| Uploads fail | One of the three size limits is too low. |

More: https://github.com/decisionsciencecorp/ircd-org/blob/main/docs/dev/troubleshooting.md

### Backups

Set up a scheduled, encrypted backup of `/etc/dsc-ircd`, `/etc/toight`, `/var/lib/dsc-ircd`, and `/var/lib/toight-sidecar`. The simplest consistent method is to stop the sidecar and dsc-ircd, copy, and start them again. For a live copy of the sidecar database use `sqlite3 DB ".backup DEST"`. Nothing is pruned automatically, so add a disk space alert.

### Handoff

Give the user a short note, without secrets, covering:

- The address, the chosen features, and the installed commits.
- Where the configs, data, and backups are, and how to hand each person their password privately.
- How to add or remove someone: edit `[[accounts]]`, then `systemctl restart dsc-ircd toight-sidecar`. With `persist_sessions`, also revoke a removed person's sessions: stop the sidecar, run `sqlite3 /var/lib/toight-sidecar/history.sqlite3 "DELETE FROM sessions WHERE account = 'NAME' COLLATE NOCASE"`, and start it.
- How to upgrade: back up, rebuild, replace the binaries and web files, and restart. Database upgrades cannot be undone.
- The user guide: https://github.com/decisionsciencecorp/ircd-org/blob/main/docs/user/README.md
- Operations: https://github.com/decisionsciencecorp/ircd-org/blob/main/docs/dev/operations.md
- The code is AGPL-3.0-only. If they modify it and offer it over a network, they must offer users the source.

## 11. Changing the code

- Toight: follow https://github.com/decisionsciencecorp/ircd-org/blob/main/CONTRIBUTING.md. Run `cargo test` in `sidecar/`, and `npm test` and `python3 -m unittest discover -s tests -p 'test_*.py'` in `web/`. Keep the web client free of dependencies and build steps.
- dsc-ircd: follow https://github.com/decisionsciencecorp/ircd/blob/org-chat/docs/TESTING.md. Features beyond IRC belong in a sidecar that reads the event log. dsc-ircd has no plugin API.
- When a setting changes, update this file in both repositories.
