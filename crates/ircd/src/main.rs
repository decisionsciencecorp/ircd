//! dsc-ircd binary — CLI + listener spawn.

use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{bail, Context, Result};
use ircd::admission;
use ircd::config::{self, Config};
use ircd::event_log::EventLog;
use ircd::history::HistoryStore;
use ircd::org::OrgStore;
use ircd::session;
use ircd::state::Shared;
use ircd::tls;
use ircd::ws;
use ircd::VERSION;
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use tracing::{error, info, warn};

struct CliOverlay {
    config_path: Option<PathBuf>,
    bind: Option<String>,
    tls_bind: Option<String>,
    ws_bind: Option<String>,
    wss_bind: Option<String>,
    tls_cert: Option<PathBuf>,
    tls_key: Option<PathBuf>,
}

fn print_help() {
    println!(
        "\
dsc-ircd {VERSION}

Usage:
  ircd [--config FILE] [--bind HOST:PORT] [--tls-bind HOST:PORT]
       [--ws-bind HOST:PORT] [--wss-bind HOST:PORT]
       [--tls-cert FILE --tls-key FILE]
  ircd gen-cert [--out DIR] [--cn NAME]
  ircd hash-password < password-file

hash-password reads one password from stdin (prompting with echo off on a
terminal) and prints only its Argon2id PHC hash, for [[accounts]] password.

CLI listen flags override config file listens when present.
See config.example.toml and docs/."
    );
}

fn run_gen_cert(argv: &[String]) -> Result<()> {
    let mut out = PathBuf::from("./certs");
    let mut cn = "ircd.dsc.local".to_string();
    let mut i = 0;
    while i < argv.len() {
        match argv[i].as_str() {
            "--out" => {
                i += 1;
                out = PathBuf::from(argv.get(i).context("--out needs value")?);
            }
            "--cn" => {
                i += 1;
                cn = argv.get(i).context("--cn needs value")?.clone();
            }
            "-h" | "--help" => {
                print_help();
                std::process::exit(0);
            }
            other => bail!("unknown gen-cert arg {other}"),
        }
        i += 1;
    }
    let (cert, key) = tls::gen_self_signed(&out, &cn)?;
    println!("wrote {}", cert.display());
    println!("wrote {}", key.display());
    Ok(())
}

/// `ircd hash-password`: password from stdin only (never argv), PHC string to
/// stdout, nothing else on stdout.
fn run_hash_password(argv: &[String]) -> Result<()> {
    use std::io::IsTerminal;
    match argv.first().map(String::as_str) {
        None => {}
        Some("-h" | "--help") => {
            print_help();
            return Ok(());
        }
        Some(_) => bail!(
            "hash-password takes no arguments; give the password on stdin, \
             never on the command line"
        ),
    }
    let password = if std::io::stdin().is_terminal() {
        let first = prompt_hidden("Password: ")?;
        let again = prompt_hidden("Again: ")?;
        if first != again {
            bail!("passwords did not match");
        }
        first
    } else {
        read_stdin_line()?
    };
    if password.is_empty() {
        bail!("empty password");
    }
    if password.contains('\0') {
        bail!("password contains a NUL byte, which SASL PLAIN cannot carry");
    }
    let hash = ircd::password::hash_password(password.as_bytes())?;
    println!("{hash}");
    Ok(())
}

/// One line from stdin without its trailing `\n` / `\r\n`.
fn read_stdin_line() -> Result<String> {
    use std::io::BufRead;
    let mut line = String::new();
    std::io::stdin()
        .lock()
        .read_line(&mut line)
        .context("read password from stdin")?;
    if line.ends_with('\n') {
        line.pop();
        if line.ends_with('\r') {
            line.pop();
        }
    }
    Ok(line)
}

/// Prompt on stderr and read a line from the terminal with echo off.
fn prompt_hidden(prompt: &str) -> Result<String> {
    use std::io::Write;
    eprint!("{prompt}");
    std::io::stderr().flush().ok();
    let line = {
        let _guard = EchoOff::new(libc::STDIN_FILENO);
        read_stdin_line()
    };
    eprintln!();
    line
}

/// Turns terminal echo off for `fd` until dropped (no-op if not a terminal).
struct EchoOff {
    fd: libc::c_int,
    saved: Option<libc::termios>,
}

impl EchoOff {
    fn new(fd: libc::c_int) -> Self {
        // SAFETY: termios is plain data; tcgetattr/tcsetattr only read or
        // write the struct we pass, and failures are checked.
        unsafe {
            let mut t: libc::termios = std::mem::zeroed();
            if libc::tcgetattr(fd, &mut t) != 0 {
                return Self { fd, saved: None };
            }
            let saved = t;
            t.c_lflag &= !libc::ECHO;
            if libc::tcsetattr(fd, libc::TCSANOW, &t) != 0 {
                return Self { fd, saved: None };
            }
            Self {
                fd,
                saved: Some(saved),
            }
        }
    }
}

impl Drop for EchoOff {
    fn drop(&mut self) {
        if let Some(saved) = &self.saved {
            // SAFETY: restores the attributes read in `new`.
            unsafe {
                libc::tcsetattr(self.fd, libc::TCSANOW, saved);
            }
        }
    }
}

fn parse_cli(argv: &[String]) -> Result<CliOverlay> {
    let mut c = CliOverlay {
        config_path: None,
        bind: None,
        tls_bind: None,
        ws_bind: None,
        wss_bind: None,
        tls_cert: None,
        tls_key: None,
    };
    let mut i = 0;
    while i < argv.len() {
        match argv[i].as_str() {
            "--config" => {
                i += 1;
                c.config_path = Some(PathBuf::from(argv.get(i).context("--config needs value")?));
            }
            "--bind" => {
                i += 1;
                c.bind = Some(argv.get(i).context("--bind needs value")?.clone());
            }
            "--tls-bind" => {
                i += 1;
                c.tls_bind = Some(argv.get(i).context("--tls-bind needs value")?.clone());
            }
            "--ws-bind" => {
                i += 1;
                c.ws_bind = Some(argv.get(i).context("--ws-bind needs value")?.clone());
            }
            "--wss-bind" => {
                i += 1;
                c.wss_bind = Some(argv.get(i).context("--wss-bind needs value")?.clone());
            }
            "--tls-cert" => {
                i += 1;
                c.tls_cert = Some(PathBuf::from(
                    argv.get(i).context("--tls-cert needs value")?,
                ));
            }
            "--tls-key" => {
                i += 1;
                c.tls_key = Some(PathBuf::from(argv.get(i).context("--tls-key needs value")?));
            }
            "-h" | "--help" => {
                print_help();
                std::process::exit(0);
            }
            other => bail!("unknown arg {other}"),
        }
        i += 1;
    }
    Ok(c)
}

fn merge_config(mut cfg: Config, cli: &CliOverlay) -> Result<Config> {
    let mut listens = Vec::new();
    if let Some(bind) = &cli.bind {
        listens.push(config::ListenSection {
            bind: bind.clone(),
            tls: false,
            websocket: false,
            cert: None,
            key: None,
        });
    }
    if let Some(bind) = &cli.tls_bind {
        listens.push(config::ListenSection {
            bind: bind.clone(),
            tls: true,
            websocket: false,
            cert: cli.tls_cert.clone(),
            key: cli.tls_key.clone(),
        });
    }
    if let Some(bind) = &cli.ws_bind {
        listens.push(config::ListenSection {
            bind: bind.clone(),
            tls: false,
            websocket: true,
            cert: None,
            key: None,
        });
    }
    if let Some(bind) = &cli.wss_bind {
        listens.push(config::ListenSection {
            bind: bind.clone(),
            tls: true,
            websocket: true,
            cert: cli.tls_cert.clone(),
            key: cli.tls_key.clone(),
        });
    }
    if !listens.is_empty() {
        cfg.listen = listens;
    } else if cfg.listen.is_empty() {
        cfg.listen = Config::default().listen;
    }
    cfg.validate()?;
    Ok(cfg)
}

#[tokio::main]
async fn main() -> Result<()> {
    // Before logging is set up: stdout must carry only the hash.
    {
        let argv: Vec<String> = std::env::args().skip(1).collect();
        if argv.first().map(String::as_str) == Some("hash-password") {
            return run_hash_password(&argv[1..]);
        }
    }

    let _ = rustls::crypto::ring::default_provider().install_default();

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "ircd=info".into()),
        )
        .init();

    let argv: Vec<String> = std::env::args().skip(1).collect();
    if argv.first().map(|s| s.as_str()) == Some("gen-cert") {
        return run_gen_cert(&argv[1..]);
    }

    let cli = parse_cli(&argv)?;
    let base = if let Some(path) = &cli.config_path {
        Config::load_file(path)?
    } else {
        Config::default()
    };
    let cfg = Arc::new(merge_config(base, &cli)?);

    let history = if cfg.history.enabled {
        match HistoryStore::open_with_retention(
            &cfg.history.path,
            cfg.history.max_per_channel,
            cfg.history.max_total_rows,
        ) {
            Ok(h) => {
                info!("history sqlite {}", cfg.history.path.display());
                Some(Arc::new(h))
            }
            Err(e) => {
                warn!("history disabled; open failed: {e:#}");
                None
            }
        }
    } else {
        None
    };

    // Stricter than history: an operator who enabled the log gets one or no server.
    let event_log = if cfg.event_log.enabled {
        match EventLog::open(&cfg.event_log.path) {
            Ok(log) => {
                info!("event log ndjson {}", cfg.event_log.path.display());
                Some(Arc::new(log))
            }
            Err(e) => {
                error!("event log enabled but cannot be opened; refusing to start: {e:#}");
                return Err(e.context("event_log open"));
            }
        }
    } else {
        None
    };

    // Org mode keeps channels on disk; like the event log, an operator who
    // turned it on gets persistent channels or no server.
    let org = if cfg.org.enabled {
        match OrgStore::open(&cfg.org.path) {
            Ok(store) => Some(Arc::new(store)),
            Err(e) => {
                error!("org mode enabled but store cannot be opened; refusing to start: {e:#}");
                return Err(e.context("org store open"));
            }
        }
    } else {
        None
    };

    let mut state = Shared::new(Arc::clone(&cfg), history);
    state.set_event_log(event_log);
    if org.is_some() {
        let loaded = state.set_org_store(org).context("org store load")?;
        info!(
            "org mode: {loaded} persistent channels from {}",
            cfg.org.path.display()
        );
    }
    let shared = Arc::new(Mutex::new(state));
    let handshake_sem = admission::handshake_semaphore(&cfg);
    let mut joins = tokio::task::JoinSet::new();

    info!(
        "dsc-ircd {VERSION} starting name={} listens={}",
        cfg.server.name,
        cfg.listen.len()
    );

    for listen in &cfg.listen {
        let addr = listen.bind.clone();
        let shared = Arc::clone(&shared);
        let listener = TcpListener::bind(&addr)
            .await
            .with_context(|| format!("bind {addr}"))?;
        match (listen.websocket, listen.tls) {
            (false, false) => {
                info!("plaintext IRC on {addr}");
                let handshake_sem = Arc::clone(&handshake_sem);
                joins.spawn(async move { accept_plaintext(listener, shared, handshake_sem).await });
            }
            (false, true) => {
                let cert = listen.cert.clone().context("tls cert")?;
                let key = listen.key.clone().context("tls key")?;
                let acceptor = tls::load_acceptor(&cert, &key)?;
                info!("TLS IRC on {addr} (cert {})", cert.display());
                let handshake_sem = Arc::clone(&handshake_sem);
                joins.spawn(
                    async move { accept_tls(listener, acceptor, shared, handshake_sem).await },
                );
            }
            (true, false) => {
                info!("WebSocket IRC on {addr}");
                joins.spawn(async move { ws::accept_plain_ws(listener, shared).await });
            }
            (true, true) => {
                let cert = listen.cert.clone().context("tls cert")?;
                let key = listen.key.clone().context("tls key")?;
                let acceptor = tls::load_acceptor(&cert, &key)?;
                info!("WSS IRC on {addr} (cert {})", cert.display());
                joins.spawn(async move { ws::accept_tls_ws(listener, acceptor, shared).await });
            }
        }
    }

    if joins.is_empty() {
        bail!("no listen blocks configured");
    }

    while let Some(res) = joins.join_next().await {
        res.context("listener task join")??;
    }
    Ok(())
}

async fn accept_plaintext(
    listener: TcpListener,
    shared: Arc<Mutex<Shared>>,
    handshake_sem: Arc<tokio::sync::Semaphore>,
) -> Result<()> {
    loop {
        let (socket, peer) = listener.accept().await?;
        let Ok(permit) = handshake_sem.clone().try_acquire_owned() else {
            warn!(%peer, "handshake capacity full; dropping plaintext connect");
            continue;
        };
        let shared = Arc::clone(&shared);
        if let Err(reason) = admission::admit_early(&shared, peer).await {
            warn!(%peer, %reason, "plaintext pre-admit rejected");
            drop(permit);
            continue;
        }
        tokio::spawn(async move {
            let _permit = permit;
            let (reader, writer) = socket.into_split();
            if let Err(e) = session::handle_client(reader, writer, peer, shared, false, true).await
            {
                warn!(%peer, error = %e, "plaintext client session ended");
            }
        });
    }
}

async fn accept_tls(
    listener: TcpListener,
    acceptor: tokio_rustls::TlsAcceptor,
    shared: Arc<Mutex<Shared>>,
    handshake_sem: Arc<tokio::sync::Semaphore>,
) -> Result<()> {
    loop {
        let (socket, peer) = listener.accept().await?;
        let Ok(permit) = handshake_sem.clone().try_acquire_owned() else {
            warn!(%peer, "handshake capacity full; dropping TLS connect");
            continue;
        };
        let shared = Arc::clone(&shared);
        let acceptor = acceptor.clone();
        // Admit *before* costly handshake (H-09).
        if let Err(reason) = admission::admit_early(&shared, peer).await {
            warn!(%peer, %reason, "tls pre-admit rejected");
            drop(permit);
            continue;
        }
        let hs_timeout = {
            let g = shared.lock().await;
            admission::handshake_timeout(&g.config())
        };
        tokio::spawn(async move {
            let _permit = permit;
            match tokio::time::timeout(hs_timeout, acceptor.accept(socket)).await {
                Ok(Ok(tls_stream)) => {
                    let (reader, writer) = tokio::io::split(tls_stream);
                    if let Err(e) =
                        session::handle_client(reader, writer, peer, shared, true, true).await
                    {
                        warn!(%peer, error = %e, "tls client session ended");
                    }
                }
                Ok(Err(e)) => {
                    shared.lock().await.release(peer);
                    warn!(%peer, error = %e, "tls handshake failed");
                }
                Err(_) => {
                    shared.lock().await.release(peer);
                    warn!(%peer, "tls handshake timed out");
                }
            }
        });
    }
}
