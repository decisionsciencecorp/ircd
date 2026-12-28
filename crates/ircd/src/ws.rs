//! IRC-over-WebSocket bridge (text frames ↔ CRLF IRC lines).

use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::Result;
use futures_util::{SinkExt, StreamExt};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::Mutex;
use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
use tokio_tungstenite::tungstenite::http::{HeaderValue, StatusCode};
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::tungstenite::Message;
use tracing::warn;

use crate::admission;
use crate::session;
use crate::state::Shared;
use crate::ws_lines::normalize_ws_irc_lines;
use crate::ws_policy::{origin_allowed, subprotocol_acceptable};

/// Run IRC session over an already-accepted WebSocket (plain or after TLS).
pub async fn handle_websocket<S>(
    stream: S,
    peer: SocketAddr,
    shared: Arc<Mutex<Shared>>,
    secure: bool,
) -> Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let mut ws_cfg = WebSocketConfig::default();
    // Bound hostile browser frames (H-02). Classic IRC line budget is smaller; allow tagged headroom.
    ws_cfg.max_message_size = Some(64 * 1024);
    ws_cfg.max_frame_size = Some(64 * 1024);
    let cfg = shared.lock().await.config();
    let policy = cfg.websocket.clone();
    let org = cfg.org.enabled;
    #[allow(clippy::result_large_err)] // signature is fixed by tungstenite
    let check = move |req: &Request, mut resp: Response| -> Result<Response, ErrorResponse> {
        let h = req.headers();
        let origin = h.get("origin").and_then(|v| v.to_str().ok());
        let offered: Vec<String> = h
            .get_all("sec-websocket-protocol")
            .iter()
            .filter_map(|v| v.to_str().ok().map(str::to_string))
            .collect();
        match crate::ws_policy::handshake_decision(origin, &offered, &policy, org) {
            Ok(proto) => {
                if let Some(p) = proto {
                    resp.headers_mut()
                        .insert("sec-websocket-protocol", HeaderValue::from_static(p));
                }
                Ok(resp)
            }
            Err(reason) => {
                let mut err = ErrorResponse::new(Some(reason.to_string()));
                *err.status_mut() = StatusCode::FORBIDDEN;
                Err(err)
            }
        }
    };
    let timeout = admission::handshake_timeout(&cfg);
    let upgrade = tokio_tungstenite::accept_hdr_async_with_config(stream, check, Some(ws_cfg));
    let ws = match tokio::time::timeout(timeout, upgrade).await {
        Ok(Ok(ws)) => ws,
        Ok(Err(e)) => {
            shared.lock().await.release(peer);
            return Err(e.into());
        }
        Err(_) => {
            shared.lock().await.release(peer);
            anyhow::bail!("websocket handshake timed out");
        }
    };
    let (mut sink, mut ws_stream) = ws.split();
    let (client, server) = tokio::io::duplex(64 * 1024);
    let (duplex_r, mut duplex_w) = tokio::io::split(client);

    // WebSocket → duplex (normalize to CRLF lines)
    let inbound = tokio::spawn(async move {
        'pump: while let Some(item) = ws_stream.next().await {
            match item {
                Ok(Message::Text(text)) => {
                    if text.len() > 64 * 1024 {
                        break 'pump;
                    }
                    for line in normalize_ws_irc_lines(&text) {
                        if line.len() > 8192 {
                            break 'pump;
                        }
                        let mut out = line.to_string();
                        out.push_str("\r\n");
                        if duplex_w.write_all(out.as_bytes()).await.is_err() {
                            break 'pump;
                        }
                    }
                }
                Ok(Message::Binary(bin)) => {
                    if let Ok(text) = std::str::from_utf8(&bin) {
                        if text.len() > 64 * 1024 {
                            break 'pump;
                        }
                        for line in normalize_ws_irc_lines(text) {
                            if line.len() > 8192 {
                                break 'pump;
                            }
                            let mut out = line.to_string();
                            out.push_str("\r\n");
                            if duplex_w.write_all(out.as_bytes()).await.is_err() {
                                break 'pump;
                            }
                        }
                    }
                }
                Ok(Message::Close(_)) | Err(_) => break 'pump,
                // Ping/Pong: tungstenite may surface these; IRC clients usually idle on IRC PING.
                _ => {}
            }
        }
        // The outbound half keeps the duplex open; signal EOF explicitly.
        let _ = duplex_w.shutdown().await;
    });

    // duplex → WebSocket (one IRC line per text frame)
    let outbound = tokio::spawn(async move {
        let mut reader = BufReader::new(duplex_r);
        let mut line = String::new();
        loop {
            line.clear();
            match reader.read_line(&mut line).await {
                Ok(0) => break,
                Ok(_) => {
                    let text = line.trim_end_matches(['\r', '\n']).to_string();
                    if sink.send(Message::Text(text.into())).await.is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    });

    let (reader, writer) = tokio::io::split(server);
    let result = session::handle_client(reader, writer, peer, shared, secure, true).await;
    inbound.abort();
    outbound.abort();
    result
}

pub async fn accept_plain_ws(
    listener: tokio::net::TcpListener,
    shared: Arc<Mutex<Shared>>,
) -> Result<()> {
    loop {
        let (socket, peer) = listener.accept().await?;
        let shared = Arc::clone(&shared);
        // Admit before WS upgrade work (H-09/H-12).
        if let Err(reason) = admission::admit_early(&shared, peer).await {
            warn!(%peer, %reason, "ws pre-admit rejected");
            continue;
        }
        tokio::spawn(async move {
            let result = handle_websocket(socket, peer, Arc::clone(&shared), false).await;
            if let Err(e) = result {
                warn!(%peer, error = %e, "websocket client session ended");
            }
        });
    }
}

pub async fn accept_tls_ws(
    listener: tokio::net::TcpListener,
    acceptor: tokio_rustls::TlsAcceptor,
    shared: Arc<Mutex<Shared>>,
) -> Result<()> {
    loop {
        let (socket, peer) = listener.accept().await?;
        let shared = Arc::clone(&shared);
        let acceptor = acceptor.clone();
        if let Err(reason) = admission::admit_early(&shared, peer).await {
            warn!(%peer, %reason, "wss pre-admit rejected");
            continue;
        }
        tokio::spawn(async move {
            match acceptor.accept(socket).await {
                Ok(tls) => {
                    if let Err(e) = handle_websocket(tls, peer, Arc::clone(&shared), true).await {
                        warn!(%peer, error = %e, "wss client session ended");
                    }
                }
                Err(e) => {
                    shared.lock().await.release(peer);
                    warn!(%peer, error = %e, "wss handshake failed");
                }
            }
        });
    }
}

/// Evaluate Origin + subprotocol policy from config (unit-testable entry for acceptors).
pub fn evaluate_ws_handshake(
    origin: Option<&str>,
    offered_protocols: &[String],
    cfg: &crate::config::WebSocketSection,
) -> Result<(), &'static str> {
    if !origin_allowed(origin, &cfg.allowed_origins, cfg.allow_missing_origin) {
        return Err("origin not allowed");
    }
    if !subprotocol_acceptable(offered_protocols, cfg.require_irc_subprotocol) {
        return Err("irc subprotocol required");
    }
    Ok(())
}

#[cfg(test)]
mod eval_tests {
    use super::*;
    use crate::config::WebSocketSection;

    #[tokio::test]
    async fn closing_the_websocket_ends_the_session() {
        use tokio_tungstenite::tungstenite::client::IntoClientRequest;
        let shared = Arc::new(Mutex::new(Shared::new(
            Arc::new(crate::config::Config::default()),
            None,
        )));
        let (client, server) = tokio::io::duplex(64 * 1024);
        let peer: SocketAddr = "127.0.0.1:4000".parse().unwrap();
        let task = tokio::spawn(handle_websocket(server, peer, Arc::clone(&shared), false));
        let mut req = "ws://localhost/".into_client_request().unwrap();
        req.headers_mut()
            .insert("sec-websocket-protocol", HeaderValue::from_static("irc"));
        let (mut ws, resp) = tokio_tungstenite::client_async(req, client).await.unwrap();
        assert_eq!(resp.headers()["sec-websocket-protocol"], "irc");
        ws.send(Message::Text("NICK wsuser".into())).await.unwrap();
        ws.send(Message::Text("USER w 0 * :W".into()))
            .await
            .unwrap();
        ws.next().await.unwrap().unwrap();
        drop(ws);
        let _ = tokio::time::timeout(std::time::Duration::from_secs(5), task)
            .await
            .expect("session ends after the websocket closes");
    }

    #[test]
    fn evaluate_ws_handshake_respects_policy() {
        let cfg = WebSocketSection {
            allowed_origins: vec!["https://ok.test".into()],
            allow_missing_origin: true,
            require_irc_subprotocol: true,
        };
        assert!(evaluate_ws_handshake(None, &["irc".into()], &cfg).is_ok());
        assert!(evaluate_ws_handshake(Some("https://evil"), &["irc".into()], &cfg).is_err());
        assert!(evaluate_ws_handshake(None, &["chat".into()], &cfg).is_err());
    }
}
