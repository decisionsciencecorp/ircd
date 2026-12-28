//! WebSocket handshake policy (H-12) — origin allowlist + IRC subprotocol.

/// Decide whether an HTTP Origin is acceptable for IRC-over-WebSocket.
///
/// - `None` / empty: allowed only when `allow_missing_origin` (native clients).
/// - Otherwise must match an entry in `allowlist` (exact, case-sensitive for URLs).
pub fn origin_allowed(
    origin: Option<&str>,
    allowlist: &[String],
    allow_missing_origin: bool,
) -> bool {
    match origin.map(str::trim).filter(|s| !s.is_empty()) {
        None => allow_missing_origin,
        Some(o) => {
            if allowlist.is_empty() {
                // Empty allowlist = deny browser Origins (fail closed for web).
                false
            } else {
                allowlist.iter().any(|a| a == o)
            }
        }
    }
}

/// Pick the IRC WebSocket subprotocol from a client offer list.
/// Returns `Some("irc")` when the client offered `irc` (case-insensitive).
pub fn select_irc_subprotocol(offered: &[String]) -> Option<&'static str> {
    if offered
        .iter()
        .any(|p| p.split(',').any(|t| t.trim().eq_ignore_ascii_case("irc")))
    {
        Some("irc")
    } else {
        None
    }
}

/// When `require_irc_subprotocol`, the offer must include `irc`.
pub fn subprotocol_acceptable(offered: &[String], require_irc: bool) -> bool {
    if !require_irc {
        return true;
    }
    select_irc_subprotocol(offered).is_some()
}

/// Handshake decision for the live acceptor.
///
/// The policy is enforced in org mode or once an Origin allowlist is set;
/// otherwise existing clients keep working. Returns the subprotocol to echo.
pub fn handshake_decision(
    origin: Option<&str>,
    offered: &[String],
    cfg: &crate::config::WebSocketSection,
    org: bool,
) -> Result<Option<&'static str>, &'static str> {
    if org || !cfg.allowed_origins.is_empty() {
        if !origin_allowed(origin, &cfg.allowed_origins, cfg.allow_missing_origin) {
            return Err("origin not allowed");
        }
        if !subprotocol_acceptable(offered, cfg.require_irc_subprotocol) {
            return Err("irc subprotocol required");
        }
    }
    Ok(select_irc_subprotocol(offered))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handshake_decision_enforces_in_org_mode() {
        let mut cfg = crate::config::WebSocketSection::default();
        let irc = ["irc".to_string()];
        assert_eq!(
            handshake_decision(Some("https://x"), &irc, &cfg, false),
            Ok(Some("irc"))
        );
        assert_eq!(handshake_decision(None, &[], &cfg, false), Ok(None));
        assert!(handshake_decision(Some("https://x"), &irc, &cfg, true).is_err());
        assert!(handshake_decision(None, &[], &cfg, true).is_err());
        cfg.allowed_origins.push("https://x".into());
        assert_eq!(
            handshake_decision(Some("https://x"), &irc, &cfg, false),
            Ok(Some("irc"))
        );
    }

    #[test]
    fn missing_origin_policy() {
        assert!(origin_allowed(None, &[], true));
        assert!(!origin_allowed(None, &[], false));
        assert!(!origin_allowed(Some("https://evil.test"), &[], true));
    }

    #[test]
    fn allowlist_exact() {
        let list = vec!["https://app.example".into()];
        assert!(origin_allowed(Some("https://app.example"), &list, false));
        assert!(!origin_allowed(Some("https://other.example"), &list, false));
    }

    #[test]
    fn irc_subprotocol() {
        assert_eq!(
            select_irc_subprotocol(&["chat".into(), "irc".into()]),
            Some("irc")
        );
        assert!(subprotocol_acceptable(&["IRC".into()], true));
        assert!(!subprotocol_acceptable(&["chat".into()], true));
        assert!(subprotocol_acceptable(&[], false));
    }
}
