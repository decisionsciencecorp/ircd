//! `[[accounts]] password` checking (docs/configuration.md § Accounts).
//!
//! A stored value is one of two forms:
//!
//! - an Argon2id PHC string starting with `$argon2id$` (produced by
//!   `ircd hash-password`), verified with the RustCrypto `argon2` crate using
//!   the parameters written in the string; or
//! - anything else: a legacy plaintext password, compared in constant time.
//!
//! Session tickets (`dsc-t1.…`, [`crate::org::ticket_login`]) are a separate
//! path and are never treated as either form here. Nothing in this module logs
//! a password, a candidate, or a hash.

use std::sync::Arc;

use anyhow::{anyhow, bail, Result};
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};
use ring::rand::SecureRandom;

use crate::config::AccountSection;
use crate::org::SessionKey;

/// Prefix that marks a stored password as an Argon2id PHC hash.
pub const ARGON2ID_PREFIX: &str = "$argon2id$";

/// Salt length for new hashes (bytes, before base64).
const SALT_BYTES: usize = 16;

/// Whether `stored` is in the hashed form (otherwise it is legacy plaintext).
pub fn is_hashed(stored: &str) -> bool {
    stored.starts_with(ARGON2ID_PREFIX)
}

/// Hash `password` as Argon2id v19 with the crate's default (OWASP) cost
/// parameters and a fresh random salt; returns the PHC string.
pub fn hash_password(password: &[u8]) -> Result<String> {
    hash_with_params(password, Params::default())
}

fn hash_with_params(password: &[u8], params: Params) -> Result<String> {
    let mut salt = [0u8; SALT_BYTES];
    ring::rand::SystemRandom::new()
        .fill(&mut salt)
        .map_err(|_| anyhow!("system random number generator failed"))?;
    let salt = SaltString::encode_b64(&salt).map_err(|e| anyhow!("encode salt: {e}"))?;
    let hash = Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password(password, &salt)
        .map_err(|e| anyhow!("argon2id hash: {e}"))?;
    Ok(hash.to_string())
}

/// Startup check for one stored value: a `$argon2id$` value must parse as a
/// complete Argon2id PHC string with valid parameters. Plaintext values are
/// always accepted. The error never contains the value itself.
pub fn validate_stored(stored: &str) -> Result<()> {
    if !is_hashed(stored) {
        return Ok(());
    }
    let parsed = PasswordHash::new(stored).map_err(|e| anyhow!("not a valid PHC string ({e})"))?;
    if parsed.algorithm.as_str() != "argon2id" {
        bail!("algorithm is not argon2id");
    }
    if parsed.salt.is_none() || parsed.hash.is_none() {
        bail!("PHC string has no salt or no hash");
    }
    Params::try_from(&parsed).map_err(|e| anyhow!("bad argon2 parameters ({e})"))?;
    Ok(())
}

/// Does `candidate` match `stored`? Argon2id for hashed values (a malformed
/// hash never matches; it is not reinterpreted as plaintext), constant-time
/// byte comparison otherwise. Argon2 is deliberately slow: async callers
/// should use [`verify_password_async`].
pub fn verify_password(stored: &str, candidate: &str) -> bool {
    if is_hashed(stored) {
        let Ok(parsed) = PasswordHash::new(stored) else {
            return false;
        };
        if parsed.algorithm.as_str() != "argon2id" {
            return false;
        }
        // Algorithm, version, and cost parameters come from `parsed`.
        Argon2::default()
            .verify_password(candidate.as_bytes(), &parsed)
            .is_ok()
    } else {
        ct_eq(stored.as_bytes(), candidate.as_bytes())
    }
}

/// [`verify_password`] off the async worker threads when the stored value is
/// a hash (Argon2 costs tens of milliseconds and ~19 MiB by default).
pub async fn verify_password_async(stored: &str, candidate: &str) -> bool {
    if !is_hashed(stored) {
        return verify_password(stored, candidate);
    }
    let stored: Arc<str> = Arc::from(stored);
    let candidate: Arc<str> = Arc::from(candidate);
    tokio::task::spawn_blocking(move || verify_password(&stored, &candidate))
        .await
        .unwrap_or(false)
}

/// Constant-time equality for equal-length inputs (length itself is not
/// hidden, as with the sidecar's comparison).
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    // Keep the optimizer from short-circuiting the loop.
    std::hint::black_box(diff) == 0
}

/// SASL PLAIN check for `authcid` / `secret`.
///
/// 1. If `tickets` is set (org mode with a loaded `session_secret_file`) and
///    `secret` looks like a session ticket, try the ticket first.
/// 2. Otherwise, or if the ticket is refused, check `secret` as a password
///    against every account whose name matches `authcid` (ASCII
///    case-insensitive), hashed or legacy plaintext.
///
/// A ticket that fails still falls through to step 2, so a legacy plaintext
/// password that happens to start with `dsc-t1` keeps working.
pub async fn sasl_plain_login<'a>(
    accounts: &'a [AccountSection],
    tickets: Option<&SessionKey>,
    authcid: &str,
    secret: &str,
    now_unix: u64,
) -> Option<&'a AccountSection> {
    if let Some(key) = tickets {
        if secret.starts_with(crate::org::TICKET_PREFIX) {
            if let Some(acc) = crate::org::ticket_login(key, accounts, authcid, secret, now_unix) {
                return Some(acc);
            }
        }
    }
    for acc in accounts
        .iter()
        .filter(|a| a.name.eq_ignore_ascii_case(authcid))
    {
        if verify_password_async(&acc.password, secret).await {
            return Some(acc);
        }
    }
    None
}

#[cfg(test)]
pub(crate) fn hash_for_tests(password: &str) -> String {
    // Minimal cost so debug-build tests stay fast; same format and verifier.
    hash_with_params(password.as_bytes(), Params::new(256, 1, 1, None).unwrap()).unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn acct(name: &str, password: &str) -> AccountSection {
        AccountSection {
            name: name.into(),
            password: password.into(),
        }
    }

    #[test]
    fn hash_verifies_right_password_and_rejects_wrong() {
        let h = hash_for_tests("correct horse");
        assert!(h.starts_with(ARGON2ID_PREFIX), "PHC argon2id form");
        assert!(is_hashed(&h));
        validate_stored(&h).unwrap();
        assert!(verify_password(&h, "correct horse"));
        assert!(!verify_password(&h, "correct horsf"));
        assert!(!verify_password(&h, ""));
        // The hash itself is not a password.
        assert!(!verify_password(&h, &h));
        // Fresh salt each time.
        assert_ne!(h, hash_for_tests("correct horse"));
    }

    #[test]
    fn default_params_hash_round_trips() {
        let h = hash_password(b"pw-for-default-params").unwrap();
        assert!(h.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"), "{h}");
        assert!(verify_password(&h, "pw-for-default-params"));
        assert!(!verify_password(&h, "other"));
    }

    #[test]
    fn legacy_plaintext_still_compares() {
        assert!(!is_hashed("secret"));
        validate_stored("secret").unwrap();
        assert!(verify_password("secret", "secret"));
        assert!(!verify_password("secret", "secreT"));
        assert!(!verify_password("secret", "secret "));
        assert!(!verify_password("secret", ""));
        // Other PHC algorithms are not recognized: plaintext, as before.
        assert!(!is_hashed("$argon2i$v=19$m=256,t=1,p=1$c2FsdHNhbHQ$aGFzaA"));
        assert!(ct_eq(b"", b""));
        assert!(!ct_eq(b"a", b"ab"));
    }

    #[test]
    fn malformed_hash_is_refused_not_plaintext() {
        let bad = "$argon2id$not-a-real-hash";
        assert!(validate_stored(bad).is_err());
        assert!(!verify_password(bad, bad));
        assert!(!verify_password(bad, "not-a-real-hash"));
        let no_hash = "$argon2id$v=19$m=256,t=1,p=1$c2FsdHNhbHQ";
        assert!(validate_stored(no_hash).is_err());
        let err = validate_stored(bad).unwrap_err().to_string();
        assert!(!err.contains("not-a-real-hash"), "value not echoed: {err}");
    }

    #[tokio::test]
    async fn sasl_login_covers_both_stored_forms() {
        let accounts = [
            acct("alice", &hash_for_tests("alice-pass")),
            acct("bob", "bob-pass"),
        ];
        let now = 1_000;
        let ok = |a: Option<&AccountSection>| a.map(|a| a.name.clone());
        assert_eq!(
            ok(sasl_plain_login(&accounts, None, "alice", "alice-pass", now).await),
            Some("alice".into())
        );
        assert_eq!(
            ok(sasl_plain_login(&accounts, None, "ALICE", "alice-pass", now).await),
            Some("alice".into())
        );
        assert!(sasl_plain_login(&accounts, None, "alice", "bob-pass", now)
            .await
            .is_none());
        assert!(
            sasl_plain_login(&accounts, None, "alice", &accounts[0].password, now)
                .await
                .is_none(),
            "the stored hash is not accepted as a password"
        );
        assert_eq!(
            ok(sasl_plain_login(&accounts, None, "bob", "bob-pass", now).await),
            Some("bob".into())
        );
        assert!(sasl_plain_login(&accounts, None, "bob", "alice-pass", now)
            .await
            .is_none());
        assert!(sasl_plain_login(&accounts, None, "carol", "x", now)
            .await
            .is_none());
    }

    #[tokio::test]
    async fn ticket_still_signs_in_with_hashed_and_plain_accounts() {
        let key = SessionKey::new(&[7u8; 32], None).unwrap();
        let accounts = [
            acct("alice", &hash_for_tests("alice-pass")),
            acct("bob", "bob-pass"),
        ];
        let now = 1_000;
        for name in ["alice", "bob"] {
            let ticket = key.sign(name, now + 60);
            let got = sasl_plain_login(&accounts, Some(&key), name, &ticket, now).await;
            assert_eq!(got.map(|a| a.name.as_str()), Some(name));
            // Without the key the ticket is just a wrong password.
            assert!(sasl_plain_login(&accounts, None, name, &ticket, now)
                .await
                .is_none());
            // Expired or for another account: refused.
            assert!(
                sasl_plain_login(&accounts, Some(&key), name, &ticket, now + 61)
                    .await
                    .is_none()
            );
        }
        let alice_ticket = key.sign("alice", now + 60);
        assert!(
            sasl_plain_login(&accounts, Some(&key), "bob", &alice_ticket, now)
                .await
                .is_none()
        );
        // Passwords still work alongside tickets.
        assert!(
            sasl_plain_login(&accounts, Some(&key), "alice", "alice-pass", now)
                .await
                .is_some()
        );
        // A legacy password that merely starts with the ticket prefix.
        let odd = [acct("carol", "dsc-t1-not-a-ticket")];
        assert!(
            sasl_plain_login(&odd, Some(&key), "carol", "dsc-t1-not-a-ticket", now)
                .await
                .is_some()
        );
    }
}
