//! Gateway enrollment token renewal (a2a-edo).
//!
//! The vocabulary shared by the root's self-renewal, the root's member pass and
//! the member's ingress: the renewal ledger (`mesh/renewals/<gateway_id>.json`
//! on the root), the `token_renewal` note, and the due-check. Every install
//! goes through `keys::install_gateway_token_guarded(.., InstallGuard::Auto)`.

use crate::config::Config;
use crate::home::{create_dir_0700, A2aHome};
use crate::mesh::enroll_ledger::EnrollLedger;
use crate::mesh::keys::{self, Clock, InstallGuard, RootSet, TokenClaims};
use crate::mesh::Note;
use crate::output::{AppError, ExitCode};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::fs;
use std::path::PathBuf;

pub const TOKEN_RENEWAL_KIND: &str = "token_renewal";
pub const TOKEN_RENEWAL_PEER: &str = "user:mesh-token";
pub const MINT_COOLDOWN_SECS: i64 = 7 * 86_400;

const RENEWALS_DIR: &str = "renewals";

/// The last token the root minted for one gateway.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RenewalLedgerEntry {
    pub gateway_id: String,
    pub exp: i64,
    pub issued_at: i64,
    pub sent_at: DateTime<Utc>,
    #[serde(default)]
    pub delivered_at: Option<DateTime<Utc>>,
}

pub fn ledger_path(home: &A2aHome, gateway_id: &str) -> PathBuf {
    home.root()
        .join("mesh")
        .join(RENEWALS_DIR)
        .join(format!("{gateway_id}.json"))
}

/// A missing, unreadable or corrupt ledger file reads as "no entry".
pub fn ledger_load(home: &A2aHome, gateway_id: &str) -> Option<RenewalLedgerEntry> {
    let bytes = fs::read(ledger_path(home, gateway_id)).ok()?;
    let entry: RenewalLedgerEntry = serde_json::from_slice(&bytes).ok()?;
    (entry.gateway_id == gateway_id).then_some(entry)
}

pub fn ledger_save(home: &A2aHome, entry: &RenewalLedgerEntry) -> Result<(), AppError> {
    let path = ledger_path(home, &entry.gateway_id);
    let dir = path.parent().expect("ledger path has a parent");
    create_dir_0700(dir).map_err(|e| io_err("creating renewal ledger dir", e))?;
    let mut bytes = serde_json::to_vec_pretty(entry).map_err(|e| {
        AppError::new(
            "RENEWAL_LEDGER",
            ExitCode::Internal,
            format!("serializing renewal ledger: {e}"),
        )
    })?;
    bytes.push(b'\n');
    crate::store::write_atomic(&path, &bytes).map_err(|e| io_err("writing renewal ledger", e))
}

/// Record delivery of the token the ledger names. A delivery ack for any other
/// `exp` (an older note, a manual install) leaves the entry alone.
pub fn ledger_mark_delivered(home: &A2aHome, gateway_id: &str, exp: i64, now: DateTime<Utc>) {
    let Some(mut entry) = ledger_load(home, gateway_id) else {
        return;
    };
    if entry.exp != exp {
        return;
    }
    entry.delivered_at = Some(now);
    let _ = ledger_save(home, &entry);
}

/// Whole days left, rounded like the gateway health block: a partial day still
/// counts as a day, and anything past expiry is negative.
pub fn days_remaining(exp: i64, now: DateTime<Utc>) -> i64 {
    let seconds = exp.saturating_sub(now.timestamp());
    if seconds >= 0 {
        seconds.saturating_add(86_399) / 86_400
    } else {
        seconds.div_euclid(86_400)
    }
}

/// Only a home holding the fleet root key can mint.
pub fn is_root_home(home: &A2aHome) -> bool {
    home.root().join("mesh").join("fleet").join("root.key").exists()
}

pub fn renewal_note_id(gateway_id: &str, exp: i64) -> String {
    format!("token-renewal-{gateway_id}-{exp}")
}

/// The note that carries a renewed token. The gateway ids travel on the
/// `SpooledNote` envelope; the token envelope itself is the whole security.
pub fn renewal_note(claims: &TokenClaims, token: &str, now: DateTime<Utc>) -> Note {
    Note {
        note_id: Some(renewal_note_id(&claims.gateway_id, claims.exp)),
        from: TOKEN_RENEWAL_PEER.to_string(),
        to: TOKEN_RENEWAL_PEER.to_string(),
        ts: now,
        kind: TOKEN_RENEWAL_KIND.to_string(),
        text: String::new(),
        refs: json!({
            "token_renewal": {
                "token": token,
                "exp": claims.exp,
                "key_epoch": claims.key_epoch,
            }
        }),
        extra: serde_json::Map::new(),
    }
}

pub fn renewal_token(note: &Note) -> Option<&str> {
    note.refs.get("token_renewal")?.get("token")?.as_str()
}

/// Root only: renew this home's own token from the local `gw.token`, with no
/// registry involved. `force` ignores the window. `Ok(None)` = not a root,
/// automatic renewal disabled (and not forced), or not due. The caller re-signs
/// the registry row; this only installs the token on disk.
pub fn self_renew(
    home: &A2aHome,
    cfg: &Config,
    clock: &dyn Clock,
    force: bool,
) -> Result<Option<TokenClaims>, AppError> {
    if !is_root_home(home) {
        return Ok(None);
    }
    let window = cfg.mesh.gateway.token_renew_days;
    if window == 0 && !force {
        return Ok(None);
    }
    let identity = keys::gateway_identity(home, false)?;
    let pubkey_b64 = keys::gateway_public_key_b64(home)?;
    let current = current_own_claims(home, &identity.gateway_id, &pubkey_b64);
    let due = match &current {
        None => true,
        Some(claims) => {
            days_remaining(claims.exp, clock.now()) <= i64::try_from(window).unwrap_or(i64::MAX)
        }
    };
    if !due && !force {
        return Ok(None);
    }
    let key_epoch = match &current {
        Some(claims) => claims.key_epoch,
        None => ledger_epoch(home, &identity.gateway_id),
    };
    let (token, _claims, _issuer) = keys::enroll_gateway_token_at_epoch(
        home,
        &identity.gateway_id,
        &pubkey_b64,
        key_epoch,
        clock,
    )?;
    let installed = keys::install_gateway_token_guarded(home, &token, clock, InstallGuard::Auto)?;
    Ok(Some(installed.claims))
}

/// The local token's claims when it is readable, verifies against a held root
/// (ignoring the clock) and belongs to this gateway; otherwise `None` (= due).
fn current_own_claims(home: &A2aHome, gateway_id: &str, pubkey_b64: &str) -> Option<TokenClaims> {
    let token = keys::gateway_token(home).ok()?;
    let roots = RootSet::load(home).ok()?;
    let (claims, _issuer) = keys::verify_token_no_clock(&token, &roots).ok()?;
    let fleet_id = keys::fleet_id(home).ok()?;
    (claims.fleet_id == fleet_id
        && claims.gateway_id == gateway_id
        && claims.pubkey_b64 == pubkey_b64)
        .then_some(claims)
}

/// With no usable local token, keep the highest epoch the enrollment ledger
/// recorded for this gateway (0 when there is none).
fn ledger_epoch(home: &A2aHome, gateway_id: &str) -> u64 {
    EnrollLedger::load(home)
        .ok()
        .and_then(|ledger| {
            ledger
                .entries()
                .iter()
                .filter(|entry| entry.gateway_id == gateway_id)
                .map(|entry| entry.key_epoch)
                .max()
        })
        .unwrap_or(0)
}

fn io_err(context: &'static str, e: std::io::Error) -> AppError {
    AppError::new("RENEWAL_LEDGER", ExitCode::Internal, format!("{context}: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;

    fn temp_home() -> (tempfile::TempDir, A2aHome) {
        let tmp = tempfile::tempdir().unwrap();
        let home = A2aHome::resolve(Some(&tmp.path().join("home"))).unwrap();
        (tmp, home)
    }

    #[test]
    fn days_remaining_rounds_like_the_gateway_health_block() {
        let now = Utc::now();
        let t = now.timestamp();
        assert_eq!(days_remaining(t + 1, now), 1);
        assert_eq!(days_remaining(t + 86_400, now), 1);
        assert_eq!(days_remaining(t + 86_401, now), 2);
        assert_eq!(days_remaining(t, now), 0);
        assert_eq!(days_remaining(t - 1, now), -1);
        assert_eq!(days_remaining(t - 86_401, now), -2);
    }

    #[test]
    fn ledger_round_trips_and_a_corrupt_ledger_file_reads_as_absent() {
        let (_tmp, home) = temp_home();
        assert_eq!(ledger_load(&home, "gw-a"), None, "missing reads as absent");
        let entry = RenewalLedgerEntry {
            gateway_id: "gw-a".to_string(),
            exp: 2_000,
            issued_at: 1_000,
            sent_at: Utc::now(),
            delivered_at: None,
        };
        ledger_save(&home, &entry).unwrap();
        assert_eq!(ledger_load(&home, "gw-a"), Some(entry));
        assert!(ledger_path(&home, "gw-a").ends_with("mesh/renewals/gw-a.json"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir = ledger_path(&home, "gw-a").parent().unwrap().to_path_buf();
            assert_eq!(fs::metadata(dir).unwrap().permissions().mode() & 0o777, 0o700);
        }

        fs::write(ledger_path(&home, "gw-a"), "{not json").unwrap();
        assert_eq!(ledger_load(&home, "gw-a"), None);
        fs::write(ledger_path(&home, "gw-a"), "").unwrap();
        assert_eq!(ledger_load(&home, "gw-a"), None, "half-written reads as absent");
    }

    #[test]
    fn ledger_mark_delivered_only_matches_the_same_exp() {
        let (_tmp, home) = temp_home();
        let now = Utc::now();
        // No entry: a no-op that creates nothing.
        ledger_mark_delivered(&home, "gw-a", 2_000, now);
        assert_eq!(ledger_load(&home, "gw-a"), None);

        let entry = RenewalLedgerEntry {
            gateway_id: "gw-a".to_string(),
            exp: 2_000,
            issued_at: 1_000,
            sent_at: now - Duration::hours(1),
            delivered_at: None,
        };
        ledger_save(&home, &entry).unwrap();
        ledger_mark_delivered(&home, "gw-a", 1_999, now);
        assert_eq!(ledger_load(&home, "gw-a"), Some(entry.clone()));

        ledger_mark_delivered(&home, "gw-a", 2_000, now);
        assert_eq!(
            ledger_load(&home, "gw-a"),
            Some(RenewalLedgerEntry {
                delivered_at: Some(now),
                ..entry
            })
        );
    }

    #[test]
    fn renewal_note_carries_the_token_in_refs_and_has_empty_text() {
        let claims = TokenClaims {
            fleet_id: "fleet-1".to_string(),
            gateway_id: "gw-member-1".to_string(),
            pubkey_b64: "pk".to_string(),
            key_epoch: 3,
            issued_at: 1_000,
            exp: 1_000 + 90 * 86_400,
        };
        let now = Utc::now();
        let note = renewal_note(&claims, "ENVELOPE", now);
        let exp = claims.exp;
        assert_eq!(
            note.note_id.as_deref(),
            Some(format!("token-renewal-gw-member-1-{exp}").as_str())
        );
        assert_eq!(note.note_id, Some(renewal_note_id("gw-member-1", exp)));
        assert_eq!(note.from, TOKEN_RENEWAL_PEER);
        assert_eq!(note.to, TOKEN_RENEWAL_PEER);
        assert_eq!(note.from, "user:mesh-token");
        assert_eq!(note.kind, TOKEN_RENEWAL_KIND);
        assert_eq!(note.kind, "token_renewal");
        assert_eq!(note.ts, now);
        assert_eq!(note.text, "");
        assert!(note.extra.is_empty());
        assert_eq!(
            note.refs,
            json!({"token_renewal": {"token": "ENVELOPE", "exp": exp, "key_epoch": 3}})
        );
        assert_eq!(renewal_token(&note), Some("ENVELOPE"));

        let mut plain = note.clone();
        plain.refs = json!({});
        assert_eq!(renewal_token(&plain), None);
    }
}
