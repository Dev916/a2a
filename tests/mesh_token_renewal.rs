// tests/mesh_token_renewal.rs
//
// Gateway token renewal (a2a-edo): the root renews its own token from the local
// `gw.token` with no registry involved, a member never self-mints, and a
// renewal note can be withdrawn from the outbound spool without touching the
// other notes queued for the same gateway.
//
// Tokens "inside the window" are minted with a PAST clock, never a future one:
// `verify_token` rejects a token issued in the future.

use a2a::config::Config;
use a2a::home::A2aHome;
use a2a::mesh::gateway::notes_wire::{self, NoteDeliveryTarget, SpoolPassReport};
use a2a::mesh::keys::{self, Clock, SystemClock, TestClock, TokenClaims};
use a2a::mesh::renewal;
use a2a::mesh::Note;
use chrono::{Duration, Utc};
use rand::{rngs::StdRng, SeedableRng};
use serde_json::json;
use std::fs;

struct Fleet {
    _tmp: tempfile::TempDir,
    root: A2aHome,
    a: A2aHome,
    b: A2aHome,
    gw_a: String,
    gw_b: String,
}

/// One fleet, two enrolled member homes. The root home holds the fleet keys
/// only; self-renew tests give it a gateway identity with `root_with_token`.
fn fleet() -> Fleet {
    let tmp = tempfile::tempdir().unwrap();
    let root = A2aHome::resolve(Some(&tmp.path().join("root"))).unwrap();
    let a = A2aHome::resolve(Some(&tmp.path().join("a"))).unwrap();
    let b = A2aHome::resolve(Some(&tmp.path().join("b"))).unwrap();
    keys::fleet_init(&root).unwrap();
    for home in [&a, &b] {
        fs::create_dir_all(home.root().join("mesh/fleet")).unwrap();
        fs::copy(
            root.root().join("mesh/fleet/root.pub"),
            home.root().join("mesh/fleet/root.pub"),
        )
        .unwrap();
    }
    let gw_a = enroll(&root, &a);
    let gw_b = enroll(&root, &b);
    Fleet {
        _tmp: tmp,
        root,
        a,
        b,
        gw_a,
        gw_b,
    }
}

fn enroll(root: &A2aHome, joiner: &A2aHome) -> String {
    enroll_at(root, joiner, &SystemClock).gateway_id
}

/// Mint with a supplied clock and install it (verified at that same clock).
fn enroll_at(root: &A2aHome, joiner: &A2aHome, clock: &dyn Clock) -> TokenClaims {
    let identity = keys::gateway_identity(joiner, false).unwrap();
    let token = keys::enroll_gateway_token(
        root,
        &identity.gateway_id,
        &keys::gateway_public_key_b64(joiner).unwrap(),
        clock,
    )
    .unwrap();
    keys::install_gateway_token(joiner, &token, clock).unwrap()
}

/// The root home gets its own gateway identity and a token minted `age_days` ago.
fn root_with_token(fleet: &Fleet, age_days: i64) -> TokenClaims {
    let past = TestClock::new(Utc::now() - Duration::days(age_days));
    enroll_at(&fleet.root, &fleet.root, &past)
}

fn cfg_for(home: &A2aHome) -> Config {
    a2a::config::load(home).unwrap().0
}

fn token_bytes(home: &A2aHome) -> Vec<u8> {
    fs::read(home.root().join("mesh/gateway/gw.token")).unwrap()
}

fn deliver(
    from: &A2aHome,
    from_cfg: &Config,
    to_gateway: &str,
    to: &A2aHome,
    seed: u64,
) -> SpoolPassReport {
    notes_wire::deliver_spooled_once(
        from_cfg,
        from,
        NoteDeliveryTarget::Gateway {
            to_gateway,
            home: Some(to),
        },
        Utc::now(),
        &mut StdRng::seed_from_u64(seed),
    )
    .unwrap()
}

fn assert_renewed(home: &A2aHome, old: &TokenClaims, renewed: &TokenClaims) {
    assert!(renewed.exp > old.exp, "renewal must extend validity");
    assert_eq!(renewed.exp - renewed.issued_at, 90 * 24 * 60 * 60);
    assert_eq!(renewed.key_epoch, old.key_epoch, "renewal keeps the key epoch");
    assert_eq!(renewed.gateway_id, old.gateway_id);
    let on_disk = keys::verify_gateway_token(
        home,
        &old.gateway_id,
        &keys::gateway_public_key_b64(home).unwrap(),
        &SystemClock,
    )
    .unwrap();
    assert_eq!(&on_disk, renewed, "the renewed token is the one on disk");
}

#[test]
fn self_renew_on_a_root_inside_the_window_installs_a_fresh_90_day_token() {
    let fleet = fleet();
    let old = root_with_token(&fleet, 61);
    let cfg = cfg_for(&fleet.root);
    assert_eq!(cfg.mesh.gateway.token_renew_days, 30);

    let renewed = renewal::self_renew(&fleet.root, &cfg, &SystemClock, false)
        .unwrap()
        .expect("a 29-day token on a root is due");
    assert_renewed(&fleet.root, &old, &renewed);
}

#[test]
fn self_renew_is_a_no_op_outside_the_window_and_on_a_member() {
    let fleet = fleet();
    root_with_token(&fleet, 0);
    let cfg = cfg_for(&fleet.root);
    let before = token_bytes(&fleet.root);
    assert_eq!(
        renewal::self_renew(&fleet.root, &cfg, &SystemClock, false).unwrap(),
        None,
        "a fresh root token is not due"
    );
    assert_eq!(token_bytes(&fleet.root), before);

    // A member (no root.key) holding a 29-day token never self-mints.
    let past = TestClock::new(Utc::now() - Duration::days(61));
    enroll_at(&fleet.root, &fleet.a, &past);
    assert!(!renewal::is_root_home(&fleet.a));
    assert!(renewal::is_root_home(&fleet.root));
    let member_before = token_bytes(&fleet.a);
    let member_cfg = cfg_for(&fleet.a);
    assert_eq!(
        renewal::self_renew(&fleet.a, &member_cfg, &SystemClock, false).unwrap(),
        None
    );
    assert_eq!(
        renewal::self_renew(&fleet.a, &member_cfg, &SystemClock, true).unwrap(),
        None,
        "force does not make a member a root"
    );
    assert_eq!(token_bytes(&fleet.a), member_before, "member file untouched");
}

#[test]
fn self_renew_heals_an_expired_root_token() {
    let fleet = fleet();
    let old = root_with_token(&fleet, 91);
    let cfg = cfg_for(&fleet.root);
    let err = keys::verify_gateway_token(
        &fleet.root,
        &old.gateway_id,
        &keys::gateway_public_key_b64(&fleet.root).unwrap(),
        &SystemClock,
    )
    .unwrap_err();
    assert_eq!(err.code, "GATEWAY_TOKEN_EXPIRED");

    let renewed = renewal::self_renew(&fleet.root, &cfg, &SystemClock, false)
        .unwrap()
        .expect("an expired root token is due");
    assert_renewed(&fleet.root, &old, &renewed);
}

#[test]
fn self_renew_heals_a_missing_root_token() {
    let fleet = fleet();
    let old = root_with_token(&fleet, 61);
    fs::remove_file(fleet.root.root().join("mesh/gateway/gw.token")).unwrap();
    let cfg = cfg_for(&fleet.root);
    let renewed = renewal::self_renew(&fleet.root, &cfg, &SystemClock, false)
        .unwrap()
        .expect("a missing root token is due");
    assert_renewed(&fleet.root, &old, &renewed);
}

#[test]
fn self_renew_with_zero_window_is_off_unless_forced() {
    let fleet = fleet();
    let old = root_with_token(&fleet, 61);
    let mut cfg = cfg_for(&fleet.root);
    cfg.mesh.gateway.token_renew_days = 0;
    let before = token_bytes(&fleet.root);
    assert_eq!(
        renewal::self_renew(&fleet.root, &cfg, &SystemClock, false).unwrap(),
        None
    );
    assert_eq!(token_bytes(&fleet.root), before);

    let renewed = renewal::self_renew(&fleet.root, &cfg, &SystemClock, true)
        .unwrap()
        .expect("force renews even with automatic renewal off");
    assert_renewed(&fleet.root, &old, &renewed);
}

#[test]
fn self_renew_succeeds_on_a_home_with_no_registry_env() {
    // Review Focus 2: the registry is unreachable / unconfigured. Self-renew
    // never touches it, so the token still lands on disk.
    let fleet = fleet();
    let old = root_with_token(&fleet, 61);
    let cfg = cfg_for(&fleet.root);
    assert!(
        !fleet.root.root().join("mesh/registry").exists(),
        "fixture has no registry"
    );
    let renewed = renewal::self_renew(&fleet.root, &cfg, &SystemClock, false)
        .unwrap()
        .expect("self-renew needs no registry");
    assert_renewed(&fleet.root, &old, &renewed);
}

#[test]
fn withdraw_spooled_removes_only_notes_of_that_kind() {
    let fleet = fleet();
    let cfg_a = cfg_for(&fleet.a);
    let claims = TokenClaims {
        fleet_id: "fleet".to_string(),
        gateway_id: fleet.gw_b.clone(),
        pubkey_b64: "pk".to_string(),
        key_epoch: 0,
        issued_at: 1,
        exp: 2,
    };
    let renewal_note = renewal::renewal_note(&claims, "envelope", Utc::now());
    notes_wire::spool_note(&fleet.a, &cfg_a, &fleet.gw_a, &fleet.gw_b, renewal_note).unwrap();
    let plain = Note {
        note_id: Some("01K3KV00000000000000009002".to_string()),
        from: "claude:aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa".to_string(),
        to: "claude:bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb".to_string(),
        ts: Utc::now(),
        kind: "note".to_string(),
        text: "an ordinary note that must survive the withdrawal".to_string(),
        refs: json!({}),
        extra: serde_json::Map::new(),
    };
    notes_wire::spool_note(&fleet.a, &cfg_a, &fleet.gw_a, &fleet.gw_b, plain).unwrap();

    assert_eq!(
        notes_wire::withdraw_spooled(&fleet.a, &fleet.gw_b, renewal::TOKEN_RENEWAL_KIND).unwrap(),
        1
    );
    assert_eq!(
        notes_wire::withdraw_spooled(&fleet.a, &fleet.gw_b, renewal::TOKEN_RENEWAL_KIND).unwrap(),
        0,
        "nothing left to withdraw"
    );
    assert_eq!(
        notes_wire::withdraw_spooled(&fleet.a, "gw-nobody", renewal::TOKEN_RENEWAL_KIND).unwrap(),
        0,
        "an absent outbound dir withdraws nothing"
    );

    let report = deliver(&fleet.a, &cfg_a, &fleet.gw_b, &fleet.b, 7);
    assert_eq!(report.delivered, 1, "the plain note is still deliverable: {report:?}");
    assert_eq!(report.rejected, 0);

    let log = fs::read_to_string(fleet.a.root().join("mesh/gateway/gateway.jsonl")).unwrap();
    assert_eq!(
        log.lines()
            .filter(|line| line.contains("\"action\":\"withdrawn\""))
            .count(),
        1,
        "one withdrawn log line per removal"
    );
}

// ---- Member ingress (Task 4) ----------------------------------------------

/// The root home gets a gateway identity (it is a gateway too) and B is put
/// back on a 29-day token, so a renewal minted now is strictly newer.
fn ingress_fleet() -> (Fleet, String) {
    let fleet = fleet();
    let root_gw = root_with_token(&fleet, 0).gateway_id;
    let past = TestClock::new(Utc::now() - Duration::days(61));
    enroll_at(&fleet.root, &fleet.b, &past);
    (fleet, root_gw)
}

/// Mint a token for `member` on the root at `clock`, keeping epoch 0.
fn mint_for(root: &A2aHome, member: &A2aHome, clock: &dyn Clock) -> (String, TokenClaims) {
    let identity = keys::gateway_identity(member, false).unwrap();
    let (token, claims, _issuer) = keys::enroll_gateway_token_at_epoch(
        root,
        &identity.gateway_id,
        &keys::gateway_public_key_b64(member).unwrap(),
        0,
        clock,
    )
    .unwrap();
    (token, claims)
}

fn spool_renewal(
    root: &A2aHome,
    root_gw: &str,
    to_gateway: &str,
    claims: &TokenClaims,
    token: &str,
) -> std::path::PathBuf {
    let note = renewal::renewal_note(claims, token, Utc::now());
    notes_wire::spool_note(root, &cfg_for(root), root_gw, to_gateway, note).unwrap()
}

fn gateway_rows(home: &A2aHome) -> Vec<serde_json::Value> {
    fs::read_to_string(home.root().join("mesh/gateway/gateway.jsonl"))
        .unwrap_or_default()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

fn renewed_rows(home: &A2aHome) -> Vec<serde_json::Value> {
    gateway_rows(home)
        .into_iter()
        .filter(|row| row["kind"] == "token_renewed")
        .collect()
}

fn refused_rows(home: &A2aHome) -> Vec<serde_json::Value> {
    gateway_rows(home)
        .into_iter()
        .filter(|row| row["kind"] == "note" && row["action"] == "ingress_refused")
        .collect()
}

/// Every `*.note.json` under the member's `mesh/peers` (inboxes included).
fn peer_note_files(home: &A2aHome) -> Vec<std::path::PathBuf> {
    fn walk(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                walk(&path, out);
            } else if path.to_string_lossy().ends_with(".note.json") {
                out.push(path);
            }
        }
    }
    let mut out = Vec::new();
    walk(&home.root().join("mesh/peers"), &mut out);
    out
}

fn archived(home: &A2aHome, bucket: &str, gateway: &str) -> usize {
    fs::read_dir(home.root().join("mesh/outbound").join(bucket).join(gateway))
        .map(|entries| entries.count())
        .unwrap_or(0)
}

#[test]
fn ingress_installs_a_root_minted_renewal_and_acks_delivered() {
    let (fleet, root_gw) = ingress_fleet();
    let cfg_root = cfg_for(&fleet.root);
    let (token, claims) = mint_for(&fleet.root, &fleet.b, &SystemClock);
    spool_renewal(&fleet.root, &root_gw, &fleet.gw_b, &claims, &token);

    let report = deliver(&fleet.root, &cfg_root, &fleet.gw_b, &fleet.b, 1);
    assert_eq!(report.delivered, 1, "{report:?}");
    assert_eq!(report.rejected, 0);
    assert_eq!(
        fs::read_to_string(fleet.b.root().join("mesh/gateway/gw.token"))
            .unwrap()
            .trim(),
        token
    );
    let rows = renewed_rows(&fleet.b);
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0]["self"], json!(false));
    assert_eq!(rows[0]["exp"], json!(claims.exp));
    assert_eq!(rows[0]["from_gateway"], json!(root_gw));
    assert!(rows[0]["ts"].is_string());
    assert!(
        peer_note_files(&fleet.b).is_empty(),
        "a renewal is never written to an inbox: {:?}",
        peer_note_files(&fleet.b)
    );

    // A re-spooled copy of the same note is a duplicate, and installs nothing.
    let before = token_bytes(&fleet.b);
    spool_renewal(&fleet.root, &root_gw, &fleet.gw_b, &claims, &token);
    let again = deliver(&fleet.root, &cfg_root, &fleet.gw_b, &fleet.b, 2);
    assert_eq!(again.duplicates, 1, "{again:?}");
    assert_eq!(token_bytes(&fleet.b), before);
    assert_eq!(renewed_rows(&fleet.b).len(), 1);
}

#[test]
fn ingress_refuses_a_renewal_minted_for_another_gateway() {
    let (fleet, root_gw) = ingress_fleet();
    let cfg_root = cfg_for(&fleet.root);
    let (token_for_a, claims_a) = mint_for(&fleet.root, &fleet.a, &SystemClock);
    let before = token_bytes(&fleet.b);
    spool_renewal(&fleet.root, &root_gw, &fleet.gw_b, &claims_a, &token_for_a);

    let report = deliver(&fleet.root, &cfg_root, &fleet.gw_b, &fleet.b, 3);
    assert_eq!(report.rejected, 1, "{report:?}");
    assert_eq!(report.delivered, 0);
    assert_eq!(token_bytes(&fleet.b), before, "B's token is byte-identical");
    assert!(renewed_rows(&fleet.b).is_empty());
    let refused = refused_rows(&fleet.b);
    assert_eq!(refused.len(), 1, "{refused:?}");
    let reason = refused[0]["reason"].as_str().unwrap();
    assert!(!reason.is_empty() && reason != "malformed", "reason = {reason}");
    assert!(peer_note_files(&fleet.b).is_empty());
    assert_eq!(archived(&fleet.root, "rejected", &fleet.gw_b), 1);
    assert_eq!(
        fs::read_dir(fleet.root.root().join("mesh/outbound").join(&fleet.gw_b))
            .map(|entries| entries.count())
            .unwrap_or(0),
        0,
        "nothing left in the spool to retry"
    );
}

#[test]
fn a_replayed_older_renewal_is_refused_and_the_newer_token_stays() {
    let (fleet, root_gw) = ingress_fleet();
    let cfg_root = cfg_for(&fleet.root);
    let (older, older_claims) = mint_for(
        &fleet.root,
        &fleet.b,
        &TestClock::new(Utc::now() - Duration::days(10)),
    );
    let (newer, newer_claims) = mint_for(&fleet.root, &fleet.b, &SystemClock);
    assert!(older_claims.exp < newer_claims.exp);

    spool_renewal(&fleet.root, &root_gw, &fleet.gw_b, &newer_claims, &newer);
    assert_eq!(deliver(&fleet.root, &cfg_root, &fleet.gw_b, &fleet.b, 4).delivered, 1);
    let installed = token_bytes(&fleet.b);
    assert_eq!(String::from_utf8_lossy(&installed).trim(), newer);

    spool_renewal(&fleet.root, &root_gw, &fleet.gw_b, &older_claims, &older);
    let report = deliver(&fleet.root, &cfg_root, &fleet.gw_b, &fleet.b, 5);
    assert_eq!(report.rejected, 1, "{report:?}");
    assert_eq!(token_bytes(&fleet.b), installed, "renewal #2 stays on disk");
    let refused = refused_rows(&fleet.b);
    assert_eq!(refused.len(), 1);
    assert_eq!(refused[0]["reason"], json!("TOKEN_NOT_NEWER"));
    assert_eq!(renewed_rows(&fleet.b).len(), 1);
}

#[test]
fn ingress_refuses_a_prev_root_signed_renewal() {
    let (fleet, root_gw) = ingress_fleet();
    let cfg_root = cfg_for(&fleet.root);
    // Minted by the root that is about to be retired, then the root rotates.
    let (old_root_signed, claims) = mint_for(&fleet.root, &fleet.b, &SystemClock);
    keys::stage_root(&fleet.root, &SystemClock, false).unwrap();
    keys::promote_root(&fleet.root, &SystemClock).unwrap();
    let dest = fleet.b.root().join("mesh/fleet");
    for name in ["root.pub", "root.pub.next", "root.pub.prev"] {
        let _ = fs::remove_file(dest.join(name));
        let src = fleet.root.root().join("mesh/fleet").join(name);
        if src.exists() {
            fs::copy(&src, dest.join(name)).unwrap();
        }
    }
    assert!(dest.join("root.pub.prev").exists(), "B holds the retired root");
    let before = token_bytes(&fleet.b);
    spool_renewal(&fleet.root, &root_gw, &fleet.gw_b, &claims, &old_root_signed);

    let report = deliver(&fleet.root, &cfg_root, &fleet.gw_b, &fleet.b, 6);
    assert_eq!(report.rejected, 1, "{report:?}");
    assert_eq!(token_bytes(&fleet.b), before, "B's token is byte-identical");
    assert_eq!(refused_rows(&fleet.b)[0]["reason"], json!("TOKEN_ISSUER_RETIRED"));
    assert!(renewed_rows(&fleet.b).is_empty());
}

#[test]
fn ingress_refuses_a_renewal_note_with_no_token_in_refs() {
    let (fleet, root_gw) = ingress_fleet();
    let cfg_root = cfg_for(&fleet.root);
    let (token, claims) = mint_for(&fleet.root, &fleet.b, &SystemClock);
    let mut note = renewal::renewal_note(&claims, &token, Utc::now());
    note.refs = json!({"token_renewal": {"exp": claims.exp}});
    notes_wire::spool_note(&fleet.root, &cfg_root, &root_gw, &fleet.gw_b, note).unwrap();
    let before = token_bytes(&fleet.b);

    let report = deliver(&fleet.root, &cfg_root, &fleet.gw_b, &fleet.b, 7);
    assert_eq!(report.rejected, 1, "{report:?}");
    assert_eq!(token_bytes(&fleet.b), before, "B's token is byte-identical");
    let refused = refused_rows(&fleet.b);
    assert_eq!(refused.len(), 1);
    assert_eq!(refused[0]["reason"], json!("malformed"));
    assert!(peer_note_files(&fleet.b).is_empty());
}

#[test]
fn ingress_delivered_ack_stamps_the_root_ledger() {
    let (fleet, root_gw) = ingress_fleet();
    let cfg_root = cfg_for(&fleet.root);
    let (token, claims) = mint_for(&fleet.root, &fleet.b, &SystemClock);
    renewal::ledger_save(
        &fleet.root,
        &renewal::RenewalLedgerEntry {
            gateway_id: fleet.gw_b.clone(),
            exp: claims.exp,
            issued_at: claims.issued_at,
            sent_at: Utc::now(),
            delivered_at: None,
        },
    )
    .unwrap();
    spool_renewal(&fleet.root, &root_gw, &fleet.gw_b, &claims, &token);

    assert_eq!(deliver(&fleet.root, &cfg_root, &fleet.gw_b, &fleet.b, 8).delivered, 1);
    let entry = renewal::ledger_load(&fleet.root, &fleet.gw_b).unwrap();
    assert!(entry.delivered_at.is_some(), "{entry:?}");
}

#[test]
fn ingress_handle_ack_delivered_stamps_the_root_ledger() {
    // The live link path: the receiver acks over the wire and the sender's
    // `handle_ack` archives the note.
    let (fleet, root_gw) = ingress_fleet();
    let (token, claims) = mint_for(&fleet.root, &fleet.b, &SystemClock);
    renewal::ledger_save(
        &fleet.root,
        &renewal::RenewalLedgerEntry {
            gateway_id: fleet.gw_b.clone(),
            exp: claims.exp,
            issued_at: claims.issued_at,
            sent_at: Utc::now(),
            delivered_at: None,
        },
    )
    .unwrap();
    spool_renewal(&fleet.root, &root_gw, &fleet.gw_b, &claims, &token);
    let trace_id = renewal::renewal_note_id(&fleet.gw_b, claims.exp);
    assert!(notes_wire::handle_ack(&fleet.root, &fleet.gw_b, &trace_id, "delivered").unwrap());
    let entry = renewal::ledger_load(&fleet.root, &fleet.gw_b).unwrap();
    assert!(entry.delivered_at.is_some(), "{entry:?}");
}
