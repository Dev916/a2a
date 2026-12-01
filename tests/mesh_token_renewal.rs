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

// ---- Root renews members (Task 5) -----------------------------------------

use a2a::mesh::gateway::notes_wire::SpooledNote;
use a2a::mesh::registry::{GatewayRow, REGISTRY_SCHEMA_VERSION};
use a2a::mesh::renewal::MemberRenewal;
use a2a::mesh::row_sig::RowVerdict;
use chrono::TimeZone;

/// A registry row for `gateway_id` carrying `row_token` and heart-beating at
/// `last_heartbeat` (shape copied from `tests/common/mod.rs::mesh_gateway_row`).
fn registry_row(
    fleet_id: &str,
    gateway_id: &str,
    row_token: Option<String>,
    last_heartbeat: chrono::DateTime<Utc>,
) -> GatewayRow {
    GatewayRow {
        fleet_id: fleet_id.to_string(),
        gateway_id: gateway_id.to_string(),
        owner: "test-owner".to_string(),
        endpoint_url: None,
        pubkey_fpr: "fpr".to_string(),
        cert_fpr: None,
        version: env!("CARGO_PKG_VERSION").to_string(),
        created_at: Utc.timestamp_opt(1_700_000_000, 0).unwrap(),
        last_heartbeat,
        revoked_at: None,
        schema_version: REGISTRY_SCHEMA_VERSION,
        row_msg: None,
        row_token,
        row_sig: None,
        signed_at: None,
        revocation: None,
    }
}

/// The row a live member publishes: its current token, heart-beating now.
fn live_row(fleet: &Fleet, member: &A2aHome, gateway_id: &str) -> GatewayRow {
    registry_row(
        &keys::fleet_id(&fleet.root).unwrap(),
        gateway_id,
        Some(keys::gateway_token(member).unwrap()),
        Utc::now(),
    )
}

fn current_claims(fleet: &Fleet, member: &A2aHome) -> TokenClaims {
    let roots = keys::RootSet::load(&fleet.root).unwrap();
    keys::verify_token_no_clock(&keys::gateway_token(member).unwrap(), &roots)
        .unwrap()
        .0
}

/// Every still-spooled `token_renewal` note the root holds for `gateway`.
fn spooled_renewals(root: &A2aHome, gateway: &str) -> Vec<SpooledNote> {
    let Ok(entries) = fs::read_dir(root.root().join("mesh/outbound").join(gateway)) else {
        return Vec::new();
    };
    entries
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.is_file() && path.to_string_lossy().ends_with(".json"))
        .filter_map(|path| notes_wire::read_spooled(&path).ok())
        .filter(|spooled| spooled.note.kind == renewal::TOKEN_RENEWAL_KIND)
        .collect()
}

fn spooled_exp(spooled: &SpooledNote) -> i64 {
    spooled.note.refs["token_renewal"]["exp"].as_i64().unwrap()
}

#[test]
fn members_pass_renews_a_due_valid_signed_active_row() {
    let (fleet, root_gw) = ingress_fleet();
    let cfg = cfg_for(&fleet.root);
    let old = current_claims(&fleet, &fleet.b);
    let rows = vec![(live_row(&fleet, &fleet.b, &fleet.gw_b), RowVerdict::ValidSigned)];

    let block = renewal::renew_members_pass(&fleet.root, &cfg, &rows, &SystemClock);
    assert_eq!(
        block,
        json!({"role": "root", "checked": 1, "due": [fleet.gw_b], "sent": [fleet.gw_b], "skipped": {}}),
    );

    let ledger = renewal::ledger_load(&fleet.root, &fleet.gw_b).expect("ledger written");
    assert_eq!(ledger.exp - ledger.issued_at, 90 * 86_400);
    assert!(ledger.exp > old.exp);
    assert!(ledger.delivered_at.is_none());
    assert!(renewal::ledger_path(&fleet.root, &fleet.gw_b).ends_with(format!("mesh/renewals/{}.json", fleet.gw_b)));

    let spooled = spooled_renewals(&fleet.root, &fleet.gw_b);
    assert_eq!(spooled.len(), 1, "exactly one renewal note is spooled");
    assert_eq!(spooled[0].from_gateway, root_gw);
    assert_eq!(spooled[0].to_gateway, fleet.gw_b);
    assert_eq!(spooled_exp(&spooled[0]), ledger.exp);
    assert_eq!(
        spooled[0].note.refs["token_renewal"]["key_epoch"],
        json!(old.key_epoch),
        "the row's key epoch is kept"
    );
    let sent_rows = gateway_rows(&fleet.root)
        .into_iter()
        .filter(|row| row["kind"] == "token_renewal_sent")
        .collect::<Vec<_>>();
    assert_eq!(sent_rows.len(), 1, "{sent_rows:?}");
    assert_eq!(sent_rows[0]["gateway_id"], json!(fleet.gw_b));
    assert_eq!(sent_rows[0]["exp"], json!(ledger.exp));

    // End to end with Task 4: delivering it installs it on B.
    assert_eq!(deliver(&fleet.root, &cfg, &fleet.gw_b, &fleet.b, 11).delivered, 1);
    let installed = current_claims(&fleet, &fleet.b);
    assert_eq!(installed.exp, ledger.exp);
    assert_eq!(installed.key_epoch, old.key_epoch);
    assert!(renewal::ledger_load(&fleet.root, &fleet.gw_b)
        .unwrap()
        .delivered_at
        .is_some());
}

#[test]
fn members_pass_skips_by_reason() {
    let (fleet, root_gw) = ingress_fleet();
    let cfg = cfg_for(&fleet.root);
    let fleet_id = keys::fleet_id(&fleet.root).unwrap();
    let past = TestClock::new(Utc::now() - Duration::days(61));
    enroll_at(&fleet.root, &fleet.a, &past);
    let stale_beat = Utc::now()
        - Duration::seconds(3 * cfg.mesh.gateway.registry_heartbeat_secs as i64 + 1);
    let (fresh_for_a, _) = mint_for(&fleet.root, &fleet.a, &SystemClock);

    let rows = vec![
        (registry_row(&fleet_id, &root_gw, Some(keys::gateway_token(&fleet.root).unwrap()), Utc::now()), RowVerdict::ValidSigned),
        (live_row(&fleet, &fleet.b, &fleet.gw_b), RowVerdict::Unsigned { stripped: false }),
        (registry_row(&fleet_id, &fleet.gw_a, Some(keys::gateway_token(&fleet.a).unwrap()), stale_beat), RowVerdict::ValidSigned),
        (live_row(&fleet, &fleet.b, &fleet.gw_b), RowVerdict::Revoked),
        (registry_row(&fleet_id, &fleet.gw_b, Some("garbage".to_string()), Utc::now()), RowVerdict::ValidSigned),
        (registry_row(&fleet_id, &fleet.gw_a, Some(fresh_for_a), Utc::now()), RowVerdict::ValidSigned),
    ];
    let block = renewal::renew_members_pass(&fleet.root, &cfg, &rows, &SystemClock);
    assert_eq!(block["role"], json!("root"));
    assert_eq!(block["checked"], json!(6));
    assert_eq!(block["sent"], json!([]));
    assert_eq!(block["due"], json!([]));
    assert_eq!(
        block["skipped"],
        json!({
            "self": 1,
            "not_valid_signed": 1,
            "stale": 1,
            "revoked": 1,
            "token_unverifiable": 1,
            "not_due": 1,
        })
    );
    for gateway in [&root_gw, &fleet.gw_a, &fleet.gw_b] {
        assert!(spooled_renewals(&fleet.root, gateway).is_empty(), "nothing spooled for {gateway}");
        assert!(renewal::ledger_load(&fleet.root, gateway).is_none());
    }

    // A row whose `revoked_at` is set is revoked whatever its verdict says.
    let mut revoked = live_row(&fleet, &fleet.b, &fleet.gw_b);
    revoked.revoked_at = Some(Utc::now());
    assert_eq!(
        renewal::renew_member(&fleet.root, &cfg, &root_gw, &revoked, RowVerdict::ValidSigned, &SystemClock, false, None).unwrap(),
        MemberRenewal::Skipped("revoked")
    );
    assert!(spooled_renewals(&fleet.root, &fleet.gw_b).is_empty());
}

#[test]
fn a_second_pass_inside_the_cooldown_mints_nothing() {
    let (fleet, _root_gw) = ingress_fleet();
    let cfg = cfg_for(&fleet.root);
    let rows = vec![(live_row(&fleet, &fleet.b, &fleet.gw_b), RowVerdict::ValidSigned)];

    let first = renewal::renew_members_pass(&fleet.root, &cfg, &rows, &SystemClock);
    assert_eq!(first["sent"], json!([fleet.gw_b]));
    let ledger = renewal::ledger_load(&fleet.root, &fleet.gw_b).unwrap();

    let second = renewal::renew_members_pass(&fleet.root, &cfg, &rows, &SystemClock);
    assert_eq!(second["sent"], json!([]));
    assert_eq!(second["skipped"], json!({"cooldown": 1}));
    assert_eq!(spooled_renewals(&fleet.root, &fleet.gw_b).len(), 1, "still one spooled note");
    assert_eq!(renewal::ledger_load(&fleet.root, &fleet.gw_b), Some(ledger), "ledger unchanged");
}

#[test]
fn a_new_mint_withdraws_the_previous_unsent_note() {
    let (fleet, _root_gw) = ingress_fleet();
    let cfg = cfg_for(&fleet.root);
    let rows = vec![(live_row(&fleet, &fleet.b, &fleet.gw_b), RowVerdict::ValidSigned)];

    renewal::renew_members_pass(&fleet.root, &cfg, &rows, &SystemClock);
    let mut ledger = renewal::ledger_load(&fleet.root, &fleet.gw_b).unwrap();
    let first_exp = ledger.exp;
    ledger.sent_at = Utc::now() - Duration::days(8);
    renewal::ledger_save(&fleet.root, &ledger).unwrap();
    // A token minted in the same second has the same `exp`.
    std::thread::sleep(std::time::Duration::from_millis(1_100));

    let again = renewal::renew_members_pass(&fleet.root, &cfg, &rows, &SystemClock);
    assert_eq!(again["sent"], json!([fleet.gw_b]));
    let spooled = spooled_renewals(&fleet.root, &fleet.gw_b);
    assert_eq!(spooled.len(), 1, "the previous unsent note was withdrawn");
    let newer = renewal::ledger_load(&fleet.root, &fleet.gw_b).unwrap();
    assert!(newer.exp > first_exp);
    assert_eq!(spooled_exp(&spooled[0]), newer.exp, "the spooled note is the newer one");
    assert_eq!(
        gateway_rows(&fleet.root)
            .iter()
            .filter(|row| row["action"] == "withdrawn")
            .count(),
        1
    );
}

#[test]
fn members_pass_on_a_member_home_reports_role_member() {
    let (fleet, _root_gw) = ingress_fleet();
    let cfg_b = cfg_for(&fleet.b);
    let rows = vec![(live_row(&fleet, &fleet.a, &fleet.gw_a), RowVerdict::ValidSigned)];
    assert_eq!(
        renewal::renew_members_pass(&fleet.b, &cfg_b, &rows, &SystemClock),
        json!({"role": "member"})
    );
    assert!(spooled_renewals(&fleet.b, &fleet.gw_a).is_empty());
}

#[test]
fn members_pass_with_zero_window_is_disabled() {
    let (fleet, _root_gw) = ingress_fleet();
    let mut cfg = cfg_for(&fleet.root);
    cfg.mesh.gateway.token_renew_days = 0;
    let rows = vec![(live_row(&fleet, &fleet.b, &fleet.gw_b), RowVerdict::ValidSigned)];
    assert_eq!(
        renewal::renew_members_pass(&fleet.root, &cfg, &rows, &SystemClock),
        json!({"role": "root", "disabled": true})
    );
    assert!(spooled_renewals(&fleet.root, &fleet.gw_b).is_empty());
    assert!(renewal::ledger_load(&fleet.root, &fleet.gw_b).is_none());
}

#[test]
fn renew_member_force_ignores_window_and_cooldown_and_returns_the_token() {
    let (fleet, root_gw) = ingress_fleet();
    let cfg = cfg_for(&fleet.root);
    let (fresh, _) = mint_for(&fleet.root, &fleet.b, &SystemClock);
    let row = registry_row(&keys::fleet_id(&fleet.root).unwrap(), &fleet.gw_b, Some(fresh), Utc::now());

    assert_eq!(
        renewal::renew_member(&fleet.root, &cfg, &root_gw, &row, RowVerdict::ValidSigned, &SystemClock, false, None).unwrap(),
        MemberRenewal::Skipped("not_due")
    );
    for _ in 0..2 {
        let mut out = String::new();
        let sent = renewal::renew_member(
            &fleet.root,
            &cfg,
            &root_gw,
            &row,
            RowVerdict::ValidSigned,
            &SystemClock,
            true,
            Some(&mut out),
        )
        .unwrap();
        let roots = keys::RootSet::load(&fleet.root).unwrap();
        let (claims, _) = keys::verify_token_no_clock(&out, &roots).expect("token_out is the envelope");
        assert_eq!(sent, MemberRenewal::Sent { exp: claims.exp });
        assert_eq!(claims.gateway_id, fleet.gw_b);
    }
    assert_eq!(spooled_renewals(&fleet.root, &fleet.gw_b).len(), 1);
}

#[test]
fn one_bad_row_does_not_stop_the_pass() {
    let (fleet, _root_gw) = ingress_fleet();
    let cfg = cfg_for(&fleet.root);
    let fleet_id = keys::fleet_id(&fleet.root).unwrap();
    let issued_at = (Utc::now() - Duration::days(61)).timestamp();
    // A root-signed token whose pubkey claim is not an ed25519 key: it
    // verifies, but minting a renewal for it fails.
    let bad_token = keys::sign_token(
        &TokenClaims {
            fleet_id: fleet_id.clone(),
            gateway_id: "gw-bad-row".to_string(),
            pubkey_b64: "AAAA".to_string(),
            key_epoch: 0,
            issued_at,
            exp: issued_at + 90 * 86_400,
        },
        &fleet.root,
    )
    .unwrap();
    let rows = vec![
        (registry_row(&fleet_id, "gw-bad-row", Some(bad_token), Utc::now()), RowVerdict::ValidSigned),
        (live_row(&fleet, &fleet.b, &fleet.gw_b), RowVerdict::ValidSigned),
    ];
    let block = renewal::renew_members_pass(&fleet.root, &cfg, &rows, &SystemClock);
    assert_eq!(block["sent"], json!([fleet.gw_b]));
    assert_eq!(block["skipped"], json!({"error": 1}));
    assert!(spooled_renewals(&fleet.root, "gw-bad-row").is_empty());
    assert_eq!(spooled_renewals(&fleet.root, &fleet.gw_b).len(), 1);
}

// ---- CLI: gateway renew, fleet renew, fleet ls renewal (Task 7) ------------

use a2a::mesh::registry::{write_registry_env, FileRegistry, Registry};
use predicates::prelude::*;
use std::os::unix::fs::PermissionsExt;

fn cli(home: &A2aHome) -> assert_cmd::Command {
    let mut command = assert_cmd::Command::cargo_bin("a2a").unwrap();
    command
        .arg("--home")
        .arg(home.root())
        .env_remove("A2A_HOME")
        .env_remove("DATABASE_URL")
        .env("A2A_BROKER_DISABLE", "1");
    command
}

fn cli_json(home: &A2aHome, args: &[&str]) -> (i32, serde_json::Value, String) {
    let output = cli(home).arg("--json").args(args).output().unwrap();
    let stdout = String::from_utf8(output.stdout).unwrap();
    let stderr = String::from_utf8(output.stderr).unwrap();
    let value: serde_json::Value = serde_json::from_str(stdout.trim())
        .unwrap_or_else(|e| panic!("stdout is one JSON object ({e}): {stdout}\nstderr: {stderr}"));
    (output.status.code().unwrap(), value, stderr)
}

fn write_config(home: &A2aHome, toml: &str) {
    fs::write(home.root().join("config.toml"), toml).unwrap();
}

#[test]
fn gateway_renew_on_a_root_mints_and_installs_now() {
    let fleet = fleet();
    // A token with a full 90 days left (minted a minute ago, never in the future).
    let old = enroll_at(
        &fleet.root,
        &fleet.root,
        &TestClock::new(Utc::now() - Duration::seconds(60)),
    );
    let (code, out, stderr) = cli_json(&fleet.root, &["mesh", "gateway", "renew"]);
    assert_eq!(code, 0, "{out}\n{stderr}");
    assert_eq!(out["command"], "mesh gateway renew");
    let data = &out["data"];
    assert_eq!(data["renewed"], true, "{data}");
    assert_eq!(data["gateway_id"], old.gateway_id.as_str());
    let exp = data["exp"].as_i64().unwrap();
    assert!(exp > old.exp, "{data}");
    assert!(data["expires_at"].as_str().unwrap().starts_with(
        &chrono::DateTime::from_timestamp(exp, 0).unwrap().format("%Y-%m-%d").to_string()
    ));
    assert!(data["signed_at"].is_null(), "no registry.env -> no re-sign: {data}");
    let on_disk = keys::verify_gateway_token(
        &fleet.root,
        &old.gateway_id,
        &keys::gateway_public_key_b64(&fleet.root).unwrap(),
        &SystemClock,
    )
    .unwrap();
    assert_eq!(on_disk.exp, exp);
    assert_eq!(on_disk.key_epoch, old.key_epoch);

    // Human form, and the manual command ignores `token_renew_days = 0`.
    write_config(&fleet.root, "[mesh.gateway]\ntoken_renew_days = 0\n");
    let output = cli(&fleet.root)
        .args(["mesh", "gateway", "renew"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let line = String::from_utf8(output).unwrap();
    assert!(
        line.starts_with(&format!("renewed gateway token for {}; expires ", old.gateway_id))
            || line.starts_with(&format!(
                "gateway token for {} was minted this second and is already the newest; not renewed; expires ",
                old.gateway_id
            )),
        "{line}"
    );
}

#[test]
fn gateway_renew_in_the_same_second_as_the_current_token_reports_not_renewed() {
    let fleet = fleet();
    let cfg = cfg_for(&fleet.root);
    let at = TestClock::new(Utc::now() - Duration::hours(1));
    let old = enroll_at(&fleet.root, &fleet.root, &at);
    let before = token_bytes(&fleet.root);

    let same = a2a::commands::mesh_cmd::renew_self_now(&fleet.root, &cfg, &at).unwrap();
    assert!(!same.renewed, "a token minted this second cannot be strictly newer");
    assert_eq!(same.claims.exp, old.exp);
    assert_eq!(token_bytes(&fleet.root), before, "file untouched");

    let later = TestClock::new(at.now() + Duration::seconds(1));
    let next = a2a::commands::mesh_cmd::renew_self_now(&fleet.root, &cfg, &later).unwrap();
    assert!(next.renewed);
    assert_eq!(next.claims.exp, old.exp + 1);
}

#[test]
fn gateway_renew_on_a_member_is_refused_with_the_root_side_command() {
    let fleet = fleet();
    let before = token_bytes(&fleet.a);
    cli(&fleet.a)
        .args(["mesh", "gateway", "renew"])
        .assert()
        .code(2)
        .stderr(predicates::str::contains("GATEWAY_NOT_ROOT"))
        .stderr(predicates::str::contains(format!(
            "a2a mesh fleet renew {}",
            fleet.gw_a
        )));
    let (code, out, _) = cli_json(&fleet.a, &["mesh", "gateway", "renew"]);
    assert_eq!(code, 2);
    assert_eq!(out["error"]["code"], "GATEWAY_NOT_ROOT");
    assert_eq!(token_bytes(&fleet.a), before, "member token untouched");
}

/// `ingress_fleet` plus a `file:` registry shared by the root and B, holding
/// B's ValidSigned row (published by B's own `mesh gateway resign`).
fn registry_fleet() -> (Fleet, String, FileRegistry) {
    let (fleet, root_gw) = ingress_fleet();
    let registry_dir = fleet._tmp.path().join("registry");
    let registry = FileRegistry::new(&registry_dir);
    registry.init_schema().unwrap();
    let url = format!("file:{}", registry_dir.display());
    for home in [&fleet.root, &fleet.a, &fleet.b] {
        write_registry_env(home, &url).unwrap();
    }
    cli(&fleet.b).args(["mesh", "gateway", "resign"]).assert().success();
    (fleet, root_gw, registry)
}

fn fleet_ls_row(root: &A2aHome, gateway_id: &str) -> serde_json::Value {
    let (code, out, stderr) = cli_json(root, &["mesh", "fleet", "ls"]);
    assert_eq!(code, 0, "{out}\n{stderr}");
    out["data"]["rows"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["gateway_id"] == gateway_id)
        .cloned()
        .unwrap_or_else(|| panic!("no row for {gateway_id}: {out}"))
}

#[test]
fn fleet_renew_spools_a_note_writes_the_ledger_and_the_out_file() {
    let (fleet, _root_gw, _registry) = registry_fleet();
    let old = current_claims(&fleet, &fleet.b);
    let out_file = fleet._tmp.path().join("b-renewal.token");
    let (code, out, stderr) = cli_json(
        &fleet.root,
        &["mesh", "fleet", "renew", &fleet.gw_b, "--out", out_file.to_str().unwrap()],
    );
    assert_eq!(code, 0, "{out}\n{stderr}");
    assert_eq!(out["command"], "mesh fleet renew");
    let data = &out["data"];
    assert_eq!(data["sent"], true);
    assert_eq!(data["gateway_id"], fleet.gw_b.as_str());
    assert_eq!(data["token_path"], out_file.to_str().unwrap());
    let exp = data["exp"].as_i64().unwrap();
    assert!(exp > old.exp);
    assert!(data["expires_at"].is_string());

    let entry = renewal::ledger_load(&fleet.root, &fleet.gw_b).expect("ledger written");
    assert_eq!(entry.exp, exp);
    let spooled = spooled_renewals(&fleet.root, &fleet.gw_b);
    assert_eq!(spooled.len(), 1);
    assert_eq!(spooled_exp(&spooled[0]), exp);
    let mode = fs::metadata(&out_file).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);

    // The manual path: B installs the file with no guard bypassed.
    cli(&fleet.b)
        .args(["mesh", "gateway", "install-token", "--file", out_file.to_str().unwrap()])
        .assert()
        .success()
        .stderr(predicates::str::contains("bypassed guard").not());
    assert_eq!(current_claims(&fleet, &fleet.b).exp, exp);

    // Without --out: token_path is null.
    let (code, out, _) = cli_json(&fleet.root, &["mesh", "fleet", "renew", &fleet.gw_b]);
    assert_eq!(code, 0, "{out}");
    assert!(out["data"]["token_path"].is_null());
    assert_eq!(spooled_renewals(&fleet.root, &fleet.gw_b).len(), 1, "previous note withdrawn");
}

#[test]
fn fleet_renew_refuses_an_unknown_gateway_and_an_unsigned_row() {
    let (fleet, _root_gw, registry) = registry_fleet();
    let (code, out, _) = cli_json(&fleet.root, &["mesh", "fleet", "renew", "gw-nobody"]);
    assert_eq!(code, 9, "{out}");
    assert_eq!(out["error"]["code"], "RENEWAL_NOT_ELIGIBLE");
    assert!(out["error"]["message"].as_str().unwrap().contains("gw-nobody"));

    // A legacy unsigned row for A: the manual enroll path is the remedy.
    let row = live_row(&fleet, &fleet.a, &fleet.gw_a);
    tokio::runtime::Runtime::new()
        .unwrap()
        .block_on(registry.upsert_self(row))
        .unwrap();
    let (code, out, _) = cli_json(&fleet.root, &["mesh", "fleet", "renew", &fleet.gw_a]);
    assert_eq!(code, 9, "{out}");
    assert_eq!(out["error"]["code"], "RENEWAL_NOT_ELIGIBLE");
    assert!(out["error"]["message"].as_str().unwrap().contains("not_valid_signed"), "{out}");
    let remedy = out["error"]["remedy"].as_str().unwrap();
    assert!(
        remedy.contains(&format!("a2a mesh fleet enroll --gateway-id {} --pubkey", fleet.gw_a)),
        "{remedy}"
    );
    // The pubkey comes from the member itself, never from an unverified row.
    assert!(remedy.contains("--pubkey <b64> --out <file>"), "{remedy}");
    assert!(spooled_renewals(&fleet.root, &fleet.gw_a).is_empty());
    assert!(renewal::ledger_load(&fleet.root, &fleet.gw_a).is_none());

    // A member home cannot run it at all.
    let (code, out, _) = cli_json(&fleet.b, &["mesh", "fleet", "renew", &fleet.gw_a]);
    assert_ne!(code, 0, "{out}");
}

#[test]
fn fleet_renew_with_zero_window_still_works() {
    let (fleet, _root_gw, _registry) = registry_fleet();
    write_config(&fleet.root, "[mesh.gateway]\ntoken_renew_days = 0\n");
    assert_eq!(cfg_for(&fleet.root).mesh.gateway.token_renew_days, 0);
    let (code, out, stderr) = cli_json(&fleet.root, &["mesh", "fleet", "renew", &fleet.gw_b]);
    assert_eq!(code, 0, "{out}\n{stderr}");
    assert_eq!(out["data"]["sent"], true);
    assert_eq!(spooled_renewals(&fleet.root, &fleet.gw_b).len(), 1);
}

#[test]
fn fleet_ls_shows_sent_then_installed() {
    let (fleet, _root_gw, _registry) = registry_fleet();
    // Before any renewal: JSON null, human dash.
    assert!(fleet_ls_row(&fleet.root, &fleet.gw_b)["renewal"].is_null());
    let human = cli(&fleet.root)
        .args(["mesh", "fleet", "ls"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let human = String::from_utf8(human).unwrap();
    assert!(human.lines().next().unwrap().ends_with(" renewal=—"), "{human}");

    let out_file = fleet._tmp.path().join("b.token");
    let (code, out, _) = cli_json(
        &fleet.root,
        &["mesh", "fleet", "renew", &fleet.gw_b, "--out", out_file.to_str().unwrap()],
    );
    assert_eq!(code, 0, "{out}");
    let exp = out["data"]["exp"].as_i64().unwrap();
    let today = Utc::now().format("%Y-%m-%d").to_string();

    let row = fleet_ls_row(&fleet.root, &fleet.gw_b);
    assert_eq!(row["renewal"]["state"], "sent", "{row}");
    assert_eq!(row["renewal"]["exp"], exp);
    assert!(row["renewal"]["sent_at"].is_string());
    assert!(row["renewal"]["delivered_at"].is_null());
    let human = cli(&fleet.root)
        .args(["mesh", "fleet", "ls"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let human = String::from_utf8(human).unwrap();
    assert!(human.contains(&format!(" renewal=sent {today}")), "{human}");

    // B installs the token; install-token re-signs B's row with it.
    cli(&fleet.b)
        .args(["mesh", "gateway", "install-token", "--file", out_file.to_str().unwrap()])
        .assert()
        .success();
    let row = fleet_ls_row(&fleet.root, &fleet.gw_b);
    assert_eq!(row["renewal"]["state"], "installed", "{row}");
    assert_eq!(row["renewal"]["exp"], exp);
    let human = cli(&fleet.root)
        .args(["mesh", "fleet", "ls"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let human = String::from_utf8(human).unwrap();
    assert!(human.contains(&format!(" renewal=installed {today}")), "{human}");
}
