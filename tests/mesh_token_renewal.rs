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
