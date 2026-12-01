# Gateway Token Renewal, Degraded Start, Terminal Directive Refusal — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Gateway enrollment tokens renew themselves (root for itself, root for members over the mesh), an expired token degrades the daemon instead of crash-looping it, and a refused directive is terminal.

**Architecture:** A new `src/mesh/renewal.rs` owns the renewal vocabulary (ledger, note, due-check, self-renew, member pass). `keys.rs` gains a guarded install that checks issuer role and "strictly newer" before writing `gw.token`. The gateway daemon gains a degraded pre-phase, a self-renew timer and a member-renewal step inside the anti-entropy tick; `notes_wire::receive_note` gains a `token_renewal` branch. Part 2 removes a refused directive's pending file after its outcome is spooled.

**Tech Stack:** Rust 2021, tokio, clap 4, serde, ed25519-dalek (all existing; no new dependencies).

**Spec:** `docs/superpowers/specs/2026-12-01-gateway-token-renewal-design.md` (approved; read it before any task).

**Compatible with:** devloop skill v0.1+

**Beads:** `a2a-edo` (Tasks 1–8, 10, 11), `a2a-dgz` (Task 9).

## Global Constraints

- Never run `cargo fmt`. The repo is not rustfmt-clean; match surrounding style by hand.
- Commit with `git commit --no-verify` (the bd pre-commit hook hangs).
- `cargo clippy --all-targets 2>&1 | grep -c '^warning'` must print `8` after every task.
- Never stage `.beads/issues.jsonl` (another session owns it). Before every commit: `git restore --staged .beads/issues.jsonl 2>/dev/null; git status --short` and stage only the files the task names. Leave `docs/scratchpad/` untracked.
- No new crates. No new network path: renewals ride `notes_wire::spool_note`.
- `gw.token` is written only by `keys::install_gateway_token_guarded` (and the pre-existing `ensure_gateway_token` first-mint on a root).
- Token validity stays `issued_at + 90 days`; a renewal keeps the gateway's current `key_epoch` and public key.
- Wire refusal code for a refused renewal is the plain `ingress_refused`; detail stays in the local `gateway.jsonl`.
- Do not add the new CLI-only error codes (`TOKEN_ISSUER_RETIRED`, `TOKEN_NOT_NEWER`, `GATEWAY_NOT_ROOT`) to `broker::wire::KNOWN_CODES` (stays `[&str; 83]`), matching `REGISTRY_SET_EMPTY`. If a pin test disagrees, count, do not assume.
- Length pins that change in this plan, and only these: `config::MESH_GATEWAY_FIELDS` 15 → 16 (Task 2); doctor `CHECK_IDS` 17 → 18 in `tests/cmd_doctor.rs`, `tests/sync_e2e.rs` and the doctor unit pin (Task 8).
- Tests that need a token "inside the window" mint the ORIGINAL token with a past clock (`TestClock::new(Utc::now() - Duration::days(61))` → 29 days left; `- Duration::days(91)` → expired). Never mint with a future clock: `verify_token` rejects tokens issued in the future.
- Known load-sensitive flakes (re-run in isolation before believing a failure): `cmd_gc`, `admission`, `cmd_verify`, `cmd_follow`, `elevation`, `auto_review`, `templates`, `owner_scope`, `fleet_smoke`, `mesh_routing`, `cmd_broker`.
- Per-task gate (run before each commit): `cargo test --lib mesh:: && cargo test --test <the task's test files> && cargo clippy --all-targets 2>&1 | grep -c '^warning'`.
- Nothing in Tasks 1–10 touches `~/.a2a`, the production Neon registry, or the live gateway. Tests use temp homes and `file://` registries only. Task 11 is the only task that acts on the live gateway, and only through the designed self-renew path.

## Review Focus

1. **An older or replayed renewal arrives after a newer token is installed** → the file on disk must be untouched and the sender must stop re-sending (`TOKEN_NOT_NEWER`, acked `ingress_refused`). Tests: Task 1 Step 1 (`auto_guard_refuses_a_token_that_is_not_newer…`), Task 4 Step 1 (`a_replayed_older_renewal_is_refused…`).
2. **The registry is unreachable when the root self-renews** → the token still lands on disk; the row re-sign is best-effort. Test: Task 3 Step 1 (`self_renew_succeeds_on_a_home_with_no_registry_env`).
3. **A member is offline for weeks** → the root must not pile up renewal notes or mint daily. Test: Task 5 Step 1 (`a_second_pass_inside_the_cooldown_mints_nothing…`, `a_new_mint_withdraws_the_previous_unsent_note`).
4. **A corrupt or half-written ledger file** → treated as "no ledger entry", never a loop-killing error. Test: Task 3 Step 1 (`a_corrupt_ledger_file_reads_as_absent`).
5. **`a2a mesh gateway run --daemon` with an expired token on a member** → the parent must report the degraded child as started instead of timing out after 5 s. Test: Task 6 Step 1 (`daemon_parent_reports_a_degraded_child_as_started`).

Also pinned: `token_renew_days = 0` disables automatic renewal but not the manual commands (Task 3, Task 5, Task 7).

---

### Task 1: Guarded token install

**Acceptance Criteria (CLI-observable):**
- `a2a mesh gateway install-token --file <older-valid-token>` on a member home exits 0, installs it, and prints a warning on stderr containing `bypassed guard: not_newer`.
- `cargo test --test mesh_keys guarded` exits 0 with the six new tests passing.
- After a refused `InstallGuard::Auto` install, `mesh/gateway/gw.token` is byte-identical to before.

**Verify via:** cli

**Files:**
- Modify: `src/mesh/keys.rs` (around `install_gateway_token`, line ~695)
- Modify: `src/commands/mesh_cmd.rs` (`MeshGatewayCmd::InstallToken`, line ~1379)
- Test: `tests/mesh_keys.rs`

**Interfaces:**
- Produces:
  ```rust
  #[derive(Clone, Copy, Debug, PartialEq, Eq)]
  pub enum InstallGuard { Auto, Manual }
  #[derive(Clone, Debug)]
  pub struct GuardedInstall { pub claims: TokenClaims, pub issuer_role: RootRole, pub bypassed: Vec<&'static str> }
  pub fn install_gateway_token_guarded(home: &A2aHome, token: &str, clock: &dyn Clock, guard: InstallGuard) -> Result<GuardedInstall, AppError>;
  // unchanged signature, now a thin wrapper over Guard::Manual returning .claims:
  pub fn install_gateway_token(home: &A2aHome, token: &str, clock: &dyn Clock) -> Result<TokenClaims, AppError>;
  ```
- Error codes (both `ExitCode::Precondition`): `TOKEN_ISSUER_RETIRED` (issuer role is `Prev`), `TOKEN_NOT_NEWER` (`claims.exp <= current exp`).
- `bypassed` values: `"issuer_retired"`, `"not_newer"` (Manual only; always empty for Auto).

- [x] **Step 1: Write the failing tests** in `tests/mesh_keys.rs` (reuse that file's existing root/joiner fixture helpers):

  - `auto_guard_installs_a_newer_token_from_the_current_root` — joiner holds a token minted 61 days ago; mint a fresh one now; `Auto` returns `Ok`, `issuer_role == RootRole::Current`, `bypassed.is_empty()`, file now holds the new token.
  - `auto_guard_refuses_a_token_that_is_not_newer_and_leaves_the_file_untouched` — joiner holds a fresh token; offer the 61-day-old one; `err.code == "TOKEN_NOT_NEWER"`; file bytes unchanged. Also offer the SAME token again → `TOKEN_NOT_NEWER`.
  - `auto_guard_accepts_when_the_current_token_is_expired_or_missing` — current token minted 91 days ago (and a second case: `gw.token` deleted); fresh token installs.
  - `auto_guard_refuses_a_prev_root_signed_token` — use the rotation fixtures already in this file / `tests/mesh_rotation.rs` (stage → promote so the old root is `Prev`); a token signed by the old key → `TOKEN_ISSUER_RETIRED`, file untouched. A token signed with `RootSigner::Next` before promote → `Ok` with `issuer_role == RootRole::Next`.
  - `manual_guard_installs_an_older_token_and_names_the_bypassed_guard` — `Manual` with the older token → `Ok`, `bypassed == vec!["not_newer"]`.
  - `guarded_install_keeps_todays_identity_checks` — token for another gateway id → `TOKEN_MISMATCH`-family code exactly as `install_gateway_token` returns today, under both guards.

- [x] **Step 2: Run** `cargo test --test mesh_keys guard` → FAIL (unresolved `InstallGuard`).

- [x] **Step 3: Implement.** In `install_gateway_token_guarded`: keep today's checks in today's order, but use `verify_token_with_issuer` (returns `(claims, issuer_fpr)`) and `RootSet::role_of(&issuer_fpr)` for the role. Read the current `exp` with `gateway_token(home)` + `verify_token_no_clock`; any failure to read or verify the current token means "no current exp". Evaluate both guards BEFORE `write_string_0600`; under `Auto` return the error, under `Manual` push to `bypassed`.

- [x] **Step 4: CLI warning.** `InstallToken` calls the guarded form with `InstallGuard::Manual`; for each entry in `bypassed` print `a2a: warning: bypassed guard: <name> (manual install)` to stderr (also in `--json` mode; add `"bypassed": [...]` to the JSON data).

- [x] **Step 5: Run** `cargo test --test mesh_keys && cargo test --test mesh_enroll && cargo test --lib mesh::keys` → PASS; clippy count 8.

- [x] **Step 6: Commit**
  ```bash
  git add src/mesh/keys.rs src/commands/mesh_cmd.rs tests/mesh_keys.rs
  git commit --no-verify -m "keys: guarded token install — issuer role + strictly-newer checked before the write (a2a-edo)"
  ```

---

### Task 2: `[mesh.gateway] token_renew_days`

**Acceptance Criteria (CLI-observable):**
- `a2a config show --origin` lists `mesh.gateway.token_renew_days = 30` with origin `default`.
- With `A2A_MESH_GATEWAY_TOKEN_RENEW_DAYS=0` set, the same command shows `0` with an env origin.

**Verify via:** cli

**Files:**
- Modify: `src/config.rs` (`MESH_GATEWAY_FIELDS` → `[&str; 16]`, append `"token_renew_days"` LAST; `MeshGatewayConfig.token_renew_days: u64`; `DEFAULT_MESH_GATEWAY_TOKEN_RENEW_DAYS: u64 = 30`; the toml match arm ~line 1490 and the env match arm ~line 1899)
- Modify: `src/mesh/gateway/mod.rs` (the field-list unit test ~line 2716), `tests/mesh_gateway_lifecycle.rs:17-33`, `tests/config_layering.rs` (~line 480) — add the field to each pinned list
- Test: `tests/config_layering.rs`

**Interfaces:**
- Produces: `cfg.mesh.gateway.token_renew_days: u64` (default 30; 0 = automatic renewal off).

- [x] **Step 1: Failing test** in `tests/config_layering.rs`: `token_renew_days_defaults_to_30_and_layers_from_toml_and_env` — default 30; `[mesh.gateway] token_renew_days = 45` in config.toml → 45; env `A2A_MESH_GATEWAY_TOKEN_RENEW_DAYS=0` → 0.
- [x] **Step 2: Run** `cargo test --test config_layering token_renew` → FAIL.
- [x] **Step 3: Implement** following the `rotation_soak_secs` field exactly (every place it appears).
- [x] **Step 4: Run** `cargo test --test config_layering && cargo test --test mesh_gateway_lifecycle mesh_gateway_config_surface && cargo test --lib config:: && cargo test --test cli_contract` → PASS; clippy 8.
- [x] **Step 5: Commit** `git add src/config.rs src/mesh/gateway/mod.rs tests/config_layering.rs tests/mesh_gateway_lifecycle.rs && git commit --no-verify -m "config: mesh.gateway.token_renew_days (default 30, 0 disables) (a2a-edo)"`

---

### Task 3: `renewal.rs` — ledger, note, due-check, self-renew

**Acceptance Criteria (CLI-observable):**
- `cargo test --lib mesh::renewal` exits 0 with the tests below passing.
- `cargo test --test mesh_token_renewal self_renew` exits 0.

**Verify via:** cli

**Files:**
- Create: `src/mesh/renewal.rs`; register `pub mod renewal;` in `src/mesh/mod.rs`
- Modify: `src/mesh/gateway/notes_wire.rs` (add `withdraw_spooled`)
- Create: `tests/mesh_token_renewal.rs` (copy the `fleet()` / `enroll()` / `cfg_for()` / `deliver()` helpers from `tests/mesh_command_acceptance.rs`; add `enroll_at(root, joiner, clock)` that mints with a supplied clock)

**Interfaces:**
- Consumes: `keys::install_gateway_token_guarded`, `InstallGuard` (Task 1); `cfg.mesh.gateway.token_renew_days` (Task 2).
- Produces:
  ```rust
  pub const TOKEN_RENEWAL_KIND: &str = "token_renewal";
  pub const TOKEN_RENEWAL_PEER: &str = "user:mesh-token";
  pub const MINT_COOLDOWN_SECS: i64 = 7 * 86_400;

  #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
  pub struct RenewalLedgerEntry { pub gateway_id: String, pub exp: i64, pub issued_at: i64,
      pub sent_at: DateTime<Utc>, #[serde(default)] pub delivered_at: Option<DateTime<Utc>> }
  pub fn ledger_path(home: &A2aHome, gateway_id: &str) -> PathBuf;      // mesh/renewals/<gateway_id>.json
  pub fn ledger_load(home: &A2aHome, gateway_id: &str) -> Option<RenewalLedgerEntry>; // missing OR corrupt => None
  pub fn ledger_save(home: &A2aHome, entry: &RenewalLedgerEntry) -> Result<(), AppError>; // dir 0700, atomic write
  pub fn ledger_mark_delivered(home: &A2aHome, gateway_id: &str, exp: i64, now: DateTime<Utc>);  // no-op unless entry.exp == exp

  pub fn days_remaining(exp: i64, now: DateTime<Utc>) -> i64;  // same rounding as gateway::token_days_remaining
  pub fn is_root_home(home: &A2aHome) -> bool;                  // mesh/fleet/root.key exists
  pub fn renewal_note_id(gateway_id: &str, exp: i64) -> String; // "token-renewal-<gateway_id>-<exp>"
  pub fn renewal_note(claims: &TokenClaims, token: &str, now: DateTime<Utc>) -> Note;
  pub fn renewal_token(note: &Note) -> Option<&str>;            // refs.token_renewal.token

  /// Root only. `force` ignores the window. Ok(None) = not a root, auto-renew disabled (and !force), or not due.
  pub fn self_renew(home: &A2aHome, cfg: &Config, clock: &dyn Clock, force: bool) -> Result<Option<TokenClaims>, AppError>;
  ```
  and in `notes_wire.rs`: `pub fn withdraw_spooled(home: &A2aHome, to_gateway: &str, kind: &str) -> Result<usize, AppError>` (deletes still-spooled outbound notes of that kind for that gateway; returns the count).
- `renewal_note` shape (spec "Vocabulary"): `note_id = Some(renewal_note_id(..))`, `from = to = TOKEN_RENEWAL_PEER`, `kind = TOKEN_RENEWAL_KIND`, `text = ""`, `refs = {"token_renewal": {"token": <envelope>, "exp": <i64>, "key_epoch": <u64>}}`, `extra` empty. The gateway ids travel on the `SpooledNote` envelope (`from_gateway`, `to_gateway`), as for directive outcomes.
- `self_renew` is due when: the local token is missing, unreadable, unverifiable (`verify_token_no_clock` fails) or `days_remaining(exp, now) <= token_renew_days`. It mints with `enroll_gateway_token_at_epoch(home, self_id, self_pubkey, current_epoch_or_0, clock)` and installs through `InstallGuard::Auto`. It does NOT re-sign the registry row (callers do). `token_renew_days == 0 && !force` → `Ok(None)`.

- [x] **Step 1: Failing tests.**
  Unit (`src/mesh/renewal.rs` `#[cfg(test)]`):
  - `days_remaining_rounds_like_the_gateway_health_block` — exp = now+1s → 1; now+86_400 → 1; now+86_401 → 2; now−1 → −1.
  - `ledger_round_trips_and_a_corrupt_ledger_file_reads_as_absent` — save/load equal; write `{not json` to the path → `ledger_load` is `None`.
  - `ledger_mark_delivered_only_matches_the_same_exp`.
  - `renewal_note_carries_the_token_in_refs_and_has_empty_text` — assert every field listed above, and `renewal_token(&note) == Some(token)`.

  Integration (`tests/mesh_token_renewal.rs`):
  - `self_renew_on_a_root_inside_the_window_installs_a_fresh_90_day_token` — root home whose own token was minted 61 days ago; `self_renew(.., false)` → `Some(claims)`, `claims.exp > old exp`, `verify_gateway_token` passes, `key_epoch` unchanged.
  - `self_renew_is_a_no_op_outside_the_window_and_on_a_member` — fresh root token → `None`; member home (no `root.key`) with a 29-day token → `None`, file untouched.
  - `self_renew_heals_an_expired_root_token` — minted 91 days ago → `Some`.
  - `self_renew_with_zero_window_is_off_unless_forced` — `token_renew_days = 0`, 29-day token → `None`; `force = true` → `Some`.
  - `self_renew_succeeds_on_a_home_with_no_registry_env` (Review Focus 2).
  - `withdraw_spooled_removes_only_notes_of_that_kind` — spool one `token_renewal` and one plain note to the same gateway; withdraw returns 1; the plain note is still deliverable.

- [x] **Step 2: Run** `cargo test --lib mesh::renewal; cargo test --test mesh_token_renewal` → FAIL (module missing).
- [x] **Step 3: Implement** the interfaces above. `withdraw_spooled` iterates `note_paths(&outbound_dir(home, to_gateway))`, `read_spooled`, removes matches, and logs one `log_note_action(.., "withdrawn")` per removal.
- [x] **Step 4: Run** the two commands again → PASS; clippy 8.
- [x] **Step 5: Commit** `git add src/mesh/renewal.rs src/mesh/mod.rs src/mesh/gateway/notes_wire.rs tests/mesh_token_renewal.rs && git commit --no-verify -m "mesh: renewal module — ledger, renewal note, root self-renew (a2a-edo)"`

---

### Task 4: Member ingress — install a pushed renewal

**Acceptance Criteria (CLI-observable):**
- `cargo test --test mesh_token_renewal ingress` exits 0.
- After a delivered renewal, the member's `mesh/gateway/gateway.jsonl` contains a row with `"kind":"token_renewed"` and no file appears under the member's `mesh/peers/**/inbox` for it.
- `cargo test --test mesh_gateway_expose token_change` exits 0 (row re-signed on the next publisher tick after a token change).

**Verify via:** cli

**Files:**
- Modify: `src/mesh/gateway/notes_wire.rs` (`receive_note` branch; `handle_ack` delivered hook)
- Modify (only if Step 1's publisher test fails): `src/mesh/gateway/expose.rs` (`ExposurePublisher::tick`)
- Test: `tests/mesh_token_renewal.rs`, `tests/mesh_gateway_expose.rs`

**Interfaces:**
- Consumes: `renewal::{TOKEN_RENEWAL_KIND, renewal_token, ledger_mark_delivered}`, `keys::install_gateway_token_guarded(.., InstallGuard::Auto)`.
- Produces: gateway.jsonl rows —
  member on success: `{"ts","kind":"token_renewed","self":false,"exp":<i64>,"from_gateway":<id>}` (via `super::append_gateway_row`);
  member on refusal: the existing note row shape with `"action":"ingress_refused"` plus `"reason":<error code or "malformed">`;
  root on delivered ack: ledger `delivered_at` set.

- [x] **Step 1: Failing tests** (`tests/mesh_token_renewal.rs`, file-layer transport via `deliver()`):
  - `ingress_installs_a_root_minted_renewal_and_acks_delivered` — B holds a 29-day token. Root home (also a gateway: give the `root` home an identity + its own token) mints for B with `enroll_gateway_token_at_epoch`, spools `renewal_note` to B, `deliver(root → B).delivered == 1`. Assert: B's `gw.token` is the new token; B's gateway.jsonl has one `token_renewed` row with `self == false` and the new `exp`; no `*.note.json` anywhere under B's `mesh/peers`; a second `deliver` of a re-spooled copy reports `duplicates == 1`.
  - `ingress_refuses_a_renewal_minted_for_another_gateway` — token minted for A delivered to B → `rejected == 1`, B's token unchanged, B's gateway.jsonl has `action == "ingress_refused"` with a `reason`, and the root's spool file is archived under `rejected` (not left to retry).
  - `a_replayed_older_renewal_is_refused_and_the_newer_token_stays` (Review Focus 1) — install renewal #2 first, then deliver renewal #1 (lower `exp`, different note id) → rejected, reason `TOKEN_NOT_NEWER`, file still #2.
  - `ingress_refuses_a_renewal_note_with_no_token_in_refs` → rejected, reason `malformed`.
  - `ingress_delivered_ack_stamps_the_root_ledger` — root saved a ledger entry for B before spooling; after `deliver`, `ledger_load(root, gw_b).delivered_at.is_some()`.

  `tests/mesh_gateway_expose.rs`: `a_token_change_on_disk_is_re_signed_on_the_next_tick` — drive `ExposurePublisher::tick` once (resigned), replace `gw.token` with a newer token for the same identity, tick again inside `row_resign_secs` → `tick.resigned == true` and the stored row's `row_token` equals the new token.

- [x] **Step 2: Run** → FAIL.
- [x] **Step 3: Implement the `receive_note` branch** immediately after the `validate_note_ingress` block and before the `directive::DIRECTIVE_KIND` branch, exactly as the spec's "Member side (ingress)" pseudocode: on `Ok` → `remember_delivered`, append the `token_renewed` row, `log_note_action(.., "delivered")`, return `NoteAck::Delivered`; on any error or a missing token → log the refusal row with its reason and return `NoteAck::Rejected { code: "ingress_refused" }`. The note is never written to an inbox. Do not call any async/registry code here (this runs inside the link session); the row re-sign is the publisher's job (Step 5).
- [x] **Step 4: `handle_ack`** — in the `"delivered"` arm, when `envelope.note.kind == TOKEN_RENEWAL_KIND`, call `renewal::ledger_mark_delivered(sender, &envelope.to_gateway, <refs.token_renewal.exp>, Utc::now())`.
- [x] **Step 5: Publisher.** If `a_token_change_on_disk_is_re_signed_on_the_next_tick` already passes (the candidate `RowMsg.row_token_sha256` differs from `last_signed_msg`), change nothing. Otherwise make `tick` treat a `row_token_sha256` different from `last_signed_msg`'s as a forced re-sign.
- [x] **Step 6: Run** `cargo test --test mesh_token_renewal && cargo test --test mesh_gateway_expose && cargo test --test mesh_gateway_notes && cargo test --test mesh_command_acceptance && cargo test --lib mesh::` → PASS; clippy 8.
- [x] **Step 7: Commit** `git add src/mesh/gateway/notes_wire.rs src/mesh/gateway/expose.rs tests/mesh_token_renewal.rs tests/mesh_gateway_expose.rs && git commit --no-verify -m "gateway: install a root-pushed token renewal at ingress; ledger learns delivery (a2a-edo)"`

---

### Task 5: Root renews members — the pass and its wiring

**Acceptance Criteria (CLI-observable):**
- `cargo test --test mesh_token_renewal members` exits 0.
- `cargo test --lib observe::normalize::health` exits 0 with a new test showing a `renewal` block is forwarded.
- On a root test home, after one pass over a due ValidSigned row, `mesh/renewals/<gateway_id>.json` exists and one `*.note.json` of kind `token_renewal` sits in the outbound spool for that gateway.

**Verify via:** cli

**Files:**
- Modify: `src/mesh/renewal.rs` (member functions)
- Modify: `src/mesh/gateway/mod.rs` (`GatewayHealth.renewal`, `LoopEvent::Renewal`, anti-entropy step, both `match event` sites at ~1182 and ~1839)
- Modify: `src/observe/normalize/health.rs` (forward the `renewal` block)
- Test: `tests/mesh_token_renewal.rs`, unit test in `src/observe/normalize/health.rs`

**Interfaces:**
- Consumes: Task 3 items; `registry::{GatewayRow, staleness, RegistryStaleness}`, `row_sig::RowVerdict`, `notes_wire::{spool_note, withdraw_spooled}`.
- Produces:
  ```rust
  #[derive(Clone, Debug, PartialEq, Eq)]
  pub enum MemberRenewal { Sent { exp: i64 }, Skipped(&'static str) }
  /// Skip reasons, exactly: "self", "revoked", "not_valid_signed", "stale", "token_unverifiable", "not_due", "cooldown".
  /// `force` (the manual CLI) bypasses "not_due" and "cooldown" only.
  pub fn renew_member(home: &A2aHome, cfg: &Config, self_gateway: &str, row: &GatewayRow, verdict: RowVerdict,
                      clock: &dyn Clock, force: bool, token_out: Option<&mut String>) -> Result<MemberRenewal, AppError>;
  /// One pass over discover() output. Never returns Err for a single bad row: a per-row error is counted under skipped["error"].
  pub fn renew_members_pass(home: &A2aHome, cfg: &Config, rows: &[(GatewayRow, RowVerdict)], clock: &dyn Clock) -> serde_json::Value;
  ```
- `renew_members_pass` return value (the health `renewal` block): on a member home `{"role":"member"}`; on a root `{"role":"root","checked":N,"due":[ids],"sent":[ids],"skipped":{reason:count}}`. When `token_renew_days == 0` on a root: `{"role":"root","disabled":true}` and nothing is minted.
- `GatewayHealth` gains `#[serde(default)] pub renewal: Option<Value>`; `LoopEvent::Renewal(Value)` sets it (merging, so a `self_renewed_at` key written by Task 6 survives a later pass).

- [x] **Step 1: Failing tests** (`tests/mesh_token_renewal.rs`; build `(GatewayRow, RowVerdict)` inputs by hand — copy the `mesh_gateway_row` shape from `tests/common/mod.rs:345`, with `row_token = Some(<member's current token>)` and `last_heartbeat = now`):
  - `members_pass_renews_a_due_valid_signed_active_row` — B has 29 days; pass returns `sent == [gw_b]`, `due == [gw_b]`; ledger written with `exp` 90 days out and the row's `key_epoch`; exactly one spooled `token_renewal` note; delivering it to B installs it (end to end with Task 4).
  - `members_pass_skips_by_reason` — one row each: self (`"self"`), `RowVerdict::Unsigned{stripped:false}` (`"not_valid_signed"`), `last_heartbeat` 3×heartbeat+1 s ago (`"stale"`), `RowVerdict::Revoked` (`"revoked"`), `row_token = Some("garbage")` (`"token_unverifiable"`), fresh 90-day token (`"not_due"`). Assert `skipped` counts each reason once and nothing is spooled.
  - `a_second_pass_inside_the_cooldown_mints_nothing` (Review Focus 3) — run the pass twice; second pass: `skipped["cooldown"] == 1`, still one spooled note, ledger unchanged.
  - `a_new_mint_withdraws_the_previous_unsent_note` — rewrite the ledger's `sent_at` to 8 days ago, run again → still exactly ONE spooled renewal note for B, and it is the newer one.
  - `members_pass_on_a_member_home_reports_role_member`; `members_pass_with_zero_window_is_disabled`.
  - `renew_member_force_ignores_window_and_cooldown_and_returns_the_token` — fresh 90-day row, `force = true`, `token_out = Some(&mut s)` → `Sent`, `s` is the envelope.
  - `one_bad_row_does_not_stop_the_pass` — a row whose `row_token` verifies but whose `pubkey_b64` claim is replaced by an invalid-length key (mint fails) sits before a good due row → good row still `sent`, `skipped["error"] == 1`.

  Unit test in `src/observe/normalize/health.rs`: a health JSON with `"renewal":{"role":"root","checked":2}` yields a block named `"renewal"` carrying that object.

- [x] **Step 2: Run** → FAIL.
- [x] **Step 3: Implement `renew_member`** in the spec's order (root side steps 1–5): qualify → verify `row_token` with `verify_token_no_clock` against `RootSet::load(home)` → window → ledger cooldown (`ledger.exp > claims.exp && now - sent_at < MINT_COOLDOWN_SECS`) → mint `enroll_gateway_token_at_epoch(home, &claims.gateway_id, &claims.pubkey_b64, claims.key_epoch, clock)` → `withdraw_spooled(home, gateway_id, TOKEN_RENEWAL_KIND)` → `spool_note(home, cfg, self_gateway, gateway_id, renewal_note(..))` → `append_gateway_row({"ts","kind":"token_renewal_sent","gateway_id","exp"})` → `ledger_save`. Staleness uses `registry::staleness(row.last_heartbeat, now, cfg.mesh.gateway.registry_heartbeat_secs)`.
- [x] **Step 4: Wire it.** In `anti_entropy_loop`, inside the `Ok(rows)` arm after `refresh_registry_cache`, run `renew_members_pass` on `tokio::task::spawn_blocking` (clone home/config/rows) and send `LoopEvent::Renewal(block)`. A join error is logged and ignored; it must never return `Err` from the loop.
- [x] **Step 5: Plane.** Add a `renewal` block to `src/observe/normalize/health.rs` next to `"rotation"` using the same helper (the health object carries `renewal` directly).
- [x] **Step 6: Run** `cargo test --test mesh_token_renewal && cargo test --lib observe:: && cargo test --test cmd_observe && cargo test --test observe_readonly && cargo test --test mesh_gateway_lifecycle` → PASS; clippy 8.
- [x] **Step 7: Commit** `git add src/mesh/renewal.rs src/mesh/gateway/mod.rs src/observe/normalize/health.rs tests/mesh_token_renewal.rs && git commit --no-verify -m "gateway: root renews due members on the anti-entropy tick; renewal health block (a2a-edo)"`

---

### Task 6: Degraded start, self-renew timer, lifecycle re-read

**Acceptance Criteria (CLI-observable):**
- On a member home with an expired token, `a2a mesh gateway run` stays running; `a2a --json mesh gateway status` exits 0 with `data.health.state == "degraded"` and `data.health.escalation.kind == "token_expired"`; writing a valid token to `mesh/gateway/gw.token` flips `state` to `"running"` without a restart.
- On a root home with an expired token, `a2a mesh gateway run` reaches `state == "running"` by itself and `gateway.jsonl` contains `"kind":"token_renewed"` with `"self":true`.
- A home whose token names another gateway still exits non-zero with `GATEWAY_TOKEN_MISMATCH` on stderr.

**Verify via:** cli

**Files:**
- Modify: `src/mesh/gateway/mod.rs` (`run`, `run_daemon_parent`, `supervise`)
- Test: `tests/mesh_gateway_lifecycle.rs`

**Interfaces:**
- Consumes: `renewal::self_renew`, `renewal::is_root_home`, `keys::verify_gateway_token`.
- Produces:
  - `health.state == "degraded"`; `health.escalation == {"kind":"token_expired"|"token_invalid","code":<GATEWAY_TOKEN_EXPIRED|GATEWAY_TOKEN_INVALID>,"exp":<i64|null>,"remedy":<string>}`. (`token_invalid` for `GATEWAY_TOKEN_INVALID` is this plan's refinement of the spec's single kind.)
  - Remedy strings: root → ``run `a2a mesh gateway renew` ``; member → ``ask the fleet root to run `a2a mesh fleet renew <gateway-id> --out <file>`, then run `a2a mesh gateway install-token --file <file>` here``.
  - gateway.jsonl rows: `{"ts","kind":"token_expired","code","exp"}` once on entering degraded; `{"ts","kind":"token_recovered"}` on leaving; `{"ts","kind":"token_renewed","self":true,"exp"}` on every self-renewal.
  - `health.renewal.self_renewed_at` (RFC 3339) merged into the `renewal` block after a self-renewal.
  - Test knobs (env, milliseconds): `A2A_TEST_MESH_GATEWAY_TOKEN_RECHECK_MS` (default 60 000: degraded retry AND running-state lifecycle re-read), `A2A_TEST_MESH_GATEWAY_SELF_RENEW_MS` (default 21 600 000 = 6 h).

- [x] **Step 1: Failing tests** in `tests/mesh_gateway_lifecycle.rs` (use `spawn_gateway`, `prepare_gateway_home`, and a new `prepare_member_home(home, registry_dir, root_home)` that copies `root.pub` + writes `registry.env` and installs a token minted by the root home with a given clock). All set `A2A_TEST_MESH_GATEWAY_TOKEN_RECHECK_MS=200`:
  - Replace `gateway_startup_refuses_expired_token` with `a_member_with_an_expired_token_starts_degraded_and_recovers_when_a_token_lands` — spawn; within 5 s health file shows `state == "degraded"`, `escalation.kind == "token_expired"`, remedy contains `a2a mesh fleet renew`; `a2a mesh gateway status` exits 0; registry dir has NO row for this gateway (no loops ran); gateway.jsonl has exactly one `token_expired` row after 1 s (not one per retry). Then write a fresh root-minted token to `gw.token`; within 5 s `state == "running"`, `escalation` is null, a `token_recovered` row exists, and a registry row appears. SIGTERM → exits 0.
  - `a_root_with_an_expired_token_heals_itself_at_start` — root home, own token minted 91 days ago; spawn; within 5 s `state == "running"`, `token_renewed` row with `self == true`, `days_remaining == 90`.
  - `a_running_root_self_renews_inside_the_window` — token minted 61 days ago, `A2A_TEST_MESH_GATEWAY_SELF_RENEW_MS=300`; within 5 s `days_remaining == 90`, one `token_renewed` row (and not a second one over the next second), `health.renewal.self_renewed_at` set.
  - `a_manual_install_is_noticed_without_a_restart` — member with a 29-day token running normally (`token_expiry_warning == "T-30"`); overwrite `gw.token` with a fresh one; within 5 s health `days_remaining == 90` and warning null, same pid.
  - `a_degraded_gateway_stops_cleanly_on_sigterm` — expired member; SIGTERM while degraded → exit 0, pidfile and lock removed.
  - `daemon_parent_reports_a_degraded_child_as_started` (Review Focus 5) — `daemon_gateway_cmd(..).args(["mesh","gateway","run","--daemon"])` on the expired member → success, JSON `started == true` and `degraded == true`; then `mesh gateway stop`.
  - Keep `GATEWAY_TOKEN_MISMATCH` / `GATEWAY_FLEET_MISMATCH` startup tests unchanged and passing (still exit non-zero).
  - Change the existing invalid-token startup test (~line 677) to expect degraded with `escalation.kind == "token_invalid"`.

- [x] **Step 2: Run** `cargo test --test mesh_gateway_lifecycle` → the new tests FAIL.

- [x] **Step 3: Implement.**
  - `run()`: call `ensure_and_verify_gateway_enrollment`; on `Err` with code `GATEWAY_TOKEN_EXPIRED` or `GATEWAY_TOKEN_INVALID` carry the error into `supervise` as `degraded: Option<AppError>`; every other error returns as today. Lock + pidfile are taken in both cases.
  - `supervise()`: before `bootstrap_registry_runtime` (which re-verifies enrollment and would fail), run a degraded pre-phase when `degraded.is_some()`: write health (`state = "degraded"`, escalation), log `token_expired` once, then loop — attempt `renewal::self_renew(home, &cfg, &SystemClock, false)` on `spawn_blocking` when `is_root_home` (log `token_renewed self:true` on `Some`), re-run `verify_gateway_token`; on success log `token_recovered`, clear escalation and fall through to the normal start path (one start path, no duplicated loop spawning); otherwise rewrite health every `HEALTH_FLUSH_INTERVAL` and wait the recheck interval, selecting on SIGTERM / ctrl-c (→ graceful `DaemonOutcome`). No link, listener or registry call happens in this phase.
  - Running state: two `tokio::time::interval`s in the supervise `select!` — recheck (`health.load_token_lifecycle(home, Utc::now())` then write health) and self-renew (first tick immediate; `spawn_blocking(self_renew)`; on `Some(claims)` log the row, reload lifecycle, set `renewal.self_renewed_at`). A self-renew error is logged as `{"kind":"token_renew_failed","detail"}` and never ends the daemon.
  - `run_daemon_parent`: accept `health.state == "running" || "degraded"`; add `"degraded": <bool>` to the returned JSON.

- [x] **Step 4: Run** `cargo test --test mesh_gateway_lifecycle && cargo test --test mesh_gateway_service && cargo test --test mesh_gateway_e2e && cargo test --test mesh_enroll && cargo test --lib mesh::gateway` → PASS (re-run a failure alone once before believing it); clippy 8.
- [x] **Step 5: Commit** `git add src/mesh/gateway/mod.rs tests/mesh_gateway_lifecycle.rs && git commit --no-verify -m "gateway: degraded start on an expired/invalid token, root self-renew timer, lifecycle re-read (a2a-edo)"`

---

### Task 7: CLI — `gateway renew`, `fleet renew`, `fleet ls` renewal

**Acceptance Criteria (CLI-observable):**
- On a root home: `a2a --json mesh gateway renew` exits 0 and prints `data.renewed == true` with `data.exp` ~90 days ahead, even with 90 days left.
- On a member home: `a2a mesh gateway renew` exits 2 with `GATEWAY_NOT_ROOT` and a remedy naming `a2a mesh fleet renew <that gateway id>`.
- On a root home: `a2a --json mesh fleet renew <member-id> --out <file>` exits 0, writes the token file (mode 0600), spools one renewal note, writes the ledger; `a2a --json mesh fleet ls` then shows that row with `renewal.state == "sent"`.

**Verify via:** cli

**Files:**
- Modify: `src/cli.rs` (`MeshGatewayCmd::Renew { #[arg(long)] json: bool }`, `MeshFleetCmd::Renew { gateway_id: String, #[arg(long)] json: bool, #[arg(long, value_name = "FILE")] out: Option<String> }`)
- Modify: `src/main.rs` (command names `"mesh gateway renew"`, `"mesh fleet renew"`), `src/commands/mesh_cmd.rs`
- Test: `tests/mesh_token_renewal.rs` (CLI via `assert_cmd`), `tests/mesh_fleet_ls.rs`, `tests/cli_contract.rs` (add both subcommands wherever the mesh surface is enumerated)

**Interfaces:**
- Consumes: `renewal::{self_renew, renew_member, MemberRenewal, ledger_load, is_root_home}`; `resign_gateway_row` (mesh_cmd.rs).
- Produces (JSON `data`):
  - `gateway renew`: `{"renewed":true,"gateway_id","exp","expires_at","signed_at":<ts|null>}`; human: `renewed gateway token for <id>; expires <rfc3339>`.
  - `fleet renew`: `{"sent":true,"gateway_id","exp","expires_at","token_path":<path|null>}`; a skip is an error `RENEWAL_NOT_ELIGIBLE` (Precondition) whose message names the reason and, for `not_valid_signed`/`stale`/`token_unverifiable`, the remedy `a2a mesh fleet enroll --gateway-id <id> --pubkey <b64> --out <file>` (the manual path).
  - `fleet ls` row field `renewal`: `null`, or `{"state":"sent"|"installed","exp","sent_at","delivered_at"}`; `"installed"` when the row token's `exp == ledger.exp`. Human table: a trailing `renewal` cell — `sent 2026-12-01`, `installed 2026-12-01`, or `—`.

- [x] **Step 1: Failing tests.**
  - `gateway_renew_on_a_root_mints_and_installs_now` (fresh 90-day token → still renews; new `exp` > old; no `registry.env` → `signed_at` null, exit 0).
  - `gateway_renew_on_a_member_is_refused_with_the_root_side_command` (exit code 2, stderr has `GATEWAY_NOT_ROOT` and `a2a mesh fleet renew <id>`).
  - `fleet_renew_spools_a_note_writes_the_ledger_and_the_out_file` — root home with a `file://` registry holding B's ValidSigned active row (publish it with `ExposurePublisher` as `tests/mesh_fleet_ls.rs` does); run the CLI; assert ledger, one spooled note, file mode 0600, and that `mesh gateway install-token --file` on B accepts the file with no `bypassed guard` warning.
  - `fleet_renew_refuses_an_unknown_gateway_and_an_unsigned_row` (`RENEWAL_NOT_ELIGIBLE`).
  - `fleet_renew_with_zero_window_still_works` (manual command ignores `token_renew_days = 0`).
  - `fleet_ls_shows_sent_then_installed` — after `fleet renew`: `sent`; after B installs and re-signs its row: `installed`; a gateway with no ledger: JSON `null`, human `—`.
- [x] **Step 2: Run** → FAIL.
- [x] **Step 3: Implement.** `gateway renew`: `!is_root_home` → `GATEWAY_NOT_ROOT`; else `self_renew(home, cfg, &SystemClock, true)`, then `resign_gateway_row` only when `mesh/fleet/registry.env` exists (a re-sign failure is a stderr warning, exit stays 0: the token is installed). `fleet renew`: `require_fleet_root_key`, `discover()`, find the row, `renew_member(.., force = true, token_out)`; `--out` writes with `write_file_0600`.
- [x] **Step 4: Run** `cargo test --test mesh_token_renewal && cargo test --test mesh_fleet_ls && cargo test --test cli_contract && cargo test --test mesh_enroll` → PASS; clippy 8.
- [x] **Step 5: Commit** `git add src/cli.rs src/main.rs src/commands/mesh_cmd.rs tests/mesh_token_renewal.rs tests/mesh_fleet_ls.rs tests/cli_contract.rs && git commit --no-verify -m "mesh cli: gateway renew, fleet renew [--out], fleet ls renewal column (a2a-edo)"`

---

### Task 8: Doctor — expiring/expired warnings and `renewal_loop`

**Acceptance Criteria (CLI-observable):**
- `a2a --json doctor` on a root home with 29 days left reports check `gateway_enrollment` with `status == "warn"`, detail containing `token_expiring` and `29`, remedy `a2a mesh gateway renew`.
- On a member home with an expired token the same check is `warn`, detail contains `token_expired`, remedy contains `a2a mesh fleet renew <gateway-id>`.
- `a2a --json doctor` lists 18 checks, with `renewal_loop` immediately after `gateway_enrollment`.

**Verify via:** cli

**Files:**
- Modify: `src/commands/doctor.rs` (`gateway_enrollment_verdict` ~line 812; new `renewal_loop` check registered right after `gateway_enrollment`; the unit pin near line 1492)
- Modify: `tests/cmd_doctor.rs:17`, `tests/sync_e2e.rs:121` (`CHECK_IDS` → `[&str; 18]`, insert `"renewal_loop"` after `"gateway_enrollment"`)
- Test: `tests/cmd_doctor.rs`

**Interfaces:**
- Consumes: `cfg.mesh.gateway.token_renew_days`, `renewal::{days_remaining, is_root_home, ledger_load}`, `gateway::is_running`.
- Produces: `gateway_enrollment` detail prefixes `token_expiring:` / `token_expired:`; check id `renewal_loop`.

- [x] **Step 1: Failing tests** (`tests/cmd_doctor.rs`):
  - `gateway_enrollment_is_ok_outside_the_window` (fresh token → ok, as today).
  - `gateway_enrollment_warns_token_expiring_on_a_root_with_the_renew_command`.
  - `gateway_enrollment_warns_token_expiring_on_a_member_with_the_root_side_remedy` — remedy is exactly: ``the fleet root renews this automatically; if it has not landed in a day, ask the root to run `a2a mesh fleet renew <id>` ``.
  - `gateway_enrollment_warns_token_expired` (root and member remedies as above; no daemon running → no "running degraded" sentence).
  - `renewal_loop_is_ok_with_no_ledger_and_on_a_member` (detail `not a fleet root — skipped` on a member).
  - `renewal_loop_warns_when_a_renewal_sent_over_48h_ago_was_never_installed` — root home, `file://` registry with member row token `exp = E1`, ledger `{exp: E2 > E1, sent_at: now − 49 h}` → warn naming the gateway id, remedy `a2a mesh fleet renew <id> --out <file>`. Same ledger at 47 h → ok. Ledger `exp == row exp` → ok.
  - `renewal_loop_is_ok_when_the_registry_is_unreachable` (registry.env points at a missing dir → ok with detail `registry unreadable — skipped`; doctor never fails on this check).
- [x] **Step 2: Run** `cargo test --test cmd_doctor` → FAIL.
- [x] **Step 3: Implement.** Expired case: `verify_gateway_token` returns `GATEWAY_TOKEN_EXPIRED` → build the `token_expired` warn (read `exp` via `verify_token_no_clock`), appending ` — the gateway is running degraded` when `gateway::is_running(home)`. Other verify errors keep today's warn. `renewal_loop` opens the registry inside a runtime built FIRST (the a2a-qyi rule: never build the sqlx pool before the tokio runtime), `discover()`, and compares each `mesh/renewals/*.json` entry with the row token's unverified `exp`.
- [x] **Step 4: Run** `cargo test --test cmd_doctor && cargo test --test sync_e2e && cargo test --lib commands::doctor` → PASS; clippy 8.
- [x] **Step 5: Commit** `git add src/commands/doctor.rs tests/cmd_doctor.rs tests/sync_e2e.rs && git commit --no-verify -m "doctor: token_expiring/token_expired warnings with the exact renew command; renewal_loop check (a2a-edo)"`

---

### Task 9: A refused directive is terminal (a2a-dgz)

**Acceptance Criteria (CLI-observable):**
- After an ungranted directive is refused on the receiver, `ls <receiver-home>/mesh/directives/pending` is empty.
- After `a2a mesh command grant <sender>` and another `a2a mesh inject …`, the digest has no `## AUTHENTICATED DIRECTIVE` block and `a2a mesh command log` shows exactly one line for that directive id.
- `cargo test --test mesh_command_acceptance` exits 0.

**Verify via:** cli

**Files:**
- Modify: `src/mesh/directive.rs` (add `pub(crate) fn remove_pending(home: &A2aHome, directive_id: &str) -> Result<(), AppError>`; NotFound is `Ok`)
- Modify: `src/mesh/notes.rs` (`PendingDirectives`, `pending_directives`, `post_directive_outcomes`)
- Modify: `docs/mesh-command.md` ("Consent and grants")
- Test: `tests/mesh_command_acceptance.rs`, unit tests in `src/mesh/directive.rs` / `src/mesh/notes.rs`

**Interfaces:**
- Produces: `PendingDirectives.outcomes: Vec<(String, DirectiveOutcome, bool)>` where the bool is `consume` — true for a `Refused` verdict of any reason except `Duplicate`. `post_directive_outcomes` calls `directive::post_outcome` and, only after it returns `Ok`, `directive::remove_pending` for entries with `consume == true`. Imperative and Duplicate handling are unchanged.

- [x] **Step 1: Extend the acceptance test** `an_ungranted_directive_renders_no_imperative_content_and_is_audited_refused`, appending after its existing assertions:
  ```rust
  // a2a-dgz: the refusal is terminal.
  let pending = fleet.b.root().join("mesh/directives/pending");
  assert!(!pending.exists() || fs::read_dir(&pending).unwrap().next().is_none());
  grant(&fleet.b, &fleet.gw_a);
  let digest = inject_digest(&fleet.b, B_SESSION);
  assert!(!digest.contains(IMPERATIVE_HEADING), "{digest}");
  assert!(!digest.contains(INSTRUCTION), "{digest}");
  let audit = run(&fleet.b, &["mesh", "command", "log"]);
  assert_eq!(audit.matches(directive.directive_id.as_str()).count(), 1, "{audit}");
  // Re-sending after the grant works.
  let resent = send_directive(&fleet.a, &fleet.gw_b, INSTRUCTION);
  assert_eq!(deliver(&fleet.a, &cfg_a, &fleet.gw_b, &fleet.b, 203).delivered, 1);
  let digest = inject_digest(&fleet.b, B_SESSION);
  assert!(digest.contains(IMPERATIVE_HEADING), "{digest}");
  assert_ne!(resent.directive_id, directive.directive_id);
  ```
  Add unit tests: `a_bad_signature_refusal_is_consumed_too`; `a_duplicate_verdict_does_not_remove_the_pending_file`; `the_pending_file_survives_when_the_outcome_cannot_be_spooled` (make the outbound spool dir unwritable or pass an outcome that `post_outcome` rejects → error returned, pending file still present, so the next pass re-evaluates).
- [x] **Step 2: Run** `cargo test --test mesh_command_acceptance an_ungranted` → FAIL at the pending-dir assertion.
- [x] **Step 3: Implement** per Interfaces.
- [x] **Step 4: Docs.** In `docs/mesh-command.md` "Consent and grants" add: "A directive refused for lack of a grant is dropped; after granting, ask the sender to send it again."
- [x] **Step 5: Run** `cargo test --test mesh_command_acceptance && cargo test --test mesh_command && cargo test --test mesh_inject && cargo test --lib mesh::directive && cargo test --lib mesh::notes` → PASS; clippy 8.
- [x] **Step 6: Commit** `git add src/mesh/directive.rs src/mesh/notes.rs docs/mesh-command.md tests/mesh_command_acceptance.rs && git commit --no-verify -m "directives: a refusal is terminal — pending file removed once its outcome is spooled (a2a-dgz)"`

---

### Task 10: Docs, full gates, push, reinstall

**Acceptance Criteria (CLI-observable):**
- `cargo test --lib` and the integration set below exit 0; clippy prints 8.
- `git -C ~/dev/a2a status -sb` shows `main...origin/main` with nothing ahead.
- `~/.local/bin/a2a mesh gateway renew --help` exits 0 (the installed binary carries the new surface) and `a2a mesh gateway status` reports the live daemon running on the new binary with a new pid.

**Verify via:** cli

**Files:**
- Modify: `docs/mesh-join.md` (new section "Token renewal": automatic at ≤ `token_renew_days`, what a member sees, the manual path with `fleet renew --out` + `install-token`, degraded mode and how to read it in `gateway status` / `doctor`), `docs/mesh-rotation.md` (one paragraph: renewals keep the key epoch; auto-install trusts Current or Next, never Prev)
- Modify: `AGENTS.md` only if it enumerates mesh subcommands or doctor check counts (grep first)

- [x] **Step 1: Write the docs.** Every command shown must be copy-pasteable and exist in `--help`.
- [x] **Step 2: Skills drift gate.** `cargo test --test skills_gen`; if it fails because generated skill text enumerates commands, regenerate with `cargo run -- __gen-skills --out skills/generated` and include the result.
- [x] **Step 3: Full gates.**
  ```bash
  cargo test --lib
  cargo test --test mesh_keys --test mesh_enroll --test mesh_token_renewal --test mesh_gateway_lifecycle \
    --test mesh_gateway_notes --test mesh_gateway_expose --test mesh_gateway_e2e --test mesh_gateway_service \
    --test mesh_fleet_ls --test mesh_command --test mesh_command_acceptance --test mesh_inject \
    --test mesh_rotation --test mesh_rotation_e2e --test mesh_hardening_status --test mesh_row_verdicts \
    --test cmd_doctor --test sync_e2e --test cmd_observe --test observe_readonly --test observe_serve \
    --test cli_contract --test config_layering --test cmd_update
  cargo clippy --all-targets 2>&1 | grep -c '^warning'   # 8
  ```
  Re-run any failure from the known-flake list alone before treating it as real.
- [x] **Step 4: Commit docs and push.** `git add docs/mesh-join.md docs/mesh-rotation.md docs/superpowers/plans/2026-12-01-gateway-token-renewal.md [skills/generated AGENTS.md if changed] && git commit --no-verify -m "docs: token renewal, degraded mode, manual path (a2a-edo)" && git push origin main`
- [x] **Step 5: Reinstall and restart.**
  ```bash
  cargo build --release && rm -f ~/.local/bin/a2a && cp target/release/a2a ~/.local/bin/a2a
  launchctl kickstart -k "gui/$(id -u)/dev.a2a.mesh-gateway"
  # observe plane: restart so it serves the renewal block
  kill "$(lsof -nP -tiTCP:9718 -sTCP:LISTEN)"; nohup ~/.local/bin/a2a observe serve --port 9718 >>/tmp/a2a-observe-9718.log 2>&1 &
  ```
  Then confirm: `a2a --json mesh gateway status` → `state == "running"`, `token_expires_at` unchanged (`2027-03-01T15:00:22Z`: 90 days left is outside the 30-day window, so nothing may renew yet), `renewal.role == "root"` after the first anti-entropy tick; `a2a doctor` shows `gateway_enrollment` ok and `renewal_loop` ok.

---

### Task 11: Live proof on the real gateway, then retire the interim agent

**Acceptance Criteria (CLI-observable):**
- `~/.a2a/mesh/gateway/gateway.jsonl` gains a row `"kind":"token_renewed","self":true` written by the daemon (not by a CLI command), and `a2a --json mesh gateway status` shows `token_expires_at` later than `2027-03-01T15:00:22Z` with `state == "running"`.
- `a2a --json mesh fleet ls` shows `gw-host-c726ba` with verdict `valid-signed` and the new `token_expires_at` (the daemon re-signed its row with the new token).
- `launchctl list | grep dev.a2a.token-renew` prints nothing; `~/Library/LaunchAgents/dev.a2a.token-renew.plist` is gone; `~/.a2a/config.toml` is byte-identical to its pre-task backup.

**Verify via:** cli

**Scope guard:** the only change to the live token is the daemon's own self-renew. No `fleet enroll`, no `install-token`, no hand-edit of `gw.token`. Registry writes are limited to the daemon's own row publish. Do not touch any other row. Not live-tested here, by design: degraded mode (would need an expired live token) and member renewal (JD is on 0.1.0 and is not a test target); both are covered by Tasks 4–6.

- [x] **Step 1: Record the baseline.** `cp ~/.a2a/config.toml ~/.a2a/config.toml.bak-2026-12-01-renewal`; save `a2a --json mesh gateway status` and `a2a --json mesh fleet ls` output and `shasum ~/.a2a/mesh/gateway/gw.token` to the run directory.
- [x] **Step 2: Bring the real token inside the window the designed way.** The live token has 90 days left, so widen the window instead of waiting 60 days: set `token_renew_days = 91` under `[mesh.gateway]` in `~/.a2a/config.toml` (add the key; keep every other line), then `launchctl kickstart -k "gui/$(id -u)/dev.a2a.mesh-gateway"`. The daemon's start-of-run self-renew tick now finds its token due.
- [x] **Step 3: Observe.** Within 30 s: the `token_renewed` `self:true` row; `gateway status` `token_expires_at` ≈ now + 90 d and `renewal.self_renewed_at` set; `shasum` of `gw.token` changed; within one registry heartbeat `fleet ls` shows the new expiry with `valid-signed`; `a2a doctor` → `gateway_enrollment` and `mesh_hardening` ok. Confirm the interim script did not do it: `~/.a2a/logs/token-renew.log` has no new "renewed" line since Step 1.
- [x] **Step 4: Restore the window.** `cp ~/.a2a/config.toml.bak-2026-12-01-renewal ~/.a2a/config.toml`, kickstart the gateway again, confirm `state == "running"`, same new `token_expires_at`, and no further `token_renewed` row after 60 s (90 days left is outside the default 30).
- [x] **Step 5: Retire the interim agent** (only after Steps 3–4 pass).
  ```bash
  launchctl bootout "gui/$(id -u)/dev.a2a.token-renew" 2>/dev/null || true
  rm -f ~/Library/LaunchAgents/dev.a2a.token-renew.plist
  cd ~/dev/ops && git rm -q a2a/renew-gateway-token.sh a2a/dev.a2a.token-renew.plist
  git commit -q -m "a2a: retire the interim token-renew LaunchAgent — a2a renews natively now (a2a-edo)"
  ```
  The ops repo is on another session's branch (`feat/x-skill`): stage only these two paths, verify with `git show --stat HEAD` that the commit holds exactly the two deletions, and do NOT push.
- [x] **Step 6: Close out.** `bd close a2a-edo a2a-dgz` with a one-line reason each (do not stage `.beads/issues.jsonl`); tick this plan's boxes; commit the plan update `--no-verify` and push a2a.

---

## Self-Review Notes

- Spec coverage: Goals 1–5 → Tasks 4+5 (member renewal), 3+6 (root self-renewal), 6 (degraded), 8 (doctor), 9 (dgz). CLI section → Task 7. Hot reload and the row → Tasks 4 (publisher re-sign) and 6 (lifecycle re-read). "Retire the interim script" → Task 11. Calls 1–8 → Tasks 1, 1, 5, 3+6, 6, 4+5, 9, 3+4.
- Deviations from the spec, both small: (a) escalation kind `token_invalid` for `GATEWAY_TOKEN_INVALID` (spec names only `token_expired`); (b) the daemon does not call `resign_gateway_row` itself — the registry publisher re-signs on the next tick when the on-disk token changes, pinned by a test in Task 4. The observable result the spec asks for (row carries the new token promptly, "installed" detection works) is the same, and it avoids a nested runtime inside the link session.
- Techniques corpus consulted (`mx rag_context`): nothing specific to token renewal; the singleton-daemon doc's rule that the lifetime lock is the singleton is why the degraded phase takes the lock and pidfile before waiting.
