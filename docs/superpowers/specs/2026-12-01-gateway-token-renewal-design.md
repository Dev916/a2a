# Gateway enrollment token renewal, lapse handling, and terminal directive refusal — Design

Beads: `a2a-edo` (renewal + lapse alerting), `a2a-dgz` (refused directives re-surfaced).
Status: approach chosen in conversation 2026-12-01 ("root pushes renewals"); this is the written design.

## Intent and the why

On 2026-11-24 the fleet root's own gateway (`gw-host-c726ba`) stopped: its 90-day
enrollment token expired, `a2a mesh gateway run` exited at startup with
`GATEWAY_TOKEN_EXPIRED`, and launchd's KeepAlive restarted it roughly every ten
seconds for a week (~42,000 runs) with nothing telling anyone. The only hint was
a `T-30` flag in `a2a mesh fleet ls` that nobody ran. The interim fix on
2026-12-01 was a shell LaunchAgent (`dev.a2a.token-renew`) that only works on
the root machine.

The fix must need nobody: tokens renew themselves before they lapse, for every
member of the fleet, and if one lapses anyway the gateway says so loudly instead
of looping silently.

Part 2 fixes a related surprise found the same day: a directive refused as
ungranted stayed pending on the receiver and fired as imperative when the
operator later granted the sender.

## Goals

1. A member whose token is inside its renewal window receives a fresh
   root-signed token over the mesh and installs it without anyone acting.
2. The root renews its own token the same way, without the shell script.
3. An expired token no longer crash-loops the daemon: it runs degraded, says
   why in health, the plane and doctor, and recovers the moment a valid token
   appears on disk.
4. `a2a doctor` turns an expiring or expired token into a warning with the
   exact command to run.
5. A refused directive is terminal on the receiver (part 2).

## Non-goals

- Rotating gateway keys (`--rebind` / key epochs stay as they are; a renewal
  keeps the current epoch).
- Rotating the fleet root (`install-root-next` is untouched).
- Renewing a member whose gateway has been offline past expiry: that still
  needs the manual path, but now a loud one.
- Console UI for renewal. The plane already forwards the health "rotation"
  block; the console's HUD shows health state. A console follow-up may render
  the remedy.

## Anti-goals

- A member must never install a token that was not minted by a fleet root for
  its own gateway id and public key. Auto-install must not widen trust.
- A renewal must never shorten a member's validity (no replay of an older
  token).
- No new network path. Renewals ride the existing spooled-note transport.

## Constraints

- Only a home holding `mesh/fleet/root.key` can mint (`keys::enroll_gateway_token*`).
- Tokens are root-signed envelopes with claims `{fleet_id, gateway_id,
  pubkey_b64, key_epoch, issued_at, exp}` (no `role` claim; `TokenClaims`
  denies unknown fields); `exp = issued_at + 90d`.
- `keys::install_gateway_token(home, token, clock)` already verifies the root
  signature against `RootSet` (Current, Next and Prev roots), the fleet id, and
  that `gateway_id` and `pubkey_b64` match the local identity, then writes
  `mesh/gateway/gw.token`. It does NOT compare `exp` and does NOT re-sign the
  row (the CLI calls `resign_gateway_row` separately). It is the only write
  path for `gw.token` and stays so.
- A registry row carries `row_token` (the member's current enrollment token),
  so the root can read a member's `pubkey_b64`, `key_epoch` and `exp` by
  verifying that token with `verify_token_no_clock`.
- `verify_gateway_token` fails with `GATEWAY_TOKEN_EXPIRED`,
  `GATEWAY_TOKEN_INVALID` (no held root verifies the signature),
  `GATEWAY_FLEET_MISMATCH` or `GATEWAY_TOKEN_MISMATCH` (id/pubkey).
- The registry loop only publishes the self row; `discover()` (rows + a
  `RowVerdict` each) is called by the dialer and anti-entropy loops.
- `handle_ack` archives a rejected note only for a whitelist of refusal codes;
  an unknown code leaves the note in the sender's spool.
- Notes between gateways go through `notes_wire::spool_note(home, cfg, from,
  to, Note)` and arrive in `receive_note`, which already branches on
  `note.kind` for `work_offer`, `directive`, `work_cancelled`. Pseudo-peers of
  the form `user:<name>` are valid `to` addresses (directive outcomes use
  `user:mesh-command`).
- The daemon reads its token claims from disk in `load_token_lifecycle`; the
  health block "rotation" (`token_expires_at`, `days_remaining`,
  `token_expiry_warning`) is already projected to the plane.
- Repo rules: no `cargo fmt`, commit `--no-verify`, clippy warning count stays
  8, never stage `.beads/issues.jsonl`.

## Approaches considered

1. **Root self-renew + loud failure only.** Smallest; members still need a
   human on both ends. Rejected: the failure mode was silence, and a member can
   lapse just as silently.
2. **Root pushes renewals over the mesh (chosen).** The root daemon watches the
   registry, mints a token for any member (itself included) inside the window,
   and sends it as a root-signed note the member installs after the same
   verification `install-token` performs today. Needs one new note kind and a
   small renewal ledger. Nobody acts.
3. **Member requests, root operator approves.** Keeps a human in the loop at
   the cost of the chore that failed us. Rejected for that reason; the manual
   command below covers the cases where a human must act.

## Part 1 — Renewal over the mesh

### Vocabulary

- **Renewal window:** `[mesh.gateway] token_renew_days`, default 30. A token
  with `days_remaining <= token_renew_days` is due. `0` disables automatic
  renewal (manual commands still work).
- **Renewal note:** a mesh note with `kind = "token_renewal"`, `from` = the
  root's gateway id, `to` = the member's gateway id, `to_peer =
  "user:mesh-token"`, `note_id = "token-renewal-<gateway_id>-<exp>"`,
  `text = ""`, `refs = {"token_renewal": {"token": "<envelope>", "exp": <i64>,
  "key_epoch": <u64>}}`. The envelope is the whole security: it is root-signed
  and bound to the member's gateway id and public key.
- **Renewal ledger:** `mesh/renewals/<gateway_id>.json` on the root:
  `{gateway_id, exp, issued_at, sent_at, delivered_at?}` — the last token the
  root minted for that gateway. Prevents re-minting on every tick and gives
  `fleet ls` / doctor something to show.

### Root side: self-renewal first, independent of the registry

The incident was the root's own token. So the root renews **itself from its
local `gw.token` on a timer**, with no registry involved: every 6 h (and once
at start, including a degraded start), if `root.key` exists and the local
token's `days_remaining <= token_renew_days` (or it is expired), mint
`enroll_gateway_token_at_epoch(self id, self pubkey, current key_epoch)` and
install it through the guarded install (below), then `resign_gateway_row` and
`load_token_lifecycle`. Log `{"kind":"token_renewed","self":true,"exp"}`.
This runs in degraded mode too, so a root that comes up after expiry heals
itself within seconds and then starts its loops.

### Root side: renewing members (a step in the anti-entropy loop)

Runs only when `root.key` exists; otherwise health reports
`renewal: {"role":"member"}`. It piggybacks on the anti-entropy loop's
existing `discover()` (no extra registry query).

For each `(row, verdict)`:

1. Qualify: `verdict == ValidSigned` (someone holding the key re-signed the
   row), `last_heartbeat` within the active window (`staleness == Active`),
   not revoked, not self. Legacy unsigned rows (members still on 0.1.0) do
   not qualify: they cannot receive renewals anyway and keep the manual path.
   Skipped rows are counted in health by reason.
2. Verify `row_token` with `verify_token_no_clock` against the root set; read
   `claims = {gateway_id, pubkey_b64, key_epoch, exp}`; a row whose token does
   not verify is skipped and counted.
3. If `days_remaining(exp) > token_renew_days`, skip.
4. If the ledger holds a renewal for this gateway with `ledger.exp >
   claims.exp` and `sent_at` within the last 7 days, skip. Otherwise mint
   with `enroll_gateway_token_at_epoch(gateway_id, pubkey_b64,
   claims.key_epoch, clock)` — same epoch and key, fresh 90 days — and
   **withdraw** any still-spooled previous renewal note for this gateway
   (delete it from the spool) before spooling the new one, so an offline
   member never finds a stack of them.
5. `spool_note` the renewal note; log `{"kind":"token_renewal_sent",
   "gateway_id","exp"}`; write the ledger.
6. Health gains a `renewal` block: `{"role":"root","checked":N,"due":[ids],
   "sent":[ids],"skipped":{reason:count},"self_renewed_at":ts?}` (or
   `{"role":"member"}`), projected to the plane like "rotation".

Why these limits: with automatic renewal the 90-day expiry no longer bounds
how long a key stays valid, so renewal is reserved for rows that prove the
key is alive and signing (ValidSigned + active heartbeat). A dormant or
decommissioned gateway ages out exactly as today.

Delivery uses the existing link machinery. The dialer rule (only the lexically
lower id dials) is irrelevant here: notes flow in both directions over
whichever link exists, and the root's anti-entropy already reaches every live
member.

### Member side (ingress)

In `receive_note`, a new branch before the generic tail:

```
if note.kind == TOKEN_RENEWAL_KIND {
    parse refs.token_renewal.token                  -> else refuse(malformed)
    keys::install_gateway_token_guarded(home, token, clock, Guard::Auto)
        -> Ok(claims)  : remember_delivered; log {"kind":"token_renewed","exp","from_gateway"};
                         resign_gateway_row; reload token lifecycle; ack Delivered
        -> Err(code)   : refuse(code)
    the note is NOT written to any inbox and never rendered
}
refuse(reason): log a gateway.jsonl note row {"action":"ingress_refused","reason":<reason>}
                and ack with the plain wire code `ingress_refused` (whitelisted in
                handle_ack, so the root archives it as rejected instead of
                re-sending it forever).
```

**The guarded install** is a new `keys::install_gateway_token_guarded(home,
token, clock, guard)` that performs every check *before* writing `gw.token`:

- all of today's checks (signature against the root set, fleet id, gateway
  id, pubkey);
- `Guard::Auto` additionally requires the issuer to be the **Current or Next**
  root (never Prev, a retired key) and `claims.exp` to be strictly greater
  than the current token's `exp` (read with `verify_token_no_clock`; an
  expired current token is fine). Failing either returns
  `TOKEN_ISSUER_RETIRED` / `TOKEN_NOT_NEWER` and leaves the file untouched.
- `Guard::Manual` (the CLI `install-token`) keeps today's acceptance so a
  human can deliberately install an older or Prev-signed token for recovery,
  but prints a warning naming which guard it bypassed.

`install_gateway_token` becomes a thin wrapper over the guarded form with
`Guard::Manual`. `from_gateway` on the note is informational only; the
token's own signature decides.

### Hot reload and the row

`gw.token` is read from disk by every signer (`gateway_token(home)`), so new
signatures use the new token immediately. The health lifecycle is cached:
after a successful install (member ingress or root self-renew) the daemon
calls `load_token_lifecycle` on its health, and the health tick also re-reads
the lifecycle every 60 s so a manual `install-token` from the CLI is noticed
without a restart. The daemon calls `resign_gateway_row` explicitly right
after any install it performs (the publisher would catch it on its next tick
anyway, but the root's "installed" detection and the doctor check below
depend on the re-sign, so it is not left to chance).

### CLI

- `a2a mesh gateway renew [--json]` — on a root home: mint + install for self
  now, regardless of window, print the new `exp`. On a member home: exit 2
  with `GATEWAY_NOT_ROOT` and the remedy "the fleet root renews members
  automatically inside the window; for an immediate renewal ask the root to
  run `a2a mesh fleet renew <your-gateway-id>`".
- `a2a mesh fleet renew <gateway-id> [--json]` — root only: mint from the
  member's current row token (same epoch), spool the renewal note now, write
  the ledger, print `exp`. `--out <file>` additionally writes the token for
  the manual path (member is offline past expiry: copy the file and run
  `a2a mesh gateway install-token --file` there).
- `a2a mesh fleet ls` gains a `renewal` column/field from the ledger:
  `sent <date>`, `installed <date>` (when the row's token exp matches the
  ledger), or `—`.

### Degraded mode instead of a crash loop

`run()` today does `ensure_and_verify_gateway_enrollment(home)?` before
anything else. Change: classify the error.

- `GATEWAY_TOKEN_EXPIRED` and `GATEWAY_TOKEN_INVALID`: **start degraded**.
  Both are cured by a token landing on disk (a self-renewal on a root, or a
  manual `install-token` on a member).
- `GATEWAY_FLEET_MISMATCH` and `GATEWAY_TOKEN_MISMATCH`: exit non-zero as
  today. These are configuration errors no token delivery can fix, and the
  message already names the remedy.

For the degrading cases: The daemon takes the lock, writes the pidfile,
  starts only the health writer and the status socket, sets
  `health.state = "degraded"`, `health.escalation = {"kind":
  "token_expired", "exp": ..., "remedy": "<renew command for this role>"}`,
  logs one `{"kind":"token_expired"}` row, runs the root self-renewal step
  immediately when `root.key` exists, and retries `verify_gateway_token`
  every 60 s. On success it logs `token_recovered`,
  clears the escalation, and starts the remaining loops exactly as a fresh
  start would. No link is ever opened while degraded.
- Every other startup error keeps today's behaviour (exit non-zero).

Consequences: `a2a mesh gateway status` answers (exit 0, state `degraded`),
the plane's health shows the escalation, the console's HUD shows `degraded`,
launchd stops restarting, and the fix (`install-token`, or a renewal arriving
later — see below) is picked up without a restart.

A degraded member cannot receive a renewal note (no links). That is accepted:
renewals are pushed at T-30 precisely so a member is reached before expiry;
a member unreachable for 30+ days is the manual case, now loudly flagged on
both ends (the root's `fleet ls` shows `sent` with no `installed`; the member's
doctor and status say `token_expired`).

### Doctor

`gateway_enrollment` becomes:

- ok: more than `token_renew_days` left, as today.
- **warn** `token_expiring`: within the window. Message carries
  `days_remaining`; remedy on a root: `a2a mesh gateway renew`; on a member:
  "the fleet root renews this automatically; if it has not landed in a day,
  ask the root to run `a2a mesh fleet renew <id>`".
- **warn** `token_expired`: as above, plus "the gateway is running degraded"
  when the daemon is up.

A new check `renewal_loop` on a root home warns when the ledger shows a
renewal sent more than 48 h ago whose row token still has the old `exp`
(sent but never installed).

### Retire the interim script

Once this ships and the root has renewed itself once through the daemon,
remove `~/Library/LaunchAgents/dev.a2a.token-renew.plist` and the script in
`~/dev/ops/a2a/` (note this in the ops repo commit). Not part of the a2a
change itself.

## Part 2 — A refused directive is terminal (`a2a-dgz`)

Today `directive::evaluate` dedups only against directives already surfaced as
imperative; a refused directive stays in `mesh/directives/pending`, is
re-audited as refused on every inject pass, and becomes imperative if the
sender is granted later.

Change: a `Refused` verdict of any reason except `Duplicate` marks the
directive consumed; the pending file is removed **after** its refused outcome
has been spooled in `post_directive_outcomes` (so a crash between verdict and
outcome re-evaluates next pass rather than losing the outcome). The audit line
is written once per evaluation that reached a verdict; a directive refused and
consumed is not seen again. A later grant does not resurrect it; the sender
re-sends. Imperative and Duplicate handling are unchanged.

Sender side is already consistent (the sent marker is consumed on a refused
outcome, 61ed1fc). Docs: `docs/mesh-command.md` "Consent and grants" gains:
"A directive refused for lack of a grant is dropped; after granting, ask the
sender to send it again." The console's lamp copy already says sending is how
consent is learned; its refused-state sentence gains "re-send after granting"
(console follow-up, one string).

Tests: the acceptance test `an_ungranted_directive_renders_no_imperative_content_and_is_audited_refused`
gains: grant after the refusal, run inject again → no imperative block, no
second audit line for that id, pending dir empty.

## Calls made after the builder check (2026-12-01)

1. "Not newer" and issuer checks happen before any write, inside a guarded
   install; the manual CLI keeps full acceptance with a warning.
2. Auto-install trusts the Current or Next root, never Prev.
3. Only ValidSigned, actively heart-beating, unrevoked rows are renewed;
   0.1.0 members stay on the manual path.
4. The root self-renews from its local token on a timer, registry or not,
   degraded or not.
5. Degrade on expired/invalid token; exit on fleet/identity mismatch.
6. Wire refusal code is the plain `ingress_refused`; detail stays local; a
   new mint withdraws the previous unsent renewal; at most one mint per 7 days
   per gateway.
7. A refused directive is consumed after its outcome is spooled.
8. No `role` claim; the daemon re-signs the row itself after an install.

## What is left to the builder

- Exact serde shapes for the ledger and the `renewal` health block, as long as
  the fields above are present.
- Whether the `Renewal` slot is its own loop or a step inside the registry
  loop; the design only requires it to run on the registry tick and to be
  reported in health like the other loops.
- How `run()` is restructured so degraded start shares the normal start path
  after recovery without duplicating loop spawning.
- Test fixtures: the two-home fleet in `tests/mesh_command_acceptance.rs`
  (root enrolls A and B) is the natural harness; a `FixedClock` moved to
  T-29 days makes a token "due" without waiting.
