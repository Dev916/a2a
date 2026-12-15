# Joining an a2a mesh fleet

This is the authoritative rollout and enrollment guide for an a2a mesh fleet.
It covers adding a second (third, …) machine and moving an existing fleet onto
the L4 hardening posture. There are two roles:

- **Fleet owner** — holds `~/.a2a/mesh/fleet/root.key` (created by
  `a2a mesh fleet init`). The root key NEVER leaves this machine.
- **Joiner** — the machine being enrolled. It ends up with its own gateway
  identity, a root-signed token, and two fleet files.

Posting from a plain terminal works without passing a session id:
`a2a mesh post "hello"` mints one stable human identity at
`~/.a2a/mesh/user-identity.json` and reuses it for later terminal posts. Agent
sessions still carry their own ids through `--session`, `CLAUDE_SESSION_ID`, or
`BEADS_ACTOR`, and those always take precedence.

## What the joiner needs from the owner

| File / value | What it is | Sensitivity |
|---|---|---|
| enrollment token | root-signed claims for YOUR pubkey (90-day expiry) | low — useless for any other keypair |
| `root.pub` | the fleet root public key | public |
| `registry.env` | one line: the fleet registry connection string | **secret** — it is a database credential; send over a secure channel |

## Steps

### 1. Joiner: install a2a and mint an identity

Build from the repo (`cargo build --release`, copy `target/release/a2a` onto
your `PATH`) or use a binary the owner sends you. Then:

```sh
a2a mesh gateway identity --json
```

Send the `gateway_id` and `pubkey_b64` values to the fleet owner. (This also
mints your TLS material; nothing secret is printed.)

For later upgrades on an enrolled machine, use `a2a update`, but follow the
[fleet rollout ordering](#rollout-ordering): the owner migrates before any
member updates.

### 2. Owner: mint the token

```sh
a2a mesh fleet enroll --gateway-id <their-gateway-id> --pubkey <their-pubkey-b64> --out token.txt
```

Send back: `token.txt`, `~/.a2a/mesh/fleet/root.pub`, and
`~/.a2a/mesh/fleet/registry.env` (the last one over a secure channel).

### 3. Joiner: install the fleet files and the token

```sh
mkdir -p ~/.a2a/mesh/fleet
cp root.pub registry.env ~/.a2a/mesh/fleet/
a2a mesh gateway install-token --file token.txt
```

`install-token` verifies the token against `root.pub` and your local identity
before writing anything — a token minted for a different key is rejected.

### 4. Joiner: reachability (ngrok recommended)

Gateways dial each other directly; at least one side of every link needs a
reachable endpoint. The reliable setup is an ngrok agent on every machine:

```sh
ngrok config add-authtoken <your-token>   # once
ngrok start --none                        # leave running (launchd/systemd is fine)
```

Then in `~/.a2a/config.toml`:

```toml
[mesh.gateway]
expose = "ngrok"
```

a2a asks the local ngrok agent for a TCP tunnel itself — you never configure
the tunnel manually. Alternatives: `expose = "manual"` plus
`endpoint_url = "wss://host:7787"` if the machine is directly reachable (LAN,
Tailscale), or `expose = "none"` if you are content to rely on the other
side's endpoint (links form only when the dial direction works out).

### 5. Joiner: run the gateway

```sh
a2a mesh gateway run --daemon
```

To survive reboot, install the per-user service instead:

```sh
a2a mesh gateway install-service
```

Schedule the daily cleanup the same way (`a2a gc install-schedule`, see the
README's "Clean up" section) so finished workers and peer directories do not
pile up.

Verify from either machine:

```sh
a2a mesh fleet ls       # both gateways listed, staleness "active"
a2a mesh feed           # the other machine's feed entries appear within seconds
a2a mesh gateway status # loops all "running", endpoint_url populated
```

## Version floor

Every fleet member must run and report a version greater than or equal to
**0.3.0**. The work-handoff compatibility floor is the literal `0.3.0`; it is
not derived from the sender's current build version. A gateway's registry
version refreshes only when that gateway restarts.

During the mixed-version rollout window, discovery, `fleet ls`, notes, feed
ingest, pool offers, and directed work send/result return continue to work with
a 0.3.0-floor peer. The permitted degradations are metered limits remaining
off, unsigned rows being warn-only when `require_signed_rows=false`, and the
envelope-corroboration pubkey-fingerprint check being skipped with a warning
for a usable unsigned row.

## Rollout ordering

Use this order for every existing fleet; do not update members first.

1. On the **root machine**, install the new binary so it carries the embedded
   migrations, then run `a2a mesh fleet migrate` **BEFORE any member runs
   `a2a update`**. The reverse order makes upgraded readers report
   `REGISTRY_SCHEMA_STALE`; its remedy is to run `a2a mesh fleet migrate` on
   the root machine.
2. Run `a2a update` fleet-wide and restart every gateway. Keep every member at
   or above the literal 0.3.0 floor.
3. Confirm restarted daemons publish signed rows with `a2a mesh fleet ls`.
   Renew any enrollment token within 14 days of expiry before continuing
   (`a2a mesh fleet renew <gateway-id>`; see [Token renewal](#token-renewal)).
4. Add the third member by following [Steps](#steps), then prove feed and pool
   reachability among all three members.
5. Enable the six metered buckets only after every member understands deferred
   frames, using the values calibrated through the [limits table](#limits).
6. Set `require_signed_rows=true` while keeping `auto_push=false`, restart each
   gateway, and verify both effective start-time snapshots as described under
   [Posture flags](#posture-flags). Before a deliberate downgrade, run
   `a2a mesh fleet clear-signature <gateway-id>` on each reader.
7. Run the [root-rotation drill](mesh-rotation.md), followed by its registry
   credential-rotation drill.

## Posture flags

The two rollout posture controls live in different config sections:

```toml
[mesh.gateway]
require_signed_rows = true

[mesh.work]
auto_push = false
```

The compiled default for `require_signed_rows` is `false`, which is the
upgrade-transition value; `a2a mesh fleet init` writes `true` for a new fleet.
The default for `auto_push` is `false`, so completed work stops for review at
`awaiting_release`.

Both values are snapshots taken when the gateway starts. Editing
`config.toml` does not change a running daemon: restart it, then verify the
effective values from the **RUNNING daemon** with
`a2a mesh gateway status --json`. Do not infer the live posture from the file
alone.

## Root rotation

On the root machine, staging emits a current-root-signed announcement:

```sh
a2a mesh fleet rotate-root --stage --out announcement.txt
```

Distribute `announcement.txt` out of band. Each member installs the
announcement with:

```sh
a2a mesh gateway install-root-next --file announcement.txt
```

`install-root-next` verifies the announcement against the root already held by
the member. It is the only supported next-root installation path: **never overwrite `root.pub`, and never install a bare `root.pub.next`**.
Restart the gateway after installation. Follow
[docs/mesh-rotation.md](mesh-rotation.md) for phase-1/phase-2 gates, promotion,
soak, retirement, and stranded-member recovery.

## Row verdicts

This is the single authoritative registry-row verdict table. The
`first-signature bit` is reader-local history, never a capability inferred
from the row's unverified `version`. `flag=false` and `flag=true` refer to the
reader's own `[mesh.gateway] require_signed_rows` value. Rows remain visible in
`fleet ls`; “refused” means they cannot be used for dialing or work preflight.

| verdict | shape | first-signature bit | flag=false | flag=true | remedy |
|---|---|---|---|---|---|
| `valid-signed` | All four signature columns are present; token, signature, canonical bindings, epoch, and replay checks pass. | unset → set, or already set | usable | usable | No action is required. |
| `UNSIGNED` | `row_msg`, `row_token`, `row_sig`, and `signed_at` are all NULL. | unset | usable + warning | refused | Enable signed-row publishing on the peer, then observe a valid signature before enabling strict enforcement. |
| `UNSIGNED (stripped)` | All four signature columns are NULL after this reader previously accepted a signature. | set | refused | refused | Capture the row for evidence and restore the signed publisher; only for a deliberate downgrade, run `a2a mesh fleet clear-signature <gw>` locally before accepting unsigned rows. |
| `ROW_SIG_INCOMPLETE` | Any partial-NULL combination of the four signature columns. | either | refused | refused | Capture the row for evidence, then have the peer republish all four signature columns atomically. |
| `BAD_SIG` | The signed shape is malformed, its token/bindings/epoch/pin disagree, or signature content disagrees after first trust. | either for malformed rows; set for signature disagreement | refused | refused | Capture the row for evidence first; only after proving a deliberate downgrade may this reader run `a2a mesh fleet clear-signature <gw>`. |
| `UNSIGNED-STALE` | All four columns are present, but signature or column binding disagrees on a cold reader. | unset | usable + warning | refused | Capture the row, then have the peer publish a fresh, fully signed row. |
| `UNVERIFIED` | The signed shape is coherent, but its token verifies under no locally held root; an existing pinned-key check still passes. | either | usable + warning | refused | Verify the issuing root fingerprint out of band, then install that fleet root and restart the reader. |
| `ROW_REPLAYED` | `signed_at` is below the accepted high-water, or equals it with a different row-message digest. | set | refused | refused | Capture the row for evidence; use `a2a mesh fleet forget-signed <gw>` only for an intentional local replay-mark reset. |
| `ROW_CLOCK_AHEAD` | `signed_at` is more than the allowed clock skew ahead of this reader. | either | refused | refused | Check the reader and peer clocks before accepting any newer row. |
| `ROW_KEY_SUPERSEDED` | The token's verified key epoch is below this reader's highest accepted epoch. | set | refused | refused | Install the peer's current enrollment token and make it publish with the latest key epoch. |
| `ROW_SIG_UNKNOWN_VERSION` | `row_msg` uses a message version this reader does not understand. | either | refused | refused | Upgrade this reader before trusting or using the row. |
| `REVOKED` | A correctly bound, root-signed revocation covers this token epoch. | either | refused | refused | Keep the row as evidence; only the root operator may intentionally re-enroll the member at a higher key epoch. |
| `ROW_REVOCATION_MISPLACED` | A valid root-signed revocation is carried by a different gateway's row. | either | refused | refused | Capture the carrying row and revocation for evidence; do not move or copy the record. |
| `STALE_ROW` | An otherwise valid signed row is older than twice its declared-and-clamped re-sign cadence. | set | usable + warning | usable + warning | Check the peer gateway, then run `a2a mesh gateway resign` on that machine. |
| `ROW_ENDPOINT_CONFLICT` | This later row claims an endpoint already held by the incumbent row. | either | visible, but refused for dial/preflight | visible, but refused for dial/preflight | Keep the incumbent endpoint and investigate the later row before dialing it. |
| `TOKEN_EXPIRED` | The row signature and token bindings verify, but the enrollment token is past `exp`. | either | usable + warning | usable + warning | The fleet root renews active, validly signed members automatically; for one that was offline past expiry, follow the manual path under [Token renewal](#token-renewal). No restart is needed. |
| `TOKEN_NOT_YET_VALID` | The row signature and token bindings verify, but the token is before `nbf`. | either | usable + warning | usable + warning | Check local and fleet-root clocks before installing or renewing the token. |
| `row_key_rebound` | A root-attested, strictly higher token epoch intentionally replaces the pinned gateway pubkey. | set | usable + warning | usable + warning | Confirm out of band that the higher epoch matches an owner-approved `fleet enroll --rebind`. |

Verdict precedence is:

```text
REVOKED > ROW_REVOCATION_MISPLACED > ROW_SIG_UNKNOWN_VERSION
  > ROW_SIG_INCOMPLETE > malformation-BAD_SIG > ROW_KEY_SUPERSEDED
  > ROW_REPLAYED / ROW_CLOCK_AHEAD > disagreement
  > UNVERIFIED > UNSIGNED > valid-signed
```

## `gateway_id` derivation

For a key-derived gateway id, base64-decode the enrollment token's
`pubkey_b64`, compute `Sha256` over those public-key bytes, encode the digest as
lowercase hex, and use its first **N characters, where N is at least 16**, as
the suffix. Existing enrollments keep the suffix width with which they were
shipped; do not silently widen and rename them during an upgrade.

## Limits

The connection/session bounds ship enabled at permissive defaults. The six
metered traffic buckets ship at `0`, which means OFF rather than deny; enable
them only at [rollout step 5](#rollout-ordering), after every member reports a
version that understands deferred frames. This is the one calibration table;
other rollout and operations docs should link here rather than duplicate it.

| `[mesh.limits]` key | Shipped default | Calibrated value | Basis |
|---|---:|---|---|
| `notes_per_min` | 0 (off) until §7 step 5 | TBD — set from measured fleet traffic before §7 step 5 | Measure only after the spool-backoff fix; pre-fix five-second retransmits make arrival counts meaningless. |
| `feed_entries_per_min` | 0 (off) until §7 step 5 | TBD — set from measured fleet traffic before §7 step 5 | Set above `replicate::DEFAULT_WANT_ENTRY_CAP` (128 entries, one want-reply catch-up frame), or explicitly exempt catch-up traffic. |
| `feed_bytes_per_min` | 0 (off) until §7 step 5 | TBD — set from measured fleet traffic before §7 step 5 | Measure complete catch-up frames and ordinary deltas; the one-minute bucket must absorb a reconnect burst. |
| `work_offers_per_hour` | 0 (off) until §7 step 5 | TBD — set from measured fleet traffic before §7 step 5 | Use the full hourly allowance as bucket depth, so a nonzero hourly rate can always admit at least one offer. |
| `wants_per_min` | 0 (off) until §7 step 5 | TBD — set from measured fleet traffic before §7 step 5 | Measure per-peer reconnect and anti-entropy request bursts after unknown origins are filtered. |
| `digests_per_min` | 0 (off) until §7 step 5 | TBD — set from measured fleet traffic before §7 step 5 | Measure per-peer reconnect and scheduled anti-entropy bursts over a full minute. |
| `max_unauthenticated_sessions` | 32 | TBD — tighten from measured fleet traffic before §7 step 5 | Ships enabled and deliberately permissive so an honest reconnect storm cannot self-DoS; tighten from observed concurrent handshakes. |
| `handshake_deadline_secs` | 10 | TBD — tighten from measured fleet traffic before §7 step 5 | Ships enabled and deliberately permissive so slow honest reconnects survive; tighten from observed handshake latency. |
| `connects_per_min_per_source` | 60 | TBD — tighten from measured fleet traffic before §7 step 5 | Ships enabled and deliberately permissive so an honest reconnect storm behind one source cannot self-DoS. |
| `handshakes_per_min_per_peer` | 12 | TBD — tighten from measured fleet traffic before §7 step 5 | Ships enabled with a one-minute authenticated-peer burst allowance; calibrate from reconnect frequency. |

Use `a2a mesh gateway status --json` and its per-peer limit counters as the
measurement surface for the calibration pass.

## Revocation and registry access

`a2a mesh fleet revoke <gateway-id>` revokes that member's fleet identity for
dialing, handshakes, and work, but it **does not remove registry access**. The
shared credential in `registry.env` is independent of enrollment revocation.
Only registry credential rotation removes that access: use
`a2a mesh fleet set-registry --url <source>` and follow the ordered
credential-rotation runbook in [docs/mesh-rotation.md](mesh-rotation.md).

Enrollment tokens live 90 days. They renew themselves; see
[Token renewal](#token-renewal) for how, and for the manual path when they
cannot.

## Token renewal

Every gateway enrollment token is valid for 90 days from the moment it was
minted. You do not normally renew it by hand: the fleet root's gateway daemon
does it for every machine in the fleet, its own included.

### What happens automatically

A token is due for renewal when it has `token_renew_days` days or fewer left
(30 by default).

- **The root renews its own token.** The root's daemon checks its own token
  when it starts and every 6 hours after that. When the token is due, it mints
  a new one and installs it. This needs no registry access. The gateway log
  (`mesh/gateway.jsonl`) gets a `token_renewed` row with `"self": true`, and
  `a2a mesh gateway status --json` shows the time under
  `health.renewal.self_renewed_at`.
- **The root renews members.** On each anti-entropy pass the root looks at
  every member row in the registry. It renews a member only when the row is
  validly signed (`valid-signed` in `a2a mesh fleet ls`), the member is
  heartbeating (`state=active`), it is not revoked, and its token is due. The
  root mints a new token for that member with the same key epoch and public
  key and a fresh 90 days, and sends it to the member as a mesh note. It mints
  at most once per member every 7 days. If a newer renewal replaces one the
  member has not picked up yet, the old one is withdrawn so it never piles up.
  The root keeps a record of each renewal in `mesh/renewals/<gateway-id>.json`.
- **The member installs it.** When the renewal note arrives, the member checks
  it the same way `install-token` does (signed by the fleet root, for this
  gateway id and this public key). Two extra rules apply to automatic installs:
  it must be signed by the current or the staged next fleet root, never by a
  retired one, and it must expire later than the token already installed. If
  it passes, the member installs it, re-signs its registry row and logs a
  `token_renewed` row with `"self": false` in `mesh/gateway/gateway.jsonl`.
  If it fails, nothing is written and the note is refused with
  `ingress_refused`, so the root stops re-sending it. Nobody has to act and
  nothing restarts.

A member that has been offline will pick up a renewal once it is back on the
mesh, as long as its token has not expired yet. That is why renewals start 30
days before expiry.

### What you see

On a member:

```sh
a2a mesh gateway status   # token_expires_at and days_remaining for this gateway
a2a doctor                # gateway_enrollment check
```

`a2a doctor` reports `gateway_enrollment` as `ok` while the token has more than
`token_renew_days` days left. Inside the window it warns with
`token_expiring` and the number of days left. After expiry it warns with
`token_expired`, and adds "the gateway is running degraded" when the daemon is
up. On a member the remedy says the root renews this automatically and, if it
has not landed in a day, to ask the root to run
`a2a mesh fleet renew <gateway-id>`. On the root the remedy is
`a2a mesh gateway renew`.

On the root:

```sh
a2a mesh fleet ls
```

Each row has a `renewal=` field: `sent <date>` when the root sent a renewal
that the member has not installed yet, `installed <date>` once the member's row
carries the new token, and `—` when the root never sent one. `a2a doctor` on
the root has a `renewal_loop` check that warns when a renewal was sent more
than 48 hours ago and the member's row still carries the old token. The
`renewal` block in `a2a mesh gateway status --json` lists what the last pass
checked, found due, sent and skipped (with a count per reason).

### Renewing now

On the root, to renew the root's own token immediately, whatever the window:

```sh
a2a mesh gateway renew
```

On the root, to renew a member immediately and send it over the mesh:

```sh
a2a mesh fleet renew <gateway-id>
```

Running `a2a mesh gateway renew` on a member fails with `GATEWAY_NOT_ROOT`:
only the home holding `mesh/fleet/root.key` can mint tokens.

### Manual path: a member that was offline past expiry

A member whose token has already expired cannot receive a renewal over the
mesh, because an expired gateway opens no links. Renew it by hand:

1. On the root, mint the renewal and write it to a file:

   ```sh
   a2a mesh fleet renew <gateway-id> --out token.txt
   ```

   If this fails with `RENEWAL_NOT_ELIGIBLE` (the row is unknown, not validly
   signed, has no recent heartbeat, or is revoked), enroll the member again
   instead. Get its public key by running `a2a mesh gateway identity` on the
   member, then on the root:

   ```sh
   a2a mesh fleet enroll --gateway-id <gateway-id> --pubkey <pubkey-b64> --out token.txt
   ```

2. Copy `token.txt` to the member over a trusted channel.
3. On the member:

   ```sh
   a2a mesh gateway install-token --file token.txt
   ```

The running daemon notices the new token within a minute. You do not need to
restart it.

### Degraded mode

A gateway whose token has expired, or whose token no longer verifies against
any fleet root it holds, does not exit. It starts (or keeps running) in
degraded mode:

- `a2a mesh gateway status` exits 0 and reports `state degraded`.
- `a2a mesh gateway status --json` carries `health.escalation` with `kind`
  (`token_expired` or `token_invalid`), the error `code`, the token's `exp`
  (when it can still be read), and a `remedy` naming the command to run.
- `a2a doctor` warns `token_expired` on `gateway_enrollment`.
- A gateway that starts degraded opens no links, so it neither sends nor
  receives mesh traffic.
- The gateway log gets one `token_expired` row each time it enters degraded
  mode, not one per check.

This also happens to a daemon that is already running: it re-verifies its token
every 60 seconds, and a token that has expired (or no longer verifies) switches
it to `degraded` in place, with the same escalation. Its loops and links are
left running in that case. Peers refuse the expired token at handshake, so
links fail until the token is fixed.

The daemon checks the token again every 60 seconds. As soon as a valid token is
on disk, from `install-token` on a member or from the self-renewal on the root,
it logs `token_recovered` and returns to `running` (a daemon that started
degraded starts its loops at that point). No restart is needed. On the root
this happens by itself, because the self-renewal also runs whenever the token
fails to verify: within seconds of a degraded start, and at the next 60 second
check for a running root (which then never shows `degraded`).

A token minted for a different fleet, gateway id or public key is a
configuration error rather than an expiry. In that case the gateway still exits
with an error at startup.

### Members on an older a2a

Automatic renewal needs the new binary on both ends. A member running a build
from before token renewal (its `a2a mesh gateway --help` lists no `renew`
command) does not install renewal notes, and the root skips members whose rows
are not validly signed. Update such a member with `a2a update`, or renew it
with the manual path above. On the root, `a2a mesh fleet ls` shows such a
member as `renewal=sent <date>` without ever reaching `installed`.

### Changing the window or turning it off

The window is set in `config.toml`:

```toml
[mesh.gateway]
token_renew_days = 30
```

or with the environment variable `A2A_MESH_GATEWAY_TOKEN_RENEW_DAYS`. Set it to
`0` to turn automatic renewal off: the root then renews neither itself nor any
member, and the doctor's `token_expiring` warning is not raised.
`a2a mesh gateway renew` and `a2a mesh fleet renew` still work. The daemon
reads this value when it starts, so restart the gateway after changing it.

## Reader errors

| Code | Meaning | Remedy |
|---|---|---|
| `REGISTRY_SCHEMA_STALE` | The registry is missing columns required by this binary. | On the root machine, run `a2a mesh fleet migrate` before updating members. |
| `SESSION_LIMIT` | A linked peer opened a surplus directional session or exceeded its authenticated handshake rate. | Keep the incumbent link and retry after the one-minute handshake window. |
| `PREAUTH_LIMIT` | The source exceeded a pre-auth bound or missed the handshake deadline. | Verify TLS/authentication reachability and retry after the source window clears. |
| `WORK_POOL_FULL` | This gateway already holds 512 pool offers. | Approve, decline, or expire an offer before accepting another. |
| `FEED_ORIGIN_UNBOUND` | A feed frame claimed an origin other than its authenticated link peer. | The peer sent entries for another member's origin; v1 pins feed origin to the authenticated link peer until entries are signed end to end. |
| `ROOTS_UNREADABLE` | This reader could not load its local `mesh/fleet/root.pub` or `root.pub.next`. | Repair the local root files and permissions before judging any peer row. |
| `ENROLLMENT_REBIND_REQUIRED` | The requested gateway id is already bound to a different key in the owner ledger or live row. | Verify both printed fingerprints out of band, then rerun `fleet enroll` with `--rebind`. |
| `REVOCATION_INVALID` | A revocation record or local cached tombstone is malformed or does not verify under a fleet root. | Preserve the suspect row for evidence, then mint a fresh revocation on the fleet root machine. |
| `ROOT_ROTATION_STAGED` | A staged next-root pair already exists. | Inspect the staged fingerprint, then use `rotate-root --abort` or deliberately restage with `--stage --force`. |
| `ROOT_ROTATION_ABORT_REFUSED` | At least one enrollment was issued under the staged root. | Re-enroll the named gateways under the current root, or use `--abort --force` only after confirming they may be stranded. |
| `ROOT_NEXT_MISSING` | The requested operation needs a staged next-root pair, but it is absent. | Run `a2a mesh fleet rotate-root --stage` on the root machine. |
| `ROOT_PREV_MISSING` | Retirement was requested before a previous-root pair existed. | Promote a staged root before retiring the prior root. |
| `ROOT_NEXT_FLEET_MISMATCH` | A held next or previous root names a different fleet than `root.pub`. | Remove the mismatched file and install only roots from this fleet's signed rotation flow. |
| `ROOT_ANNOUNCEMENT_INVALID` | The rotation announcement is malformed, non-canonical, or not current-root-signed. | Obtain the signed announcement from the root operator; never substitute a bare `root.pub.next`. |
| `ROOT_ANNOUNCEMENT_FLEET_MISMATCH` | A validly signed announcement names a different fleet. | Obtain the announcement for the fleet named by this gateway's `root.pub`. |
| `ROTATION_PHASE_UNMET` | Verified member rows do not yet prove every ledgered gateway is on the target root. | Re-enroll, install, restart, and re-sign the named members before retrying promotion or retirement. |
| `ROTATION_SOAK_UNMET` | Post-promotion handshakes or the configured soak interval are incomplete. | Wait for the missing gateways and interval; `--retire --force` skips only this soak check. |
| `ROTATION_STATUS_UNAVAILABLE` | The owner enrollment ledger or fleet registry credential is absent. | Restore `enrollments.json` and `registry.env` in the fleet owner home before inspecting rotation state. |
| `REGISTRY_SET_REFUSED` | The proposed registry credential exposes a fleet id different from the locally installed root. | Use a credential scoped to the existing fleet; `set-registry` deliberately never re-homes a machine. |
| `GATEWAY_NOT_ROOT` | `a2a mesh gateway renew` ran on a member; only the home holding `mesh/fleet/root.key` can mint tokens. | Wait for the root's automatic renewal, or ask the root to run `a2a mesh fleet renew <gateway-id>`. |
| `RENEWAL_NOT_ELIGIBLE` | `a2a mesh fleet renew` refused the row: unknown, the root itself, revoked, not validly signed, no recent heartbeat, or its token does not verify. | Follow the remedy printed with the error; for a member offline past expiry use `a2a mesh fleet enroll` as described under [Token renewal](#token-renewal). |
| `TOKEN_ISSUER_RETIRED` | An automatic install refused a token signed by the previous (retired) fleet root. | Have the root renew with the current root; a deliberate manual `install-token` can still install it. |
| `TOKEN_NOT_NEWER` | An automatic install refused a token that does not expire later than the installed one. | Nothing to do when a newer token is already installed; otherwise renew again on the root. |
