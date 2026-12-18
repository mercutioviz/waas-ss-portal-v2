# PoC Mode (geo-only enforcement) — design

**Date:** 2026-12-18
**Status:** proposed

## Intent and why

A common proof-of-concept shape is: the customer wants to see WaaS enforce
**geo blocking** while every other protection only watches and logs. WaaS has no
native way to express that. Its protection mode (`PATCH
/applications/{app}/basic_security/`, `protection_mode` ∈ `Active | Passive`) is
all-or-nothing — Passive stops everything blocking, Active lets everything
block.

The only mechanism that discriminates is the violation-response action table
(`/applications/{app}/violation_responses/policies/`), where each named policy
carries its own `action` ∈ `Protect and Log | Protect with no Log | Allow and
Log | None`. Leaving `GeoIP Policy Matched(342)` enforcing while every other
blocking policy drops to `Allow and Log` produces exactly the POC shape, in one
place, with the app left in Active mode.

**A rejected alternative is recorded here because it looks right and is not.**
`IpReputationResponseSchema` exposes `apply_policy_at`, and Barracuda's
appliance documentation states that Passive mode does not suppress
network-layer rules — implying that geo blocking pinned to the network layer
would keep enforcing under a Passive app, giving the same outcome with a
two-field write. That behaviour **does not carry to WaaS**; `apply_policy_at`
has no effect there. Verified against the live API on 2026-12-18. Anyone
revisiting this should not spend the afternoon rediscovering it.

## Goals

- One toggle per application turns the POC shape on and off.
- Turning it on records the exact prior state of every policy it changes.
- Turning it off returns those policies to the recorded state.
- The toggle is attributable and visible in config history alongside every
  other config-mutating action.
- A half-applied turn-on is always recoverable by turning it off.

## Non-goals

- **Anything outside the violation-response table.** PoC mode does not touch
  `ip_reputation` (including `blocked_countries`), `protection_mode`, or any
  other component. Whether geo blocking is configured at all, and whether the
  app is in Active mode, are the SA's or the customer's job. This feature makes
  one table consistent with a POC and nothing else.
- Multiple applications at once. One app per toggle; the existing bulk-security
  page is the precedent if that is wanted later.
- Drift detection while PoC mode is on (see Known limitations).
- Trial-report integration (see Known limitations).

## Anti-goals

Things that would make this a failure even if it worked:

- **Silently leaving something able to block.** The whole promise to the
  customer is "only geo blocks." A policy that still denies because it used
  `Close Connection` rather than a response page would break that promise
  invisibly.
- **A turn-off that does not restore.** If the recorded state cannot be
  replayed, the SA is left hand-repairing a table of dozens of rows against no
  reference.
- **A second rollback path.** Config history already reverts config mutations.
  PoC mode must use that machinery, not grow a parallel one that can disagree
  with it.

## Approaches

Three shapes were considered for the violation-response route.

1. **A predefined raw config in `app/seed.py`.** Cheapest — roughly thirty
   lines. Rejected: a `Feature` row carries static JSON for a single endpoint,
   and the policy set that needs flipping is per-app and unknown until read.
   It also has no inverse, so turn-off would have no recorded state to replay.
2. **A toggle on the application's security page (chosen).** Read the table,
   snapshot it, flip the blocking policies except GeoIP, record one
   `ConfigSnapshot`. Turn-off is that snapshot's revert. Inherits the existing
   history, diff and audit surfaces.
3. **A first-class trial profile** — a named application state with enter/exit,
   drift detection and trial-report integration. The right destination if POCs
   become a recurring workflow, but most of its value is in reporting that has
   not been asked for yet. Deferred.

Chosen: **2**. It is the smallest shape that has a real inverse, and the only
one that survives a policy table varying between applications.

## Behaviour

### Turning PoC mode on

1. `GET /applications/{app}/violation_responses/policies/`.
2. Classify each policy:
   - **GeoIP** — `name` is `GeoIP Policy Matched(342)`, or ends with `(342)`.
     Never changed.
   - **Blocking** — `action` ∈ {`Protect and Log`, `Protect with no Log`}.
     These are what change.
   - **Everything else** (`Allow and Log`, `None`) — already non-blocking,
     left alone.

   Note the criterion is `action`, not `deny_response`. A policy set to `Close
   Connection` or a redirect still denies the request; selecting on "sends a
   response page" would leave those enforcing and quietly break the POC
   promise.
3. Record a `ConfigSnapshot` **before any write**, `resource_type`
   `poc_mode_enable`, `payload_before` holding the full policy objects for
   every policy about to change.
4. `PATCH .../policies/{name}/` with `{'action': 'Allow and Log'}` for each.
5. If the GeoIP policy is absent, or present but not blocking, apply anyway and
   flash a warning naming what was found — the SA may be configuring geo
   separately, but a POC where nothing enforces is worth saying out loud.
6. If nothing is blocking, change nothing and say so.

### Turning PoC mode off

Replay `payload_before`: for each recorded policy, `PATCH .../policies/{name}/`
with the recorded object minus `name`. Policies PoC mode never touched are not
written — the feature does not claim to manage them.

This is a blind restore. A mid-POC edit to one of the managed policies is
overwritten, which is the predictable promise: off returns the table to how it
looked when on was pressed.

### State

PoC mode is **on** for an application iff a `poc_mode_enable` `ConfigSnapshot`
exists for that `(account_id, app_id)` with `reverted_at IS NULL` **and
`reverted_from_id IS NULL`**. There is no new model and no second source of
truth.

That second clause is load-bearing, and the first draft of this spec omitted
it. `revert_snapshot` records an undo as a *new* snapshot carrying the original
`resource_type` with `reverted_at` still NULL — so without it, turning PoC mode
off re-asserts that PoC mode is on, and pressing Off again flips every policy
back to `Allow and Log` while reporting that it restored them. Only a row that
reverts nothing is an enable.

Turning off *is* `revert_snapshot()`. The revert button on the config-history
detail page and the Off button on the security page run the same code and
cannot disagree.

### Partial failure

The snapshot is written before the first PATCH, so a turn-on that dies halfway
still leaves PoC mode "on" with a complete record of the prior state. The page
reports which policies succeeded and which failed; turning off rolls the whole
recorded set back. The failure mode is never "half-changed with no reference."

## Shape of the code

- `app/poc_mode.py` — pure functions, no Flask, no client: `is_geoip_policy`,
  `classify_policies`, `plan_enable`. Mirrors how `app/config_apply.py` keeps
  routing logic out of the routes.
- `app/waas_client.py` — `get_violation_response_policies`,
  `update_violation_response_policy`. Policy names contain spaces and
  parentheses, so the name is `urllib.parse.quote(name, safe='')` before
  interpolation — no other client method needs this today, which is why no
  helper exists yet.
- `app/config_history.py` — a `poc_mode_enable` branch in `revert_snapshot`.
- `app/routes/applications.py` — `POST .../poc-mode/enable` and
  `POST .../poc-mode/disable`, both POST-only with a `csrf_token` hidden input,
  both gated on `can_write(perm)` and a non-viewer role, both writing an
  `AuditLog` entry.
- `app/templates/applications/security.html` — one card: current state, who
  turned it on and when, what would change (or did), the GeoIP policy's status,
  and the toggle. The policy read is wrapped so a failure degrades the card
  rather than the page, following the recommendations panel above it.
- `app/routes/config_history.py` — label and badge for the new resource type.

## What is left to the builder

- Whether the turn-on runs synchronously or needs the existing bulk-progress
  pattern. One `PATCH` per blocking policy, and the size of a real table is not
  yet known. Measure it against a live application first: synchronous if it
  comfortably fits, the progress pattern if not.
- Whether replaying the full recorded policy object succeeds, or whether some
  fields are read-only and the restore must send `action` alone. Verify against
  a live application; `action`-only is the fallback.
- Exact card layout and copy.

## Known limitations

- **The trial report will misdescribe a PoC-mode app.** `app/trial_report.py`
  keys its headline off `protection_mode == 'Passive'`. Under PoC mode the app
  is Active, so the report will say blocking was on when only geo was. Fixing
  that means teaching the report to read the enforcement surface rather than
  one field, and is out of scope here.
- **No drift detection.** A policy added or reset to a blocking action while
  PoC mode is on will block, and nothing will notice until someone looks.
- **`(342)` is assumed stable.** It is a Barracuda attack-action id and should
  be product-wide, but it is a constant in our code matching a string in
  theirs.
