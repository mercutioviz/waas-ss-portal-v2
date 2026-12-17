# Admin-configurable settings (Tier A) — design

**Date:** 2026-12-17
**Status:** proposed

## Intent and why

The portal logs an admin out several times a day at unpredictable intervals. The
owner wanted to raise the session timeout, but did not want to replace one
hard-coded number with another — so the timeout should become an
administered setting, and since the plumbing for one setting is most of the
plumbing for many, four other groups of operational values come with it.

The motivating complaint is a bug, not just a short timeout. Two findings from
the investigation:

1. **The browser forces the logout.** `app/static/js/app.js:237-239` navigates
   the tab to `/auth/logout` after 30 minutes without `click`, `keypress`,
   `mousemove` or `scroll`. That route calls `logout_user()`
   (`app/routes/auth.py:89`), which clears the remember-me cookie as well as the
   session. Raising `PERMANENT_SESSION_LIFETIME` on its own would not have fixed
   the complaint, and "Remember me" has never been able to prevent it.

2. **Activity resets the client timer but never reaches the server.** Only the
   "Continue Session" button calls `/auth/keepalive`. Moving the mouse at minute
   27 rearms the JS for another 30 minutes while the server-side cookie keeps
   ageing on its original schedule. The session then dies with the warning modal
   never shown. Combined with browser throttling of `setTimeout` in hidden and
   frozen tabs, this is what makes the logout interval feel random.

So the work is: fix the session mechanism so client and server cannot disagree,
and expose the values that govern it — plus four other groups — through the
admin dashboard.

## Goals

- One administered value governs session expiry; the browser and the server
  both derive from it and cannot drift.
- Activity in the page genuinely extends the server session.
- The warning modal appears reliably before expiry.
- Retention, SMTP, branding and WaaS API client tuning are editable without a
  deploy.
- The SMTP password is encrypted at rest, consistent with every other
  credential this application stores.
- Every change is attributable: who, when, old value, new value.

## Non-goals

- Tier B settings (probe budgets, proxy sessions, pagination, scheduler
  cadences, upload ceilings, traffic windows, rate limits, default locale).
- Tier C analysis thresholds (`traffic_insights`, `config_advisor`,
  `fp_scoring`, `review_service`, `logpull/abuse`). These calibrate
  recommendation algorithms; making them global mutable state would make
  findings irreproducible.
- `SECRET_KEY`, `DATABASE_URL`, `SQLALCHEMY_*` — never administered.
- Per-user preferences. Everything here is system-wide.

## Anti-goals

Things that would make this a failure even if it worked:

- A settings page that silently does nothing until someone restarts the
  service. If a value cannot take effect live, the page must say so on that
  field.
- A second source of truth. The registry below replaces the literals; it must
  not sit alongside them.
- A plaintext secret in the database. The SMTP password is the first secret
  that would land in `system_settings`, and `get_all_settings()` must not be
  able to leak it.

## Constraints

- **`SystemSettings` already exists** (`app/models.py:406-481`) with
  `get_setting` / `set_setting` / `get_all_settings`, type coercion for
  string/bool/int/json, and `updated_at` / `updated_by`. It has never been
  wired to anything: the only write in the codebase seeds `app_name`
  (`app/__init__.py:446`), which nothing reads. Build on it; do not add a
  second store.
- **Single gunicorn worker** (`gunicorn.conf.py:48`, pinned by a test). A
  process-local cache needs no cross-process invalidation.
- **`SystemSettings.get_setting` is an uncached query per call.** Anything on a
  per-request path needs caching.
- **Flask-Mail 0.10.0 snapshots config at `init_app`** into
  `app.extensions["mail"]`. Changing `app.config['MAIL_*']` afterwards has no
  effect; the state must be rebuilt.
- **Encryption is tied to `SECRET_KEY`** (`app/encryption.py:12-16`, SHA-256 of
  the secret). CLAUDE.md already warns that rotating `SECRET_KEY` orphans stored
  credentials. This adds the SMTP password to that list.
- **WTForms validators are bound at class-definition time**
  (`app/forms.py:51`, `:216`, `:267`). A dynamic password minimum cannot be a
  plain `Length(min=...)` in the class body.
- The portal writes against the live upstream WaaS API. A longer session is a
  deliberate loosening of posture, accepted by the owner as the point of the
  exercise.

## Approaches

Three ways to fix the session half were considered. The other four groups had
no equivalent fork — they are the same plumbing applied to uncontroversial
values.

**A. One setting, both layers derived from it, plus a working keepalive.**
*(chosen)* The lifetime lives in `SystemSettings`; a `before_request` hook
applies it to `app.config`, and the same value is injected into the page so the
JS computes its timers from it rather than holding a second copy. Activity
throttles a real `/auth/keepalive` ping so presence extends the server session.
Trades off the most moving parts, and an open tab holds a session alive while
the user is at their desk — which is the requested behaviour, but a posture
change.

**B. Delete the client-side logout; rely on server expiry alone.** Smallest
surface, drift impossible by construction. Rejected: no warning before expiry,
and an idle tab keeps showing authenticated content until a click bounces it to
the login page. On a portal where a user may be part-way through editing a
security rule, losing the warning is the wrong trade.

**C. Fix "Remember me" instead** — set `REMEMBER_COOKIE_DURATION`, stop the JS
logging out, leave the short session alone. Rejected as the primary mechanism:
a long-lived auth cookie on a portal that writes to live customer accounts is
the riskiest option, and it leaves the silent-logout bug in place for anyone who
does not tick the box. The remember-cookie duration is still made configurable
under A, because its current effective value (365 days, the Flask-Login default,
never set) is worse than anything we would choose deliberately.

## Design

### Settings registry

New module `app/settings_registry.py`: a declarative list of every administered
setting. One entry per setting, carrying key, value type, default, label, help
text, validation bounds, group, and how the value takes effect (`live`,
`reinit`, `restart`).

The registry is the single source of truth for defaults. Where `config.py`
already holds a default, the registry references it rather than copying the
number, so the two cannot diverge.

### Accessor and cache

New module `app/settings.py` exposing `get(key)` and `set(key, value, user)`.

- `get` reads a per-app cache held in `app.extensions['settings_cache']`,
  falling back to `SystemSettings.get_setting` and then the registry default.
  Keying the cache on the app object rather than the module keeps test apps
  isolated from each other.
- `set` writes through `SystemSettings.set_setting`, clears the cache entry,
  runs the setting's apply hook, and writes an `AuditLog` entry.
- Unknown keys raise. A typo should fail loudly, not return `None` forever.

### Encrypted values

*(Builder's call, settled during review.)* This logic lives in the
`SystemSettings` model, not in the new accessor, so that redaction holds even
for a caller that reaches the model directly. `get_setting` / `set_setting` /
`get_all_settings` are static methods whose only current call site is the
`app_name` seed at `app/__init__.py:446`, so extending them is safe.

A new `value_type='encrypted'`:

- `set_setting` encrypts with `encrypt_value` before storing; `get_setting`
  decrypts on read.
- `get_all_settings()` returns a redaction sentinel for encrypted entries
  instead of the plaintext, so a settings dump cannot leak the password.
  Retrieving the real value requires an explicit `get_setting` call.
- No Alembic migration: this reuses the existing `value` and `value_type`
  columns.

### Applying a change

*(Builder's call, settled during review.)* There is **one** generic sync
mechanism, not a hook per group. Registry entries that back a Flask config
value carry a `config_key`, and a single `before_request` loop pushes all of
them into `app.config` from the cache. Save-time apply hooks exist only for
state that `app.config` cannot express — in Tier A, that is SMTP alone.

This matters because `WaasClient.__init__` (`app/waas_client.py:65-66`) reads
`current_app.config.get('WAAS_API_TIMEOUT')` and `...('WAAS_API_RETRY_TOTAL')`
directly. Without a sync step those settings would be written to the database
and silently never take effect. The generic loop covers them for free.

| Group | Mechanism | Effect |
|---|---|---|
| Session lifetime, remember-cookie | generic `config_key` sync | live |
| WaaS API timeout / retries | generic `config_key` sync | live for clients built after the change |
| Lockout, password policy | read from settings at validation time | live |
| Retention | cleanup functions read at call time | live |
| SMTP | apply hook rebuilds `app.extensions['mail']` via `mail.init_app()` | live |
| Branding | context processor | live |

Nothing in Tier A requires a restart. The `restart` apply mode exists in the
registry for Tier B later; fields carrying it render a badge saying so.

### Session mechanism (approach A)

- `session_lifetime_minutes` (**default 480 — eight hours**, raised from the
  current 30 by the owner's decision) and `session_warning_minutes` (default 2)
  are injected into `base.html` as data attributes. `app.js` reads them in
  place of its `WARNING_MS` / `LOGOUT_MS` constants.

  The default changes rather than staying at 30, because the complaint that
  prompted this work is a daily one: shipping the old default would leave it
  unfixed until someone visited the new page. Eight hours covers an ordinary
  working day's idle gaps, so an active user logs in about once a day.
- `session_warning_minutes` is validated to be less than the lifetime.
- Activity events call a throttled `/auth/keepalive` — at most once per 60
  seconds — so the server session tracks real presence. The existing endpoint
  (`app/routes/auth.py:121`, rate-limited 100/min) is sufficient; the throttle
  lives in the browser.
- The forced-logout redirect stays, but can now only fire when the server
  session is genuinely gone, because activity extends both layers together.
- `remember_cookie_days` becomes a setting applied to
  `REMEMBER_COOKIE_DURATION`. Its default drops from the effective 365 days to
  14. This is a deliberate behaviour change for anyone currently relying on the
  old default.

### Settings covered

**Session and auth** — `session_lifetime_minutes` (480),
`session_warning_minutes` (2), `remember_cookie_days` (14, from 365),
`lockout_threshold` (5), `lockout_duration_minutes` (15),
`password_min_length` (8).

The password minimum requires moving the `Length` validator out of the form
class body into the form's `__init__`, since class-body validators bind at
import. It applies to new and changed passwords only; existing passwords are
not invalidated.

**Retention** — `site_profile_retention_days` (30),
`security_metric_retention_days` (90), `traffic_hint_retention_days` (7),
`log_pull_raw_retention_days` (3), `log_pull_result_retention_days` (30),
`comparison_raw_retention_days` (14). `admin/storage.html` already displays two
of these read-only; those displays switch to the administered values.

*(Builder's call, settled during review.)* The existing module constants in
`app/background_tasks.py:15-20,882-890` are **kept**, as the registry's
declared defaults. The anti-goal below forbids a second source of truth for the
*live* value, not for the default — the cleanup functions stop reading the
constants and read settings instead, while the registry points at the constants
for its defaults. This leaves `tests/test_traffic_comparison.py:178`,
`tests/test_logpull.py:20-21`, `tests/test_security_metric_snapshot.py:10` and
`tests/test_traffic_hints.py:13`, which import those names directly, working
unchanged.

**SMTP** — `mail_server`, `mail_port`, `mail_use_tls`, `mail_username`,
`mail_password` (encrypted), `mail_default_sender`. Plus a "Send test email"
button that sends to the logged-in admin's address and reports the result,
since there is currently no way to test the relay short of triggering a real
password reset.

**Branding** — `app_name` (already seeded, currently unread),
`public_base_url`.

**WaaS API** — `waas_api_timeout` (30), `waas_api_retry_total` (1).

### Validation bounds

*(Builder's call, settled during review.)* Every numeric setting is bounded, so
the form cannot be used to put the portal into a state that needs a shell to
undo.

| Setting | Default | Min | Max |
|---|---|---|---|
| `session_lifetime_minutes` | 480 | 5 | 10080 (7 days) |
| `session_warning_minutes` | 2 | 1 | 60 |
| `remember_cookie_days` | 14 | 1 | 90 |
| `lockout_threshold` | 5 | 3 | 20 |
| `lockout_duration_minutes` | 15 | 1 | 1440 |
| `password_min_length` | 8 | 8 | 128 |
| `site_profile_retention_days` | 30 | 1 | 365 |
| `security_metric_retention_days` | 90 | 1 | 365 |
| `traffic_hint_retention_days` | 7 | 1 | 90 |
| `log_pull_raw_retention_days` | 3 | 1 | 30 |
| `log_pull_result_retention_days` | 30 | 1 | 365 |
| `comparison_raw_retention_days` | 14 | 1 | 90 |
| `waas_api_timeout` | 30 | 5 | 120 |
| `waas_api_retry_total` | 1 | 0 | 5 |

Three of these bounds are not arbitrary:

- `session_warning_minutes` must also be less than `session_lifetime_minutes`,
  checked as a cross-field rule. The 5-minute floor on the lifetime keeps the
  60-second keepalive throttle meaningful; below that the warning and the
  throttle would interleave unpredictably.
- `password_min_length` floors at the current 8. The field can strengthen the
  policy but not weaken it.
- `waas_api_timeout` caps at 120 to match gunicorn's worker timeout
  (`gunicorn.conf.py:53`). A longer API timeout cannot be honoured — the worker
  is killed first — so allowing one would only mislead.

`log_pull_raw_retention_days < log_pull_result_retention_days` is additionally
enforced as a cross-field rule; `tests/test_logpull.py:693` already asserts
that relationship holds.

### `public_base_url` validation

This value is security-load-bearing. CLAUDE.md explains why: the WaaS edge
rewrites `Host`, the rewritten name resolves straight to this origin, and a
password-reset link built from the wrong name sends the recipient around WaaS
protection and onto a certificate that does not cover it. Making it editable
means an admin can point reset links anywhere.

It is included, with the scheme constrained to `https` and the value required
to parse as an absolute URL with a host and no path, and with the reasoning
shown inline on the field. Validation cannot establish that the name is
*correct*, only that it is well-formed — so the field carries a warning, and
changes to it are audited like any other.

### Admin UI

New route `/admin/settings` (GET and POST), `@login_required` +
`@admin_required`, consistent with the rest of `app/routes/admin.py`. A single
WTForms form rendered in grouped sections, following the Bootstrap 5.3 card
conventions of the existing admin templates.

Each field shows its current value, its default, and a badge for how the change
takes effect. Each has a "reset to default" control. Only changed keys are
written on save.

Navigation: an entry in the admin dropdown in `base.html` alongside Dashboard /
Users / Audit Log / Storage, and a corresponding entry in the command palette
list at `base.html:402-405`.

### Audit

Each changed key writes an `AuditLog` entry with action `settings_update`,
`resource_type='setting'`, and details naming the key and the old and new
values. Encrypted values are recorded as changed without either value appearing
in the log. `SystemSettings.updated_by` is set in the same operation.

## Testing

Extends the existing suite in `tests/` (CLAUDE.md: do not bootstrap a second
one). Coverage to include:

- Registry defaults agree with the `config.py` values they replace.
- Encrypted round-trip; `get_all_settings()` redacts rather than decrypts.
- Cache returns updated values after `set` and stays isolated between app
  instances.
- The generic `config_key` sync applies the lifetime to `app.config`, and
  applies `waas_api_timeout` / `waas_api_retry_total` such that a `WaasClient`
  built afterwards picks them up. The second case is the one the review caught
  as silently broken in an earlier draft, so it gets an explicit test.
- Cross-field rules reject `session_warning_minutes >= session_lifetime_minutes`
  and `log_pull_raw_retention_days >= log_pull_result_retention_days`; numeric
  settings reject values outside their bounds.
- `base.html` injects the lifetime and warning values; the JS has no competing
  literals left.
- Keepalive extends the server session.
- Lockout and password-minimum honour their settings.
- Saving SMTP rebuilds the mail state.
- `public_base_url` rejects `http`, relative values and paths.
- `/admin/settings` is reachable only by admins and rejects non-POST mutation.
- An audit entry is written per changed key, with encrypted values redacted.

## Risks

- **`SECRET_KEY` coupling.** The SMTP password joins the stored API keys in
  being undecryptable if `SECRET_KEY` is rotated without a decrypt-and-re-encrypt
  pass. `SECRET_KEY` is still the inherited dev default (CLAUDE.md, "Open after
  cutover"), so a rotation is plausible future work; this adds one more item to
  that operation.
- **The eight-hour default loosens posture** on a portal holding credentials
  that affect live customer WaaS accounts: an unlocked laptop stays an
  authenticated session for a working day. Accepted deliberately by the owner,
  as the point of the exercise. The value is administered, so it can be pulled
  back from the page rather than by a deploy.
- **`remember_cookie_days` default change** (365 → 14) will log out anyone
  currently relying on the old effective default, once their cookie passes the
  new age.
- **`public_base_url` misconfiguration** can route password-reset links around
  WaaS protection. Mitigated by validation and an inline warning, not
  eliminated.

## Left to the builder

- Form layout within the grouped sections, and whether sections are tabs or
  stacked cards.
- Exact cache representation and invalidation signature.
- Wording of help text and badges.
- Whether the test-email button reuses `report_service`'s send path or builds
  its own `Message`.
