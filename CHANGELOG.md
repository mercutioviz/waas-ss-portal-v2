# Changelog

All notable changes to the WaaS Self-Service Portal v2.

Format loosely follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

---

## [Unreleased]

### Added — Admin-configurable settings, and the session timeout they were built to fix

The portal's owner kept coming back to a browser tab after being away and
having to log in again, several times a day, at no predictable interval. That
alone would have been a one-line config change, but fixing it properly needed
the session lifetime to be administrable rather than re-hardcoded — so the
plumbing was built once for a whole tier of settings, and the session fix is
the one that actually mattered.

- **`/admin/settings`** — one page, grouped into cards (session and
  authentication, data retention, email/SMTP, branding, WaaS API client),
  backed by `app/settings_registry.py` as the single source of truth for what
  exists, its default, its bounds and what it means. Values are stored in
  `system_settings` and read through `app/settings.py`, which caches the
  effective value per app and resolves cache → stored row → registry default,
  logging and falling back to the default rather than ever propagating a bad
  stored value into `app.config`. A per-setting reset button restores the
  registry default by deleting the stored row (so a later release's new
  default is picked up rather than pinned); a "send test email" button proves
  the stored SMTP settings work without waiting for a real password reset.
- **Session lifetime defaults to 480 minutes (8 hours)**, with a 2-minute
  expiry warning, both now administrable instead of the old hardcoded 30/2.
  The "Remember me" cookie now expires after 14 days instead of inheriting
  Flask-Login's 365-day default (`config.py` never set
  `REMEMBER_COOKIE_DURATION` itself, so the 365 days was never a number
  anyone chose).
- **Two session defects, found while building the above, explain the "random
  amount of time" complaint:**
  - `app/static/js/app.js` navigated the tab straight to `/auth/logout` after
    30 minutes of no `click`/`keypress`/`mousemove`/`scroll`. That route
    calls `logout_user()`, which clears the remember-me cookie too — so
    checking "Remember me" never actually protected anyone from this timer.
  - Activity reset the *client-side* countdown but never told the server;
    only clicking "Continue Session" in the warning modal called
    `/auth/keepalive`. So moving the mouse at minute 27 rearmed the browser
    for another full 30 minutes while the server-side session cookie kept
    ageing on its own schedule set at login — and the session died with the
    warning modal never shown, because the client thought it had just been
    reset. Browser throttling of `setTimeout` in a backgrounded tab explains
    the rest of the variability in how long it took. Activity now also sends
    a throttled keepalive to the server (at most once a minute, via
    `/auth/keepalive`), so the two clocks can't drift apart.
- The SMTP password joins the credentials a `SECRET_KEY` rotation would
  orphan — see the `SECRET_KEY` row in CLAUDE.md's Paths & names table.

### Known limitations

- **`public_base_url` validation is shape-only.** It rejects non-`https`,
  userinfo, whitespace, a path, a query or a fragment — but it cannot tell
  the edge-fronted hostname from the one that resolves straight to this
  origin. Per CLAUDE.md's Hostnames section, the wrong-but-well-formed name
  is exactly the silent downgrade that routes a visitor around the WAF.
  "Validated" is not "safe"; the protection is the field's help text and the
  admin's care.
- **The settings page renders English labels under any locale.**
  `app/settings_registry.py` is deliberately Flask-free, so its `label` and
  `help_text` are not `_l()`-wrapped. The page chrome translates; the field
  labels and help text do not.
- **CSRF is enforced on the settings page's own two non-`FlaskForm` POSTs**
  (`/admin/settings/reset`, `/admin/settings/test-email`, both checked by
  `_csrf_token_is_valid()` in `app/routes/admin.py`) **but remains
  unenforced on every other non-`FlaskForm` POST in the app** — storage,
  migration and their siblings still carry a decorative `csrf_token` input
  with no route-side check, as already noted at `app/routes/migration.py:68`.
  Closing that gap app-wide is its own job.
- **The CSRF token expires after an hour** (flask-wtf's `WTF_CSRF_TIME_LIMIT`
  default of 3600 seconds, not overridden here), so a settings page left open
  longer has to be reloaded before anything on it can be submitted. This
  affects **all three** of the page's actions, Save included —
  `SystemSettingsForm` is a `FlaskForm`, so WTForms checks its token as part
  of `validate_on_submit()`. Reset and Send test email flash "That request
  could not be verified"; Save re-renders the page with a banner at the top
  of the form and beside the Save button saying the token is no longer valid
  and to reload. Nothing is saved either way, and nothing is lost but the
  edits made since the page was opened. Raising the limit is an app-wide
  change affecting every form in the portal, so it is deliberately not made
  here.

### Fixed — Every scheduled job was running twice

Found while reviewing portal health on 2026-12-17: in production the arbiter
and the worker were each firing every APScheduler job. Six hours of journal
showed perfectly symmetric per-PID counts — `run_due_comparisons` 70/70,
`run_reports` 23/23, `capture_security_metrics` 6/6, each nightly cleanup 1/1.
The visible cost was doubled WaaS API calls, arriving as pairs of identical
requests about a second apart.

- **Cause:** `preload_app = True` makes `create_app()` — and the
  `scheduler.start()` at the end of it — run in the gunicorn *arbiter*, before
  fork. The gevent worker class monkey-patches threading before preload, so
  APScheduler's background thread is really a greenlet; greenlets live in
  process memory, so `fork()` handed the worker a live, running scheduler.
  Both processes have exactly one OS thread, which is what confirmed the
  mechanism.
- **Fix:** the arbiter now only *registers* the jobs. `gunicorn.conf.py` sets
  `WAAS_SCHEDULER_DEFERRED=1` at config-load time (which gunicorn does well
  before it preloads) and starts the scheduler in the worker from its
  `post_worker_init` hook.
- **`post_worker_init`, not `post_fork`:** gunicorn calls `post_fork` *before*
  `GeventWorker.init_process()` runs `hub.reinit()`, so a greenlet spawned
  there would bind to the stale pre-fork hub. `post_worker_init` runs at the
  end of `init_process()`, after the hub exists.
- Only an explicit `"1"` defers, so a stray value cannot leave a deployment
  with no scheduler at all — the quieter and worse failure.
- Nothing customer-visible had doubled: there are no active scheduled reports
  and `report_runs` is empty, so no report was ever sent twice, and metric
  snapshots did not duplicate. Anyone activating a scheduled report would have
  hit it, though.
- The fix assumes `workers = 1`; a test pins that, since the hook runs per
  worker and raising the count would bring the double-run back N-fold.

### Added — Filterable application pickers

Every place the portal asks you to choose an application is now sorted by
name and filters as you type. The prompt was the new-traffic-analysis form on
an account with close to 400 applications: the options arrived in WaaS API
order, so there was no position to scroll to, and the browser's own type-ahead
only matches from the first character and resets after a pause.

- **Sorted server-side**, at the three view routes and at
  `/applications/api/list` — which is what feeds the three pickers that are
  rebuilt by JavaScript after an account is chosen. An application with no
  name sorts as `''` rather than raising mid-render.
- **Type to filter** on the five application pickers: traffic analysis,
  traffic comparison, certificate upload, template apply, raw-config apply.
  Case-insensitive substring match on the name, with a "Showing 3 of 387"
  count, arrow keys, Enter and Escape.
- **Progressive enhancement, no new dependency.** The native `<select>` stays
  in the DOM and remains the source of truth, so the preflight estimate, the
  compare planner and the template preview keep working untouched — and with
  JavaScript off the picker is still an ordinary dropdown.
- The select is hidden by CSS and never `display:none`: Chrome refuses to
  submit a form whose invalid `required` control cannot be focused, and shows
  no message when it refuses, which looks like a dead button.
- Option labels are set with `textContent`, never `innerHTML` — application
  names are customer-controlled text.


## [v2.1.2] — 2026-12-19

PoC mode: the geo-only enforcement a proof-of-concept needs, which WaaS has
no native way to express.

### Added — PoC mode (application security page)

A customer evaluating WaaS commonly wants geo blocking *enforcing* while every
other protection only watches and logs. `protection_mode` cannot say that — it
is `Active` or `Passive` for the whole application. The per-policy
violation-response action table can, because each policy carries its own
`action`.

- **One toggle per application.** On drops every blocking policy to `Allow and
  Log` except `GeoIP Policy Matched(342)`; off replays the state recorded at
  turn-on. Selection is on `action`, not `deny_response` — a policy set to
  `Close Connection` denies as surely as one that sends a response page, and
  selecting on the response would have left it enforcing.
- **It touches the violation-response table and nothing else.** Not
  `ip_reputation`, not `protection_mode`. Whether geo blocking is configured at
  all stays the SA's decision.
- **Rollback is the existing one.** State is a `ConfigSnapshot`, so turning PoC
  mode off *is* `revert_snapshot()` — the security page's button and the
  config-history revert button are the same code and cannot drift apart. The
  snapshot is written before the first write, so a run that dies halfway is
  still fully recoverable.

### Validated against a real application

234 blocking policies on one account's application. Two things only a live run
could have shown:

- **WaaS refuses to make some policies permissive.** `Malformed Content
  Length(123)` and its `protocol-violations` siblings answer `400` with
  `{"action": ["Follow up action is not editable"]}` — the same reason
  malformed HTTP is denied even in Passive mode. These are reported as an
  expected outcome rather than a failure, and **restore tolerates them too**:
  counting a refusal as a failure meant PoC mode could never be turned off.
- **84 seconds of serial PATCHes.** Writes now fan out through
  `app/greenlet_pool.py`, a bounded pool that pushes a Flask app context per
  greenlet — `WaasClient._ensure_auth` decrypts credentials through
  `current_app`, and greenlets inherit nothing.

API errors now carry the API's own explanation; `WaasClient` builds the
exception message from the status line alone, so a failure used to surface as
a bare "HTTP 400".

### Known limitations

- `IpReputationResponseSchema` exposes `apply_policy_at`, and Barracuda's
  appliance documentation implies a network-layer geo rule keeps enforcing
  under a Passive application. **That does not carry to WaaS — the field has no
  effect there.** Recorded so it is not rediscovered.
- Refusal detection matches the vendor's prose (`not editable`) because the
  status is a plain 400. If the wording changes, refusals degrade to ordinary
  failures — noisy, not dangerous.
- `app/trial_report.py` still keys its headline off `protection_mode ==
  'Passive'`, so it will describe a PoC-mode application as fully protected.
- No drift detection: a policy added or reset to a blocking action while PoC
  mode is on will block, and nothing notices.
- One application at a time; no bulk surface.

### Test suite

1799 tests passing (`python -m pytest -q`, ~3 minutes).

## [v2.1.1] — 2026-12-11

The Traffic Analysis Advisor, and a redirect that was quietly walking people
around WaaS.

### Added — Traffic Analysis Advisor (`/traffic/advisor`)

Answers the question the new-analysis form provokes and cannot answer: of an
account's hundred applications, which is a multi-hour log pull actually worth
running on? Every application is measured — exact counts from the v4 logs API
plus the v2 bandwidth report, nothing sampled or extrapolated — and ranked by
what a pull would find.

- **Two rankings, because they disagree.** On the account this was built
  against, 16 of 95 applications hold 80% of the bytes and 19 hold 80% of the
  requests, and they are not the same applications. The largest by requests is
  7th by bytes; one application at 86,706 requests holds 214 GB at 2.6 MB per
  response. A single ranking hides whichever one you are not looking at.
- **Named findings, never a score.** Each carries the count it came from and
  the analysis layer that would act on it — "analyze this app" without naming
  the analysis is not advice anyone can follow.
- **Families.** 32 near-identical sites in one customer's farm are one
  recommendation, not 32; a family is reported once with its totals pooled and
  one member named to pull. On the live account this collapsed 95 applications
  into a worklist that avoided 36 redundant pulls.
- **A cost model** separating a pull worth running now from one worth sampling,
  so the report never recommends work it has not priced.
- Read-only throughout. Nothing is changed on the account and no customer
  origin is contacted.

Validated end to end against a real 95-application account: 501 counts in
637s, 151.2M requests, 14,186 GB metered, every application counted.

Reachable from the Observability menu (above Traffic Analysis, since it is the
step before it), the command palette, a button on the traffic index, and a hint
under the application picker on the new-analysis form.

### Fixed — redirects were sending visitors around WaaS

Typing a blueprint index without its trailing slash — `/traffic/advisor` —
returned a 308 to `https://portal.waaslab.com/traffic/advisor/`. That hostname
resolves to this origin directly, while `ssportal.waaslab.com` and
`v2.ssportal.waaslab.com` resolve to the WaaS edge, so following the redirect
moved the browser off the protected path for the rest of its session: no WAF,
no bot mitigation, no rate limiting, on a certificate covering none of it.

Nothing in nginx redirected. The absolute `Location` was Werkzeug's
canonical-slash 308 — triggered by every blueprint index, since each is
registered at `/` under a `url_prefix` — built from a Host header the WaaS edge
had already rewritten. All ten blueprints did it.

- Redirects within a request are now **relative**, which is stronger than
  naming the right host: the browser resolves them against the host it actually
  used, so they survive any rewrite in front of the app.
- Relativizing is refused for a header that is already relative, one naming a
  genuinely different host, and a path beginning with `//` — stripping the
  scheme off `https://host//evil.com` would yield `//evil.com`, an open
  redirect manufactured by the fix itself.
- **Password-reset emails had the same bug and worse consequences**, baking the
  rewritten host into a link that outlives the request. They now name the new
  `PUBLIC_BASE_URL` setting. (No live links were affected.)
- Flask's `SERVER_NAME` is *not* the fix: it makes Flask reject every request
  whose Host does not match, and the Host arriving here is the rewritten one.

### Fixed — the portal recorded the wrong WaaS account

An account whose v2 login lands on a different default account than its v4 API
key addresses had the wrong account id stored, because verification took
`accounts_list[0]`. A v2 token is scoped to one account and the scope is sealed
inside it, so the undocumented `account_id` field on `POST /api_login/` is the
only way to retarget one. Accounts are now chosen by overlap with the
applications the v4 key can actually see, and a login matching nothing says so
instead of silently picking the first.

### Changed

- The version is now read from a `VERSION` file at the repo root instead of
  being hard-coded in `config.py`. `config.VERSION` and the `app_version`
  template variable are unchanged, so a release bump only has to touch the one
  file. A missing or empty `VERSION` renders as `0.0.0-unknown` rather than
  failing to boot.
- `CLAUDE.md` gained a standing rule under Hostnames: never build a URL from
  the incoming Host header.

### Known limitations

- The advisor's report names a representative application to pull but does not
  link to starting that pull — `traffic.new_pull` cannot yet pre-select an
  application. Planned as phase 3 in `docs/TRAFFIC_ADVISOR.md`.
- During the advisor's second stage the scan row's progress counter is only
  written between stages, so the JSON polling fallback shows a stale number
  there. Live SocketIO progress is unaffected.
- `portal.waaslab.com` still resolves to the origin, because the WaaS edge
  needs it to; the bypass is contained by the host's security group rather
  than by the application. The fix above stops the portal advertising it.

## [v2.1.0] — 2026-12-10

The release where v2 stopped being a rewrite and became the portal. The
cutover is the headline; the rest is the first work done with production
actually depending on it — nightly backups for a database nothing was backing
up, and two reports that answer commercial questions rather than configuration
ones (did the trial earn the renewal, and what is this account paying for
twice).

### Fixed — Consolidation Advisor: four bugs from the first live scans (2026-12-10)

The first real scans surfaced four faults. The reported one — a crash — was
the least damaging; two of the others produced confident wrong answers.

- **A 30-application account scanned as zero and reported "no consolidation
  candidates found".** `GET /v2/waasapi/applications/` answers an account with
  no v2 credentials with **HTTP 200 and `{"errors": [...]}`**, not a 4xx, so
  nothing raised and `extract_app_list` read it as an empty account. Scans of
  Perdue (30 apps), Bunzl (47) and McKee all rendered as clean empty reports.
  `list_applications_v2()` now rejects any body without a `results` key; the
  scan only tries v2 when the account has v2 credentials and otherwise lists
  via v4; and an empty list aborts the scan instead of producing a report,
  because "we listed nothing" and "nothing is worth merging" are different
  claims.
- **Every API call in the fan-out failed with "Working outside of application
  context".** `_make_request` reaches `current_app` *indirectly*:
  `_ensure_auth` reads `self._account.api_key`, a property that decrypts via
  `current_app.config['SECRET_KEY']`. Greenlets do not inherit the app
  context. Fan-out clients are now detached from their account after being
  built in the parent, so `_ensure_auth` is a no-op and the resolved auth
  header is reused. The previous claim that `_make_request` needed no context
  was wrong and is corrected in the design doc.
- **`license_plan` is an object, not a string** —
  `{"name": …, "expiry": …, "expired_state": …}`, undocumented in either
  Swagger spec. `.strip()` on it crashed the Darklab scan. Only
  `license.plan_name()` reads it now, and no shape can crash it. `Developer`
  turns out to be a real plan with no published limits: read successfully,
  mapped to unknown, and reported as "read but not modelled" rather than
  blaming absent credentials.
- **Clusters were classified against the account's tier, not their own.**
  Plans are per application — one account runs Developer, Advanced and
  Premium across 17 apps — and `account_tier` ignores unknown tiers, so a
  single Premium application made the whole account read Premium and would
  have judged a Developer cluster by Premium's limits. Feasibility is now
  judged on `Cluster.tier`.

Also surfaced: the v2 application list is paginated and only the first page is
fetched. `_warn_if_truncated` records that on the scan rather than letting a
half-scanned account look complete; following the pages is still to do.

Verified against live Perdue (30 apps via v4) and Darklab (17 via v2, real
`license_plan` objects, collection running clean in greenlets).

### Fixed — "Show all accounts" can show all accounts (2026-12-10)

The button linked to the bare `/consolidation/`, which falls back to the
portal-wide account scope held in the session — so the filter was reapplied
and the page came back identical. The scope is persistent and set from the
navbar switcher, so it was always populated and the button was dead on every
visit. `account_id=all` is now the explicit opt-out; it deliberately does not
clear the scope, and the card header names what it is showing either way.
The list being silently narrowed with nothing on screen to say so is most of
why this read as a broken button rather than a missing feature.

Alongside it: the route wrote `session['current_account_id']` from the query
parameter *before* checking ownership, so a foreign or shared id passed the
write, failed the owner-only lookup, and rendered every account's scans under
the heading of one. Not an access leak — the scope is revalidated on every
request — but the same confusing symptom from the other direction.

### Added — Consolidation Advisor, phase 1 (2026-12-10)

Customers pay per WaaS application. `/consolidation` scans one account for
applications that could be merged into one, and says plainly which ones could
not and why. Read-only; it produces a report, never a change. Design and the
v4 API investigation behind it are in `docs/CONSOLIDATION_ADVISOR.md`.

- **Two new v4 client methods.** `get_log_servers()` and `get_traffic_rules()`
  (`App | Log Servers`, `App | Traffic Rules`). Both were found by extracting
  the OpenAPI spec inlined in the Swagger UI page, which needs no auth —
  `curl "https://api.waas.barracudanetworks.com/v4/swagger/?format=openapi"`.
  Differing SIEM export targets are consequently a machine-checked blocker
  rather than something a human had to remember to check.
- **Three-way factor model** (`app/consolidation/compat.py`): hard blocker,
  reconcilable, attractor. Two factors that look blocking turn out not to be —
  distinct wildcard certificates coexist under SNI, and differing back-end
  stacks are scopable per host via `app_profiles`. Two blockers nobody had
  listed turn out to be hard: deployment region and dedicated IP.
- **Licence feasibility arithmetic** (`app/consolidation/license.py`) against
  Legacy / Advanced / Premium limits. The report separates savings available
  **now** from savings that need an upgrade, because Legacy's zero routing
  rules only block consolidation when the back ends differ — two apps already
  sharing a back end merge on Legacy for free.
- **Unknown is never permissive.** An account with no v2 credentials returns no
  `license_plan`, so feasibility is reported as *not evaluated* rather than as
  a pass or a failure. Applications whose export, security config or log-server
  read failed are listed as unassessed and excluded from every candidate group.
- `ConsolidationScan` model + migration `f91d3c7a0e52`; background scan with
  SocketIO progress; ~210 new tests.

**Known limitation:** two assumptions are still unverified against a live
account — that the four security sections are genuinely app-wide, and that
`app_profiles` host matching dispatches as its schema implies. Until checked,
each is treated conservatively. The third, the real `license_plan` values, was
settled by the live scans above. See §11 of the design doc.

### Cutover — v2 is now the production portal (2026-11-20)

v2 took over every portal hostname; v1 is archived and decommissioned. Full
record in `docs/CUTOVER.md`.

v1 had been inactive since 2026-07-14 and was returning 502 to the ~148 bot
requests that still reached the old hostname, so there was no live service to
drain and no maintenance window. **No data was migrated** — v2's database has
been the live one since 2026-08-12 and is ahead of v1's in every respect.

- v1 archived to `/home/admin/archives/waas-ss-portal-v1-2026-11-20/` (4.6 MB):
  tree tarball minus `venv/`, SQLite DB via the backup API (`integrity_check:
  ok`), deployed systemd unit and nginx site, TLS keypair, v2's pre-cutover
  nginx site, `SHA256SUMS`, and a `MANIFEST.md` describing all of it. v1's git
  tree was clean and fully pushed to `mercutioviz/waas-ss-portal` at `304026a`.
- `waas-portal.service` stopped and disabled. The unit file and
  `/home/admin/waas-ss-portal` are kept as a rollback window and are
  **scheduled for deletion on or after 2026-12-20**.
- v2's nginx block now answers for `v2.ssportal.waaslab.com`,
  `ssportal.waaslab.com`, `portal.waaslab.com` and the `_` catch-all, and holds
  `default_server` for `:80` and `:443`. `portal.waaslab.com` is listed
  deliberately — the WaaS edge rewrites the Host header, so old-hostname
  requests arrive under that name.
- v1's nginx site moved to
  `/etc/nginx/sites-available/ssportal.waaslab.com.disabled-2026-11-20`.
- nginx reloaded rather than restarted (a user was mid-session); the v2 app
  service was not touched.

### Added — nightly database backups (2026-11-23)

Nothing was backing up the production database. The only copy on disk was a
manual `.bak` from 2026-10-07, taken when the database was a fifth its current
size. Full detail in `docs/BACKUPS.md`.

- `scripts/backup_db.py`, run by `waas-portal-v2-backup.timer` at 02:41.
  Two artifacts from one snapshot: the whole database gzipped (~50 MB, kept 14)
  and a SQL dump of everything except regenerable caches (~300 KB, kept 90).
  ~95% of the database is `security_metric_snapshots`, which the hourly capture
  job rebuilds by itself, so the small artifact is the one worth keeping for a
  quarter.
- Runs as a systemd timer rather than in APScheduler: copying 230 MB inside the
  single gevent worker would stall every request for ten seconds, and a backup
  that only runs while the app is healthy is the wrong shape. This host has no
  cron despite the leftovers in `/etc/cron.d`.
- Uses the SQLite backup API, not `cp` — the database is in WAL mode and under
  write. Every snapshot is `integrity_check`ed before compression.
- Both restore paths exercised end to end, including confirming all 12
  accounts' API keys decrypt out of a restored core dump.

### Fixed — one active log pull, enforced by the database (2026-11-23)

`create_pull` and `resume_pull` already refused to start while another pull was
active, so the v2.0.0 note claiming pulls were "not serialized" was out of date.
The real gap was narrower and harder to see: the check is check-then-act across
a gevent yield. `wsgi.py` calls `monkey.patch_all()`, and `create_pull` runs
`preflight()` — which talks to the WaaS API — between its `active_pull()` check
and its INSERT. Two overlapping submissions could both pass.

- Migration `e5b2c70f41aa` adds a partial unique index permitting one active
  standalone pull. `_claim_pull_slot()` turns the resulting `IntegrityError`
  into the same "already running" message, rather than a 500.
- The index is **scoped to `comparison_id IS NULL`**. A comparison arms every
  immediately-collectable window at once as several `pending` children and
  drains them sequentially, so pending children are a queue, not contention.
  The first draft of the index omitted this and broke arming outright; 20 tests
  in `test_traffic_comparison.py` caught it.
- Declared on the model as well as in the migration, because `wsgi.py` calls
  `db.create_all()` at import and a deployment built that way would otherwise
  have no index at all.

### Added — route-level coverage for template apply (2026-11-23)

`config_snapshots` was empty in production a month after config history
shipped. The cause was benign — every template apply failed before `f04e9a0`,
so `wrote_something` was never true — but nothing tested the route that records
the snapshot, only the module it calls.

- `tests/test_template_apply_route.py`: 13 tests covering snapshot recorded on
  success, on partial success, and *not* recorded when every part fails or the
  pre-state can't be read; section routing; permissions.
- The stub rejects keys `/import/` does not accept, so a test cannot pass
  against a payload the live API would have refused. Verified by reverting
  `f04e9a0` locally: 7 of the 13 fail, including the snapshot ones.

### Fixed

- **nginx no longer caps v2 requests at 60s.** `location /` had no
  `proxy_read_timeout`, so the 60s default applied and gunicorn's 120s timeout
  could never fire — slow endpoints returned a 504 *HTML* page that broke
  callers expecting JSON. Now `proxy_read_timeout` / `proxy_send_timeout` are
  180s, above gunicorn's 120s, so gunicorn times out first and the app's own
  error handling produces the response. `/socket.io/` and `/vnc/` keep 86400s.
  This resolves the second "Also of note" item under v2.0.0's known limitations.
- Applying a template sent every section to `/import/`, which rejects on the
  first unrecognised key — three of the four components `get_security_config()`
  produces have no counterpart in the import schema, so the apply failed with
  400 and wrote nothing. Each section now goes to the endpoint that owns it
  (`f04e9a0`).
- Bulk pages carrying both `data-loading` and `data-confirm-message` opened the
  confirm modal *underneath* the loading overlay, so bulk template apply
  appeared to hang forever and never issued the POST (`708c131`).

### Added

- `deploy/nginx/v2.ssportal.waaslab.com` — the nginx site is now
  version-controlled, matching the `deploy/logrotate/` pattern.
- `docs/CUTOVER.md`.

### Known limitations

- **The v2 application list is paginated and only the first page is fetched.**
  A Consolidation Advisor scan of an account with more applications than one
  page holds would assess a subset. `_warn_if_truncated` detects it and
  records it on the scan, so a half-scanned account cannot quietly look
  complete, but following the pages is still to do. The v4 path, used for
  every account without v2 credentials, is unaffected.
- **Backups are local-only.** They sit on the same filesystem as the database,
  so they cover a bad migration or an accidental delete but not loss of the
  host. An off-host copy was deliberately deferred; the push step is the
  obvious next addition.
- **Two concurrent comparison armings are still unserialized.** Each creates
  its own set of child rows, which the index deliberately does not constrain.
  The scheduler that drains them is a single job, so they queue rather than
  collide — but nothing stops two users arming at the same moment.
- **`SECRET_KEY` is still `dev-secret-key-change-in-production`** on both units.
  It derives the Fernet key for stored WaaS API keys, so rotating it makes every
  stored credential undecryptable unless they are decrypted with the old key and
  re-encrypted with the new one in a single operation. Left alone during the
  cutover rather than risk breaking working credentials; worth scheduling
  deliberately, with a DB backup first.
- **The TLS cert still covers only `v2.ssportal.waaslab.com`.** Harmless for
  normal traffic — the edge reaches this origin over plain HTTP on `:80` — but
  direct-to-origin HTTPS on the other two names gives a name mismatch on an
  already self-signed cert. A SAN cert for all three names is staged at
  `/home/admin/staged-certs/waas-portal-multi.{crt,key}`; installing it needs
  write access to `/etc/ssl/self-signed/`.
- **The `v2.` prefix was not retired.** Making `ssportal.waaslab.com` the sole
  canonical name needs a WaaS edge application change, which is upstream of this
  host.

---

## [v2.0.0] — 2026-10-20

First tagged release of v2. Marks the point where all five overhaul goals have
shipped, plus an unplanned sixth track (traffic reduction analysis) that grew out
of real customer bandwidth work.

This is a **development milestone, not a production cutover.** v1 remains the
`ssportal.waaslab.com` hostname and v2 continues to run alongside it at
`v2.ssportal.waaslab.com`. See "Migration path" in `CLAUDE.md` for the eventual
cutover sequence.

Seeded from v1 on 2026-08-12 (`d20747d`); 46 commits to `043e522`.

### Goal 1 — Web app profiler + guided "new site" wizard

Probes a customer's site and generates a suggested starter WaaS config with
plain-English rationale.

- Profiler backend: model, probe engine, recommender, migration (`4765301`)
- Wizard UI, blueprint, live SocketIO progress, nav entry (`fe32c5d`)
- Probe expanded to security headers, cookies, subresources, DNS (`6dfafa6`)
- Recommender expanded with descriptions and advisories driven by the new probe
  data (`47523e6`)
- Results page redesigned into three sections (`643d355`)
- History view with re-run and delete (`28b6ca9`)
- Apex/www redirect-direction check (`ee2c927`)
- Cache-policy analysis (`e99b95e`)
- robots.txt analysis (`a445e66`)

### Goal 2 — Config history + rollback

Snapshots every config-changing operation; one-click revert.

- `ConfigSnapshot` model, revert engine, diff UI (`f79e7b2`)

### Goal 3 — Per-app security dashboard

- Blocks in last hour, top rules/IPs/URLs, sparklines (`a155bc9`)
- Charts no longer time out behind nginx's 60s proxy cap (`925da98`)

### Goal 4 — One-click FP exception + auto-tuning

- Pre-filled exceptions with confidence scoring from the FP analysis page
  (`app/fp_scoring.py`, covered by `test_fp_scoring.py` / `test_fp_action.py`)

### Goal 5 — Command palette + global search + persistent account scope

- Account/Config Review plan phases 1–6, command palette, global search, and
  account scope that persists across views (`ae2424e`)

### Traffic reduction analysis (unplanned track)

Added to answer "what is actually consuming this account's metered bandwidth,
and what would cut it." Development plan in `docs/TRAFFIC_ANALYSIS_PLAN.md`;
all seven phases complete.

- Development plan (`16dfe65`)
- `traffic_insights.py` + truncation-aware config advisor (`64f34e5`, `bc1167f`)
- Log pull engine: bisect fetcher, pre-flight estimate, storage, retention,
  durable progress (`8382804`)
- Cache analysis over a completed pull + live origin header audit (`60f79e9`)
- Crawler classification, IP verification, URL-space cross-tab (`32b5f8e`)
- robots.txt proposal engine measured by replay (`dcd18e7`)
- Customer-facing report + standalone export (`ad53d83`)
- Per-app traffic hints on the application list (`a9a9d70`, `cfc183d`)
- Before/after traffic comparison across a config change (`a476c21`)
- Comparison UI with custom date ranges (`ec28724`)
- Abusive-client detection by behaviour rather than requested path (`2792778`)
- Origin follow-ups run automatically on request (`043e522`)

### Other changes

- Alembic migrations and pytest scaffolding (`6b593b6`)
- WaaS account deletion, working end to end (`4c23efa`)
- Application output moved to the systemd journal; remaining gunicorn files
  rotated daily via `/etc/logrotate.d/waas-portal-v2`, with `deploy/logrotate/`
  as the source of truth (`fceacde`, `0b4547c`)
- Bandwidth report verified to describe the account being viewed (`16c44f8`)
- Report "how" lines point at buttons that actually exist (`c9c9971`)
- Navbar no longer clips its right-hand end (`3927dc4`)
- Favicons (`9073476`, `356047c`)

### Fixed

- Profiler account-selection dead-end (`7b32528`)
- Profiler watch page receiving no live progress (`57c2d7d`)
- Profiler live progress wiped by wsgi double-init clearing SocketIO handlers
  (`50ac1d6`)
- Alert card rendering (`51f4ea7`, `6496613`, `faf9f7b`)

### Known limitations

Open design calls recorded in `docs/TRAFFIC_ANALYSIS_PLAN.md` §8 — deliberately
not resolved for this release:

1. **Full-mode pulls on very large apps** are impractical (~37 h for a 30-day
   ICC pull). No hard refusal threshold or typed-confirmation gate exists yet;
   the pre-flight estimate is the only guard.
2. **Concurrent pulls are not serialized.** One gevent worker, one event loop —
   starting a second pull while one is running is not prevented.
3. **Pulls are on-demand only.** APScheduler is already present, so recurring
   pulls are feasible, but nothing is scheduled.

Also of note:

- SQLite foreign-key cascades are inert in this deployment (`PRAGMA
  foreign_keys=0`), so `ondelete='CASCADE'` never fires; deletion paths handle
  children explicitly.
- nginx's `location /` for v2 has no `proxy_read_timeout`, so requests are
  capped at the 60s default regardless of gunicorn's 120s timeout.

### Test suite

1204 tests passing at tag time (`python -m pytest -q`, ~2 minutes). The
`datetime.utcnow()` deprecation warnings under Python 3.13 are known and
non-fatal.
