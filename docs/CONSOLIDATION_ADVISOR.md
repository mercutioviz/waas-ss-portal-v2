# Consolidation Advisor — Development Plan

Customers pay per WaaS application. Two apps that serve different hostnames from
the same backend, with the same TLS posture and the same security needs, are two
line items doing one app's work. This feature finds those, says what it would
take to merge them, and says plainly when merging is not possible.

The profiler answers *"what does this site look like from outside?"* The review
report answers *"is this one app configured well?"* This answers **"is this
account carrying apps it doesn't need?"** — the first feature in the portal whose
unit of analysis is the account rather than the application.

---

## 0. Status

| Phase | Scope | State |
|-------|-------|-------|
| 1 | Client methods, fact collection, license arithmetic, compatibility, bucketing, read-only report | **done** |
| 2 | Merge plan: survivor selection, literal `TrafficRules` payloads, reconciliation list, DNS cutover section | planned |
| 3 | Near-miss reconciliation, links from `/review` and the command palette | planned |

Execution — actually creating the routing rules and moving domains — is
deliberately **out of scope at every phase**. See §8.

---

## 1. What the API actually exposes

Everything below was confirmed against the v4 OpenAPI spec, which is inlined in
the Swagger UI page and can be extracted without auth:

```bash
curl -s "https://api.waas.barracudanetworks.com/v4/swagger/?format=openapi" -o v4sw.html
```

`CLAUDE.md` says the underlying specs are not publicly accessible. That is true
of the separate spec URLs (`/v4/swagger.json` is a 404), but the UI page embeds
the whole document — 491 KB of it, including every schema. This is how the
findings below were obtained, and it is the cheapest way to answer any future
"does the API have X" question.

### 1.1 Log servers — syslog is readable

`GET|POST /applications/{appName}/log_servers/` and
`GET|PUT|PATCH|DELETE /applications/{appName}/log_servers/{logServerName}/`,
tagged `App | Log Servers`. Two schemas:

```
SyslogExportServer:
  name, log_server_type (syslog_ng|amqp|amqps|azure_event_hub|ms_azure_oms),
  host, port, syslog_protocol (udp|tcp|ssl), validate_server_certificate,
  is_export_tr_logs, is_export_wf_logs, is_export_waas_event_logs,
  wf_logs_format, tr_logs_format, waas_event_logs_format

EventhubExportLogServer:
  name, log_server_type, policy_name, policy_sas_key,
  service_bus_name, event_hub_name,
  is_export_tr_logs, is_export_wf_logs, is_export_waas_event_logs
```

So "apps sending logs to different syslog servers" is a **machine-checked hard
blocker**, not a manual footnote. No operator annotation needed.

### 1.2 Traffic rules — the merge primitive

`GET|POST /applications/{appName}/traffic_rules/` and
`.../traffic_rules/{traffic_rule_name}`, tagged `App | Traffic Rules`.

```
TrafficRules:
  name, status (bool), endpoints[int], servers[int],
  host_match (default "*"), url_match (default "/*"),
  extended_match (default "*"), extended_match_sequence (0–1000)
```

A rule is `host_match` + `url_match` → a set of server IDs. That is precisely
what a merge needs: one rule per absorbed domain, pointing at the backend that
domain already uses. Because the shape is concrete, phase 2 can emit the literal
payloads rather than describing them in prose.

`TrafficRulesGetResponse` additionally returns `cname` and `managed_service`,
and expands `endpoints` into `{id, dps_service__port}` objects.

### 1.3 App profiles — security policy scopes per host

`/applications/{appName}/app_profiles/` and a tree beneath it
(`url_profile`, `url_profile/parameter_profiles`, `json_profile`,
`json_profile/json_keys`, `form_protection`, `graphql_security`,
`jwt_validation`), tagged `App | App Profiles`.

```
AppProfile:
  name, host, url, extended_match, priority,
  policies: { url_profile, form_protection, json_profile }
```

**This is the finding that most changes the feature's premise.** Security policy
is scopable per host *after* a merge. A WordPress host and a Tomcat host can
share one application with different URL, form, and JSON profiles. "Different
backend applications need different security settings" is therefore not the hard
blocker it appears to be — it is migration work.

What **cannot** be scoped per host is the four app-wide sections the portal
already reads via `get_security_config()`:

| Section | Endpoint |
|---|---|
| `protection_mode` | `/basic_security/` |
| `request_limits` | `/request_limits/` |
| `clickjacking_protection` | `/clickjacking_protection/` |
| `data_theft_protection` | `/data_theft_protection/` |

Those are app-wide and must be reconciled to a single value.

> **To verify on a live account.** The claim that `app_profiles` host matching
> behaves as the schema implies is load-bearing for the "differing stacks are
> reconcilable" row in §3. If it turns out `host` is advisory rather than a
> dispatch key, that row becomes a hard blocker and clusters shrink.

### 1.4 Deployment — two blockers not in the original brief

`ApplicationEndpoints.deployment` carries:

```
primary (e.g. "eastus2"), secondary (e.g. "uksouth"), third_location,
is_auto_region, redirect_dc_traffic_to_azure, deploy_in_region,
is_dedicated_ip
```

Apps deployed in different regions cannot merge — one app has one deployment.
And an app with `is_dedicated_ip` set cannot be folded into one without it
when a customer firewall rule depends on that address.

Neither was in the original factor list. Both are hard.

### 1.5 The rest of the fact surface

Already reachable through `app/waas_client.py` as it stands:

| Signal | Call |
|---|---|
| `license_plan`, `app_group`, `servers`, `id` | `list_applications_v2()` — one call for the whole account |
| `endpoints.domains`, `endpoints.https`, `endpoints.ports`, `endpoints.deployment`, `servers[]` | `get_application(name)` (the export) |
| four app-wide security sections | `get_security_config(name)` |
| SNI certificates | `list_certificates(name)` |
| rewrites, URL translation, response pages | `get_request_rewrites()`, `get_response_rewrites()`, `get_response_body_rewrites()`, `get_url_translations()`, `get_response_pages()` |

Backend technology stack is in **none** of them. It exists only in
`app/profiler/fingerprints.py`, which requires an origin probe. See §4.

---

## 2. The correction that leads the report

**Legacy's zero routing rules does not mean legacy accounts cannot consolidate.**

It means they can only consolidate apps that **already share a backend** — which
is the most common case and the one that motivated this feature. With no routing
rules, every domain on the app is served by the default server pool; if two apps
point at the same pool, merging them needs no rule at all.

So the report separates two populations, and the separation is the headline:

- **Mergeable now** — identical backends, any license tier, no upgrade needed.
  This is realised savings available today.
- **Mergeable after upgrade** — divergent backends needing *N* routing rules,
  available only on Advanced (5) or Premium (10).

Conflating them would bury the free savings underneath an upsell, which is both
worse advice and less persuasive at renewal time.

---

## 3. The compatibility model

The central design decision: **factors are not binary.** Each is one of three
kinds, and the kind determines what the report does with it.

- **Hard blocker** — the merged app cannot express both values. Excludes the
  pair outright.
- **Reconcilable** — the values differ, but either the merged app scopes them
  per host, or they unify upward to the stricter setting. Becomes a line item in
  the plan with the behaviour change named.
- **Attractor** — the values match, which is positive evidence for merging.

| Factor | Source | Scope after merge | Kind |
|---|---|---|---|
| Deployment region | `endpoints.deployment.primary/secondary` | app-wide | **Hard blocker** |
| Dedicated IP | `endpoints.deployment.is_dedicated_ip` | app-wide | **Hard blocker** when relied on |
| Log servers | `/log_servers/` (§1.1) | app-wide | **Hard blocker** if destinations differ |
| License plan | `list_applications_v2().license_plan` (an **object**, per application — §11.1) | per app | **Hard blocker** when two apps differ; on Legacy, *unless backends identical* (§2) |
| Frontend TLS | `endpoints.https.enable_tls_1_*`, `enable_pfs`, `cipher_suite_name` | app-wide | Reconcilable upward (union to strictest) |
| App-wide security | `get_security_config()` ×4 | app-wide | Reconcilable to strictest, behaviour change named |
| SNI certificates | `list_certificates(name)` | **per-domain** | Reconcilable — many SNI certs on one app is normal |
| Backend servers | `servers[]` host/port/protocol | **per-rule** via `traffic_rules` | Reconcilable if rules available; identical = strongest **attractor** |
| Backend tech stack | stored `SiteProfile` fingerprints | **per-host** via `app_profiles` | Weak blocker; attractor when matching |
| Rewrites / translations / response pages | existing client methods | host-scoped via `condition` | Reconcilable; counts as migration effort |
| App group | `app_group` | n/a | Attractor — the operator already treats them as kin |

### 3.1 Two blockers from the brief that dissolve

**Unique wildcard certificates.** SNI means one application serves many
certificates, selected per hostname. Two apps each holding their own wildcard
merge cleanly; the survivor holds both. This is only a blocker where an app
binds a non-SNI default certificate, or where the combined count exceeds what
the tier permits.

**Differing backend applications.** Weakened by §1.3 — `app_profiles` scope
URL, form, and JSON policy per host. The residue that genuinely blocks is the
four app-wide sections, which is a much narrower claim than "WordPress and
Tomcat need different security settings."

Both corrections make the feature find *more* candidates, which raises the bar
on §6.

---

## 4. Tech stack: stored profiles, not live probes

Backend stack detection requires probing the customer's origin. The scan does
**not** do that. It reuses completed `SiteProfile` rows already in the database,
matched by hostname — the same lookup `_site_profile_signal()` in
`app/routes/applications.py` performs.

Three reasons:

1. A scan that probed 59 origins would be a materially different kind of
   operation: outbound traffic to every customer origin on every run, under the
   probe-identity rules in `CLAUDE.md`.
2. The signal is an attractor and a weak blocker, never a hard one. It changes
   ranking and effort estimates, not feasibility.
3. Profiles already exist for the apps anyone has actually onboarded through the
   wizard, which is the population most likely to be reviewed.

Apps with no stored profile render as **"backend stack unknown"** — never as a
guess, and never as "compatible." Profiles that do exist carry their
`completed_at` and render as "stack last seen *N* days ago" past a staleness
threshold.

---

## 5. Feasibility arithmetic

This is what makes the output trustworthy rather than suggestive. Limits are
from the [legacy license comparison][licenses]:

| Limit | Legacy | Advanced | Premium |
|---|---|---|---|
| Domains per app | 30 | **10** | 30 |
| Traffic routing rules | **0** | 5 | 10 |
| Origin servers (load balancing) | 10 | **3** | 7 |
| Log export to SIEM | 2 | 1 | 2 |
| Log storage duration | 45 d | 30 d | 60 d |

[licenses]: https://documentation.campus.barracuda.com/wiki/spaces/WAFAAS/pages/3932644/Legacy+Licenses

Note that **Advanced is tighter than Legacy** on domains per app and on origin
servers. A migration from Legacy to Advanced can therefore *reduce* the
consolidation headroom an account has, which is exactly the kind of thing that
should surface before a contract is signed rather than after.

Note also that **no single tier dominates the others**: Premium leads on
routing rules, Legacy on origin servers. Nothing may assume a "most permissive
tier" exists — see the envelope note in §6.

For a candidate cluster **C** against target tier **T**:

```
domains(C)   = |⋃ endpoints.domains|       ≤ domains_per_app[T]
backends(C)  = |distinct server groups|
rules_needed = backends(C) − 1              ≤ routing_rules[T]
servers(C)   = |⋃ distinct origin servers| ≤ origin_servers[T]
logsrv(C)    = |distinct log servers|      ≤ log_export_servers[T]
```

`rules_needed` is `backends − 1` because one backend group is served by the
default pool and needs no rule.

Every cluster is evaluated against **all three tiers**, so a row reads:

> **6 apps → 1** · Premium ✓ · Advanced ✗ (needs 14 domains, limit 10) ·
> Legacy ✗ (needs 2 routing rules, limit 0)

A cluster that fits no tier is still reported, with the binding constraint
named, because "these four apps are identical but cannot be merged, because 14
domains exceeds every tier's limit" is useful information.

---

## 6. Clustering

Pairwise-only reporting under-counts; naive clique-finding over-promises. Three
passes:

**Pass 1 — merge-key bucketing, O(n).** Hash the hard-blocker factors into a
merge key:

```
(region_primary, region_secondary, dedicated_ip,
 frozenset(log_server_destinations), license_plan)
```

Apps sharing a key form a compatibility bucket. This is cheap, and it explains
itself: "these six apps share a merge key" is a sentence a customer understands.

**Pass 2 — feasible clusters within a bucket.** Rank by attractor score
(identical backend ≫ matching tech stack ≫ matching TLS ≫ same app group), grow
clusters greedily, and stop each one when the §5 arithmetic fails against the
**growth envelope**. A bucket of twelve may yield one cluster of eight and one
of four.

> **The envelope is not a tier, and this is not a detail.** The obvious
> implementation grows clusters against Premium, on the reasoning that Premium
> is the most permissive tier. It is not. Premium allows the most routing rules
> (10 vs Legacy's 0), but **Legacy allows more origin servers** (10 vs Premium's
> 7). Growing against Premium would therefore refuse to build a cluster needing
> 8 origin servers — even on a Legacy account, where that cluster is a free
> merge needing no upgrade at all, which is exactly the finding §2 says to lead
> with.
>
> So clusters grow against `license.TIER_ENVELOPE`: the element-wise maximum of
> every real tier, deliberately not a product anyone can buy and excluded from
> `TIER_ORDER` so it is never evaluated against or rendered. A cluster that
> exceeds it fits no tier at all, and is reported in its own section rather
> than silently dropped — see below.

**Clusters that fit no tier are still built.** When nothing can join a seed
without breaching the envelope, the seed is paired with its strongest partner
anyway and the group is flagged `over_envelope`. Without this the "compatible
but too large" section is unreachable and an account reads as having no
candidates, when the truth is "these two are identical twins whose 40 pooled
domains exceed every tier's limit of 30". They are excluded from the headline
candidate count so they cannot inflate it.

**Pass 3 — near misses.** Buckets that would merge if exactly **one**
reconcilable factor were unified. These are the highest-value rows because they
are directly actionable:

> *app3 and app7 differ only in `max_request_length` (8192 vs 32768). Unify to
> 32768 and they merge.*

Pairwise evidence is retained and shown on expand, so no cluster is a black box.

---

## 7. Honesty rules

Inherited from `app/trial_report.py` and `app/logpull/report.py`, and
non-negotiable here because the output invites destructive action.

- **Unreadable is not compatible.** Any app whose export, security config, or
  `log_servers` call failed is listed as **unassessed** and excluded from every
  cluster. It is never silently merged into one, and the count of unassessed
  apps appears next to the headline rather than in a footnote.
- **Not measured is not measured-zero.** An app with no stored `SiteProfile` has
  an *unknown* stack; an app profiled and found to run nothing recognisable has
  an *unidentified* stack. These render differently.
- **No cluster is ever labelled "safe to merge."** The verdict is *"no blocker
  detected among the factors we can read,"* with the unread factors named.
- **Limits are generated, not boilerplate.** The limitations section names what
  *this* run actually hit — which calls failed, which apps lacked profiles,
  which tier data was missing — so it stays worth reading.

---

## 8. Why execution stays out of scope

A merge is: create routing rules on the survivor, add the domains, port the
per-host profiles and rewrites, then **repoint every absorbed domain's DNS at
the survivor's CNAME**, then delete the old apps.

The DNS step is customer-side. A one-click merge in the portal would complete
the first half of a cutover and leave every absorbed domain resolving to an
application that no longer serves it. The feature therefore produces a plan a
human executes, and the plan's DNS section is a first-class part of the output
rather than a caveat at the end.

---

## 9. Architecture

Follows the split the codebase already enforces: the route performs all I/O and
hands plain dicts to pure modules that hold the judgement. **No Flask imports
below the route** — the same rule `app/logpull/` and `app/profiler/` follow, for
the greenlet reasons documented in `CLAUDE.md`.

```
app/consolidation/__init__.py
                 /facts.py       normalise one app's API responses → AppFacts
                 /license.py     tier limits table + feasibility arithmetic (§5)
                 /compat.py      per-factor verdicts, pure (§3)
                 /clustering.py  merge keys, cluster growth, near misses (§6)
                 /plan.py        survivor, TrafficRules payloads, reconciliation (phase 2)
                 /report.py      prose, ordering, limitations (§7)
app/routes/consolidation.py      all WaaS fetching; blueprint at /consolidation
app/templates/consolidation/{index,watch,report}.html
app/models.py                    + ConsolidationScan
app/waas_client.py               + get_log_servers(), get_traffic_rules()
app/background_tasks.py          + run_consolidation_scan()
tests/test_consolidation_{facts,license,compat,clustering,routes}.py
```

### 9.1 Why it is a background job

Roughly five calls per app — export, security config, certificates, log servers,
traffic rules — against ~59 apps is ~300 requests. The export alone measures
~1.8 s (see `app/overview_dashboard.py`, which stopped using it per-app for
exactly this reason). That is minutes, not seconds, and far past any request
timeout.

The scan therefore runs through `overview_dashboard.run_in_pool` — one greenlet
per app, a wall-clock budget, partial results kept — spawned via
`socketio.start_background_task` with `pending_join(session_id)`, the pattern
`run_site_profile` established.

### 9.1.1 `WaasClient` must be detached before it crosses into a greenlet

The fan-out is per *application within* one account, so unlike
`overview_dashboard` it cannot rely on one greenlet per client. Two hazards,
and the second was got wrong first time round:

**Shared state.** `_make_request` mutates `self.session.headers`
(`Authorization` vs `auth-api`) and `self.api_key`, then performs network I/O
— which yields. Two greenlets on one client can interleave between the header
write and the send. Hence `background_tasks.ClientLease`: a fixed pool, one
client borrowed by one greenlet at a time.

**The app context, which `waas_client.py` does not visibly need.** Grepping
`current_app` in that file finds it only in `__init__` and
`_resolve_v2_token`, which reads as "`_make_request` is context-free". It is
not. `_ensure_auth` touches `self._account.api_key`, and that model property
calls `app.encryption.decrypt_value`, which reads
`current_app.config['SECRET_KEY']`. The first live scan therefore failed every
single call with `Working outside of application context` — 85 of them in one
run, each swallowed into a per-application error so the scan looked merely
unlucky rather than broken.

The fix is to **clear `_account` on the fan-out clients** after building them
in the parent context. `_ensure_auth` then returns immediately and the auth
header resolved in the parent is simply reused, which also keeps SQLAlchemy
instances off the greenlets entirely. The trade is no v2 token refresh
mid-scan; it is resolved fresh at the start and a scan is minutes.

The client used for the *listing* calls keeps its account, because
`list_applications_v2` needs `_ensure_auth(force_v2=True)` — and it is only
ever used in the parent context.

`tests/test_consolidation_routes.py` pins both halves: that a detached client
survives outside an app context, and that an account-bound one does not.

**Progress weighting sits between the two existing jobs.** `SiteProfile` treats
the row as incidental and SocketIO as primary, because a probe takes seconds.
`LogPull` inverts that, because a pull runs for hours and must survive a service
restart. A consolidation scan takes minutes: the user may refresh, but will not
close the laptop. So the **result** is durable on the row (the report page is a
DB read, never a rescan) while **progress** is SocketIO-only, with no throttled
row-writes. If scans turn out to run long on large accounts, the LogPull
treatment is the upgrade path.

### 9.2 `ConsolidationScan`

Mirrors `SiteProfile` rather than `LogPull`, per the weighting above:

```python
id, user_id, account_id,
status,          # pending | scanning | complete | error
session_id,      # UUID, reused as the SocketIO room
created_at, completed_at,
facts_data,      # JSON: per-app AppFacts, so a re-report needs no API calls
result_data,     # JSON: buckets, clusters, near misses, limitations
error_message
```

Storing `facts_data` separately from `result_data` means clustering changes can
be re-run against a captured account without re-scanning — which is what makes
the pure modules testable against real data rather than only synthetic data.

Account ownership is filtered by `user_id` on every query, per `CLAUDE.md`.
Note that `ondelete='CASCADE'` will not fire (SQLite has `PRAGMA foreign_keys=0`
here), so account deletion must clean these rows explicitly, the way the other
account-scoped tables already do.

---

## 10. Phase 1 — scope

Read-only report; no merge plan, no near-miss pass.

1. `WaasClient.get_log_servers(app_id)` and `get_traffic_rules(app_id)`.
2. `app/consolidation/facts.py` — `AppFacts` dataclass and the normaliser.
3. `app/consolidation/license.py` — the §5 table and arithmetic.
4. `app/consolidation/compat.py` — the §3 factor verdicts.
5. `app/consolidation/clustering.py` — passes 1 and 2 of §6.
6. `app/consolidation/report.py` — ordering, prose, the §7 limitations section.
7. `ConsolidationScan` model + migration.
8. `run_consolidation_scan()` in `app/background_tasks.py`.
9. `app/routes/consolidation.py` + three templates, blueprint registered in
   `create_app()`, nav entry within the §budget noted in the navbar memory.
10. Tests for modules 2–6 against synthetic facts, plus a route smoke test.

Deferred to phase 2: survivor selection, `TrafficRules` payload generation,
reconciliation list, DNS cutover section.
Deferred to phase 3: near misses, `/review` and command-palette integration.

---

## 11. Verified on live accounts (2026-12-10)

### 11.1 `license_plan` — settled, and it is an object

Neither Swagger spec documents the field. Observed on a real account:

```json
"license_plan": {"name": "Advanced",
                 "expiry": "2029-04-11T23:59:59Z",
                 "expired_state": "Active"}
```

Three consequences, all now in the code:

- **It is a dict, not a string.** Calling `.strip()` on it killed the first
  live scan. `license.plan_name()` is the only thing allowed to read it.
- **It is per application, not per account.** One account ran *Developer*,
  *Advanced* and *Premium* across 17 applications. So a cluster is classified
  against **its own** tier (`Cluster.tier`, from the merge key), never the
  account's — `facts.account_tier` ignores unknown tiers when picking one, so
  a single Premium application otherwise made the whole account read Premium
  and would have judged a Developer cluster by Premium's limits.
- **`Developer` is a real plan with no published limits.** It is read
  successfully and mapped to `TIER_UNKNOWN` via `license.UNMODELLED_PLANS`,
  and the report says "read but not modelled" rather than blaming missing
  credentials.

### 11.2 The v2 list answers 200 with an error document

`GET /v2/waasapi/applications/` on an account with **no v2 credentials**
returns `HTTP 200` and a body of `{"errors": [...]}` — not a 4xx. So
`_make_request` reports success, `extract_app_list` finds no `results` key and
yields `[]`, and a 30-application account scans as zero and renders as "no
consolidation candidates were found".

That is the worst failure this feature can have: indistinguishable from good
news. Three guards now:

- `list_applications_v2()` raises `WaasApiError` on any body without a
  `results` key, so an error document can never pass as an empty account.
- The scan only attempts v2 when `account.has_v2_credentials`, the gate
  `profiler._v2_capable_accounts_for_user` uses, and otherwise lists via v4
  (which works for every account but carries no `license_plan`).
- An empty application list aborts the scan rather than producing a report,
  because "we listed nothing" and "nothing is worth merging" are different
  claims and the scan cannot tell which it has.

A fourth, latent: the v2 list is paginated (`count` / `next`) and only the
first page is fetched. `_warn_if_truncated` records it on the scan rather
than letting a half-scanned account look complete. Following the pages is
still to do.

### 11.3 Still unverified

1. **That the four security sections are genuinely app-wide**, not silently
   per-profile. Confident from the endpoint paths, but it decides
   blocker-versus-reconcilable for a whole row of §3.
2. **That `app_profiles` host matching dispatches** the way §1.3 assumes. The
   "differing stacks are reconcilable" claim rests on it entirely.

Both are treated conservatively until checked — unknown means no feasibility
claim, not a permissive one.
