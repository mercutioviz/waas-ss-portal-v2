# Traffic Analysis Advisor — Development Plan

A log pull is the most expensive thing the portal does: hours of wall clock, GB
of disk, and since 2026-11-23 only one may run at a time. The only help in
choosing a target today is the per-app volume hint on the application list,
which answers *"which app is big?"* — a proxy for the question that matters:

> **Which applications would a traffic analysis actually find something on, and
> what would each one cost to run?**

The profiler asks what a site's configuration says. The log-pull report asks
what one app's traffic is doing. This asks **"where on this account should we
point an analysis at all?"** — the second feature, after the Consolidation
Advisor, whose unit of analysis is the account rather than the application.

Everything below was measured against the **Cumulus** account (95 applications,
151.2M requests and 14,182.8 GB metered over 30 days) with a working prototype,
`scripts/traffic_advisor_proto.py`. Figures in this document are from that run
on 2026-12-10 unless stated otherwise.

---

## 0. Status

| Phase | Scope | State |
|-------|-------|-------|
| 0 | v2 account scoping fix — `accounts.py`, `waas_client.v2_login`, `app/v2_scope.py` | **done**, 2026-12-10 |
| 1 | Volume + count-derived signals, cost model, signature clustering, report | **done**, 2026-12-10 |
| 2 | Row-sample layer: cache-cold, host spread, IP concentration | planned |
| 3 | Dedupe against prior pulls, pre-filled pull launch, HTML export, palette links | planned |

Phase 0 is a fix to shipped behaviour and is deliberately **not** bundled into
the feature. Phase 1 is decision-grade on its own.

---

## 1. Phase 0 — the v2 account scoping fix

### 1.1 The defect

`app/routes/accounts.py:80` and `:199`:

```python
account.waas_account_id = str(accounts_list[0].get('id', ''))
```

That takes the **first** account on the v2 login, not the one the row's API key
reaches. On a login with one account it is right by luck. On the Cumulus login
it recorded `10911848` (*CCC (default account)*) while the 95 applications live
under `10968467` (*Cumulus Media*).

### 1.1.1 A second, narrower case the fix cannot repair

Darklab and WAFaaS Demo both record `10987394`, and measuring them separates
two problems that look alike:

| Row | v4 key reaches | v2 login sees | Overlap |
|---|---|---|---|
| Darklab | 17 apps | the same 17 | 17 — correct |
| WAFaaS Demo | **9 apps** | the other account's 17 | **0** |

WAFaaS Demo's v2 login carries exactly **one** account, and it is not the
account its API key reaches. No `account_id` repoints that — the WaaS user
simply has no v2 access to the account in question. So a one-account login is
not evidence that the account is the right one, and `choose_account` probes it
like any other rather than short-circuiting. The honest result is *"this row
has no usable v2 account"*, which leaves `waas_account_id` untouched and keeps
`traffic_hints.scope_matches()` doing its job at read time.

That guard is therefore not made redundant by this fix. It is the backstop for
the case the fix provably cannot solve.

### 1.2 Why it is not cosmetic

A v2 token pins its account **inside the token**: part 0 is base64 JSON
`{acc_id, user_id, expiration}`, part 1 a signature. Nothing in the request
retargets it. Seven query parameters (`account`, `account_id`, `acc_id`,
`accountId`, `account_idx`, `acc`, `current_account_idx`) and seven headers
(`account`, `account-id`, `acc-id`, `acc_id`, `X-Account-Id`, `X-Acc-Id`,
`account-idx`) were each tried against `/applications/` and every one returned
the default account's data.

Against the wrong account the v2 API does not error usefully:

| Call | Wrong account | Right account |
|---|---|---|
| `GET /applications/` | `200` with `count: 0` | `200` with `count: 95` |
| `GET /report/bandwidth_summary/` | `HTTP 500` | `200`, 95 rows |

`count: 0` and a 500 both read as *"this account has nothing"*, which is
indistinguishable from good news — the same failure shape as the error-document
trap in `list_applications_v2()`.

### 1.3 The fix

`POST /api_login/` accepts an **undocumented `account_id` form field** that
mints a token scoped to any account on the login. The v2 OpenAPI spec documents
only `email` and `password`; `account`, `acc_id` and `account_idx` are silently
ignored, `account_id` is the one that works.

1. `WaasClient.v2_login(email, password, account_id=None)` — pass it through.
2. `_resolve_v2_token(account)` passes `account.waas_account_id` when set, so
   every cached token is scoped to the account the row means.
3. Account verification picks the account by **name overlap against the
   application list the row's API key reaches**, not by position. Same test
   `scope_matches` uses, and for the same reason: the two credential sets on one
   `WaasAccount` are independent and nothing makes them agree.
4. `scope_matches` stays where it is. It is the guard that catches the case
   where the fix itself picks wrong.

Role matters separately and the two are distinguishable: a v2 user with
**read-only** role gets `404` from the report family; with **manager** the same
call becomes a `500` (wrong account) or `200` (right account). So **404 means
role, 500 means scope.**

### 1.4 Migration risk

Changing `waas_account_id` on existing rows changes which account their cached
v2 tokens address. Re-verify each account rather than rewriting ids in place,
invalidate `v2_auth_token` whenever `waas_account_id` changes, and leave the id
untouched when no overlap is found — an unverified row must not silently start
pointing somewhere new.

Tests: `tests/test_v2_scope.py`, 32 cases across the three layers — the pure
choice, the `account_id` login field and token-scope check, and the verify
route recording the result.

### 1.5 As built — verified live 2026-12-10

Dry-run through the real verify path, rolled back:

```
Cumulus                '10911848' -> '10968467'   [overlap]   CHANGED
Darklab (cudaseteam)   '10987394' -> '10987394'   [overlap]   unchanged
WAFaaS Demo            '10987394' -> '10987394'   [no_match]  unchanged
```

Not yet applied to the live rows — re-verifying each account from
`/accounts/<id>` is what commits it, and that writes an `AuditLog` entry.
Until Cumulus is re-verified its traffic hints still have no bandwidth, since
`scope_matches` correctly refuses the wrong account's payload.

---

## 2. What the prototype established

### 2.1 Triage can be cheap

The whole design rests on not pulling logs to decide whether to pull logs.

| Source | Cost | Gives |
|---|---|---|
| v2 `bandwidth_summary` (scoped) | **one call**, 15.2s at `r_30d` | metered bytes + attack share for every app |
| Exact filtered counts | 0.2–0.9s each, worst case 83s | any filterable composition question |
| v4 `list_applications` | one call | names, `servers[].health`, `app_group` |
| v2 `list_applications` (scoped) | one call | `license_plan`, `id`, `cdn_status`, `dps_status` |

Measured end to end on 95 applications: **380 API calls**, stage 1 in 14.3s,
stage 2 in 268.3s. All 95 counted, zero failures.

### 2.2 Count cost scales with matched rows, not with the window

Isolated counts ran 0.2–0.9s. But a filter matching 40.9M rows took **83s**,
and 15M-row matches took 9–15s. Window width barely moved it.

**Concurrency makes it worse, not better.** A pool of 8 drove every call into a
30s read timeout with urllib3 retrying underneath; pool 4 with an explicit 120s
timeout completed cleanly. The fan-out budget must be adaptive per app, and
this is background-job work only — never a request.

### 2.3 Requests and bytes rank an account almost inversely

This is the finding that most changes the feature's shape.

```
 1. Den - Showdirector.westwoodone.com   6793.6 GB  47.9%     461 KB/req   (#3 by requests)
 2. CORP - CumulusMedia.com               831.8 GB   5.9%      49 KB/req   (#2 by requests)
 5. Corp - skimmerplus.cumulus.com        386.9 GB   2.7%     802 KB/req   (#43 by requests)
 7. DEN - den-streamer.westwoodone.com    297.7 GB   2.1%       8 KB/req   (#1 by requests)
 9. DEN - programs.westwoodone.com        214.1 GB   1.5%   2,589 KB/req   (#60 by requests)
```

- Showdirector is **half the account's metered traffic** on 10% of its requests.
- den-streamer is 27% of requests and 2% of bytes.
- 19 of 95 apps carry 80% of requests; **16 carry 80% of bytes**, and the two
  sets differ.

So the report **leads with metered bytes, shows the request ranking beside it,
and prints each app's rank in the other ordering.** The disagreement is itself
a finding: bytes answer *what costs money*, requests answer *what loads the
origin*. A single blended score would hide it, and would break the
no-mystery-number rule the other two advisors follow.

### 2.4 A request-count floor is the wrong gate

The prototype gated stage 2 at 100,000 requests. That excluded
`DEN - programs.westwoodone.com` — 86,706 requests, but **2,589 KB per
response** and 1.5% of all account traffic. The 38 excluded apps hold 337.3 GB
between them.

The floor must be **requests OR bytes**: an app is below it only when it is
small on both. Where bytes are unavailable, the floor degrades to requests
alone and the report says so.

### 2.5 Substring signals need shape, not just a word

Two measured traps, both of which produced a wrong recommendation before being
caught:

**`.js` matches `.json`.** On Showdirector, `URL contains '.js'` returned
15,203,662 of 15,445,373 rows — but `.json` alone returned 15,190,822. Real
static was `.css` 8,453 + images 12,921. The app read as "99% static-heavy →
cache analysis" when it is a JSON API. The static class must measure `.json`
and subtract it, or drop `.js` entirely.

**Featureless is not inert.** den-streamer fired no signal at all — no bots
(100 rows), no 404s — because it is audio: 40,884,993 of 40,889,099 requests
are `.mp3`/`.aac`/`.m3u8`/`.ts`. A media class is needed or the account's
largest app by requests reads as nothing at all.

### 2.6 The account's real story is a family, not an app

32 IncentRev apps above the floor carry 53.9M requests, **37.8M of them
crawler — against 251k Googlebot and 13.8k GoogleOther.** Per-site crawler
volume is near-identical across twenty separate domains:

```
IR - savelocaldeals.com      1,172,549      IR - 870deals.com        1,155,733
IR - Shenvalleydeals.com     1,160,689      IR - dealmoines.com      1,153,455
IR - chambanadeals.com       1,156,976      IR - springfieldrealdeals 1,152,753
```

That uniformity is evidence: one crawler fleet hitting every site in the farm
at the same rate, almost none of it Google. Reporting 32 rows saying "analyze
this" is a to-do list nobody works. The honest output is one row — *these 32
sites share a traffic signature; pull one, apply the robots.txt proposal to all
32.*

Two apps in that family are flagged for decommission and still absorbing
production load: `IR - shop30local.com - Check if Decomm Needed` at 1.25M
requests, 94% crawler, and `IR - 50offli.com - Decomm` at 731k, 92% crawler.
Non-production apps taking production crawl is its own finding class.

---

## 3. The signal catalogue

Each signal names the analysis layer it recommends. The output's job is to say
*which analysis*, not merely *analyze this*.

| Signal | Source | Recommends |
|---|---|---|
| Metered volume | v2 `metered_bytes` | whether anything is worth it |
| Request volume | exact count | same, on accounts with no v2 |
| Response weight (KB/req) | bytes ÷ requests | heavy responses — compression, caching |
| Crawler share | one count, OR'd substrings | crawler analysis + robots proposal |
| Googlebot / GoogleOther | one count each | robots proposal; GoogleOther is a separate UA |
| 404 share | count `HTTPStatus is 404` | crawler / robots |
| Static share | count on extensions, **less `.json`** | cache analysis |
| Media share | count on `.mp3/.aac/.m3u8/.ts` | classifies, does not accuse |
| Attack share | v2 `app_bad_sum / app_total_sum` | abuse analysis, FP tuning |
| Edge cache cold | **phase 2** — row sample | cache analysis |
| Host spread | **phase 2** — row sample | per-host breakdown |
| `remove-accept-encoding-header` | `get_request_rewrites()` | advisory, no pull needed |
| Recently pulled | local `LogPull` rows | link to the existing report instead |

Rank by **absolute** opportunity, not share. `irauctions` at 74% of 12.8M is
9.6M crawler requests; a deal site at 90% of 1.2M is 1.1M. Share alone puts
them in the same bucket. The same applies to attack traffic: Showdirector's
2.1% is **139.6 GB**, more than every other app's combined.

### 3.1 Filter semantics to encode as API

- Clauses on the **same field OR**; clauses on **different fields AND**. There
  is no same-field AND. Verified again here: `HTTPStatus [404]` = 43,230,
  `[200]` = 228,787, `[404,200]` = 272,020.
- A single clause filters correctly — an earlier claim to the contrary in this
  investigation was a bug in the test harness, not the API.
- `contains` is case-sensitive, so a crawler test needs both `bot` and `Bot`.
  Putting them in **one** call as OR'd clauses is also what avoids
  double-counting; separate counts overlap and must never be summed.
- `CacheHit` is not filterable server-side. That is why the cache signal needs
  a row sample and is phase 2.

A `count_matching(field, value)` helper that refuses to build an impossible
same-field conjunction makes the trap unrepresentable.

---

## 4. Cost, tiers and clustering

### 4.1 Cost is half the ledger

`preflight.estimate()` already turns an exact row count into hours and bytes
per mode, and the advisor has that count anyway. Every candidate carries its
price:

> **IR - irauctions.com** — 12.8M req · 230.0 GB · crawler 74%, 404s 34% ·
> pull: full 7h 48m / 747 MB, sample 19m

Ranking on yield alone systematically points at the worst-value targets, since
yield and cost both track volume.

### 4.2 Tiers

Five buckets, each a sentence a customer understands: **analyze now** (signals,
affordable full pull), **analyze sampled** (signals, multi-hour full pull),
**advisory only** (a finding needing no pull), **below floor** (small on
requests *and* bytes, with the thresholds quoted), **unassessed** (calls
failed — counted next to the headline, never folded into "nothing found").

### 4.3 Clustering by signature

Group apps whose signal vector is alike — crawler share, 404 share, response
weight, media/static mix — and emit one representative candidate per family
with the member list and the pooled totals. The IR farm is the proof that this
is necessary: without it, 46 of 57 assessed apps land in "analyze now".

Cluster membership is evidence-backed and expandable, never a black box. A
family is also a Consolidation Advisor input, and the two should link.

---

## 5. Honesty rules

Inherited from `app/logpull/report.py` and `app/consolidation/report.py`.

- **`metered_bytes` is not egress.** It counts in + out, measured at 1.49× FUP's
  outbound figure on Darklab. Label it *metered*, always.
- **Unreadable is not "no opportunity."** Apps whose counts failed are listed
  as unassessed and excluded from every total, including the Pareto lines.
- **Not measured is not measured-zero.** An app below the floor was never asked
  about composition; its signals are *unknown*, not *absent*.
- **Counted and sampled are different claims.** Phase-1 signals are exact
  counts. Phase-2 cache signals come from a row sample and must be labelled
  differently wherever they appear.
- **Substring is not verification.** Crawler counts are User-Agent substring
  tests; an impostor claiming to be Googlebot counts. IP-range verification
  belongs to the pull, not the triage, and the report must say so.
- **Sections are never summed.** A crawler fetching an uncacheable asset is
  counted by both the crawler and the cache signal. State the overlap.
- **Limits are generated, not boilerplate** — this run's failures, missing
  bytes, below-floor exclusions and sample sizes.

---

## 6. Architecture

Route owns all I/O; pure modules hold the judgement; no Flask below the route —
the rule `app/logpull/` and `app/profiler/` follow, for the greenlet reasons in
`CLAUDE.md`.

```
app/traffic_advisor/signals.py    one app's counts + bytes -> AppSignals   (pure)
                   /scoring.py    floors, tiers, both rankings             (pure)
                   /cluster.py    signature families (§4.3)                (pure)
                   /report.py     ordering, prose, generated limitations   (pure)
app/routes/traffic.py             + /traffic/advisor   (note: traffic_compare owns /traffic/compare)
app/background_tasks.py           + run_traffic_advisor_scan()
app/models.py                     + TrafficAdvisorScan
tests/test_traffic_advisor_{signals,scoring,cluster,routes}.py
```

`TrafficAdvisorScan` mirrors `ConsolidationScan`, including the
`facts_data` / `result_data` split, so scoring and clustering changes can be
re-run against a captured account with no API calls — the prototype's
`--resume` is the same idea and is how every figure in §2 was re-derived.
Account deletion must clean the rows explicitly; the SQLite cascade will not
fire.

Fan-out uses `ClientLease` and `run_in_pool` at **pool 4**, with `_account`
cleared on the fan-out clients — the detail that failed every call of the first
live consolidation scan.

### 6.1 Scan shape

```
stage 0   v4 list + scoped v2 list + one bandwidth call          ~3 calls
stage 1   one count per app                                      ~N calls
stage 2   signal counts for apps above the requests-OR-bytes floor   ~6 per app
```

On Cumulus that is roughly 380 calls and 5 minutes. Progress is SocketIO with
the DB row durable, weighted as the consolidation scan is: minutes, not hours.

---

## 7. Phases

| Phase | Scope |
|---|---|
| 1 | Stages 0–2, both rankings, signature clustering, tiers, durable report. No row sampling, no new origin traffic. |
| 2 | Row-sample layer for cache-cold, host spread, IP concentration via `traffic_insights.analyze()`. |
| 3 | Dedupe against prior `LogPull` rows, pre-filled pull launch, standalone HTML export, `/review` and command-palette links. |

Deliberately out of scope at every phase: **queuing the pulls the advisor
recommends.** Only one pull runs at a time, and a queue running unattended for
days is a different feature with a different failure mode. The advisor says
what to run and in what order; a human presses go.

---

## 7.1 As built — validated live 2026-12-10

One scan of the 95-application account through the real background task:
**501 counts, 637s, every application counted, bandwidth available.**

Four things only the live run could have found, each now pinned by a test:

- **Progress must not touch the ORM from a greenlet.** `scan` is expired after
  every commit, so assigning to it triggers a lazy reload, which reaches for
  `current_app`. The first run died there — and the poisoned session then
  stopped the error handler writing a terminal status, so the row sat in
  `scanning` forever. Counters live in a plain dict; the row is updated in the
  parent context between stages, and the handler rolls back first.
- **`heavy-responses` at 500 KB missed the biggest application on the
  account.** Showdirector serves 461 KB per request and holds 48% of all
  metered traffic. Threshold is 256 KB; small apps are no risk because
  composition is only measured above the size floor.
- **A family must be a shared shape, not a shared absence.** Grouping on "no
  dominant class" put a 6.8 TB JSON API, a 588 GB service, a 212 GB tracker
  and a 57 GB beta site in one family and claimed one pull covered all four.
  A signature now needs at least one dominant dimension.
- **The media class earns its place.** `den-streamer` reports
  `media-delivery 40,889,876 requests (100%)` instead of reading as
  featureless.

Re-scoring the stored facts after the last two fixes cost **zero API calls**,
which is what `facts_data` is for.

## 8. Open questions

1. **Window.** 30 days matches the bandwidth report's hard ceiling, but signal
   counts over 30 days are the expensive half of the scan. A 7-day signal
   window scaled against the 30-day total would cut stage 2 substantially — at
   the cost of missing weekly-periodic crawl behaviour. Not yet measured.
2. **Floor values.** 100k requests was a guess and was shown to be wrong on its
   own. The byte-side floor has no measurement behind it yet.
3. **Crawler substring set.** `bot|Bot|crawler|Crawler|spider|Spider` caught
   37.8M requests on the IR family, but what that traffic actually *is* remains
   unknown — only 0.7% of it is Googlebot. Identifying it is the pull's job,
   which is the advisor working as intended, but the report should not imply
   the triage knows.
4. **Rate limits.** 380 calls in 5 minutes at pool 4 was accepted without
   visible throttling. The ceiling is unknown.
