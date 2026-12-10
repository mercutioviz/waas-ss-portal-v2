#!/usr/bin/env python3
"""PROTOTYPE — phase-1 triage for the Traffic Analysis Advisor.

Answers, for every application on one account: *would a traffic analysis find
anything here, and what would the pull cost?* — using only exact log counts
and (where available) the v2 bandwidth report. No origin probes, no row
fetching, nothing written to the WaaS API.

Two stages, because the second is 5x the cost of the first:

  stage 1  one count per app over the window        (95 calls on Cumulus)
  stage 2  five signal counts per app above a floor (5 x N)

Gating stage 2 on stage 1's volume floor is the whole trick: an app with
1,200 requests in 30 days cannot support a finding whatever its composition
is, so asking about its composition is wasted.

    venv/bin/python scripts/traffic_advisor_proto.py --account-id 13
    venv/bin/python scripts/traffic_advisor_proto.py --account-id 13 --resume

Results land in instance/traffic_advisor_proto/ so --resume can re-score a
captured account without touching the API.
"""
from gevent import monkey  # noqa: E402  (must precede requests/ssl imports)

monkey.patch_all()

import argparse  # noqa: E402
import json  # noqa: E402
import logging  # noqa: E402
import os  # noqa: E402
import sys  # noqa: E402
import time  # noqa: E402

import gevent  # noqa: E402
import gevent.pool  # noqa: E402
import gevent.queue  # noqa: E402
import requests  # noqa: E402

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app import create_app  # noqa: E402
# NB: `from app.logpull import preflight` yields the *function* of that name
# re-exported by the package __init__, not this module. Import the names.
from app.logpull.preflight import (  # noqa: E402
    FULL_CONFIRM_ROW_THRESHOLD,
    estimate,
    format_duration,
)
from app.logpull.windows import MODE_FULL, MODE_SAMPLE, Window  # noqa: E402
from app.models import WaasAccount  # noqa: E402
from app.overview_dashboard import extract_app_list  # noqa: E402
from app.waas_client import WaasApiError, WaasClient  # noqa: E402

LOG = logging.getLogger('advisor_proto')

# Concurrency is the binding constraint, not window size. A single count is
# 0.2-0.9s, but eight in flight against one account drove every call into a
# 30s read timeout. Four is measured-safe; this is the number the real
# feature's fan-out budget has to be built on.
POOL_SIZE = 4
CLIENT_POOL = 4
TRIES = 2
REQUEST_TIMEOUT = 120

#: Below this many requests in the window, no analysis layer can reach its own
#: minimum sample size, so stage 2 is not run and the app is tiered out.
#: traffic_insights.MIN_SAMPLE is 50 rows for any finding and
#: MIN_STATIC_SAMPLE 20 for a cache conclusion; those are per-*sample*, and a
#: pull of a tiny app is cheap anyway. The real floor is "is there enough
#: traffic here for a recoverable saving to exist at all".
VOLUME_FLOOR = 100_000

ACCESS_ONLY = {'LogType': [{'condition': 'is', 'value': 'TR'}]}

#: Clauses on the SAME field OR together (two conditions on UserAgent can
#: never AND), which is exactly what a "is this row any kind of crawler"
#: test wants: one call, no overlap to subtract. `contains` is
#: case-sensitive, hence both casings.
CRAWLER_CLAUSES = [
    {'condition': 'contains', 'value': 'bot'},
    {'condition': 'contains', 'value': 'Bot'},
    {'condition': 'contains', 'value': 'crawler'},
    {'condition': 'contains', 'value': 'Crawler'},
    {'condition': 'contains', 'value': 'spider'},
    {'condition': 'contains', 'value': 'Spider'},
]

STATIC_CLAUSES = [
    {'condition': 'contains', 'value': ext}
    for ext in ('.js', '.css', '.png', '.jpg', '.jpeg', '.gif', '.svg',
                '.webp', '.ico', '.woff')
]

#: name -> extra filter fields merged over ACCESS_ONLY. Different fields AND,
#: so each of these is "access rows AND <this>".
SIGNALS = {
    'crawler': {'UserAgent': CRAWLER_CLAUSES},
    'googlebot': {'UserAgent': [{'condition': 'contains', 'value': 'Googlebot'}]},
    'googleother': {'UserAgent': [{'condition': 'contains', 'value': 'GoogleOther'}]},
    'not_found': {'HTTPStatus': [{'condition': 'is', 'value': '404'}]},
    'static': {'URL': STATIC_CLAUSES},
}


# ----------------------------------------------------------------------------
# API plumbing
# ----------------------------------------------------------------------------

class ClientLease:
    """One WaasClient per greenlet, never two at once (see background_tasks)."""

    def __init__(self, clients):
        self._free = gevent.queue.Queue()
        self.size = len(clients)
        for client in clients:
            self._free.put(client)

    def borrow(self):
        from contextlib import contextmanager

        @contextmanager
        def _lease():
            client = self._free.get()
            try:
                yield client
            finally:
                self._free.put(client)

        return _lease()


def build_clients(account, n):
    """Build n detached clients inside the app context.

    `_account` is cleared so `_ensure_auth` never reaches for
    `current_app.config['SECRET_KEY']` from a greenlet — the bug that failed
    every call of the first live consolidation scan.
    """
    clients = []
    for _ in range(n):
        client = WaasClient.from_account(account)
        client._account = None
        clients.append(client)
    return clients


def count(client, app_name, window, extra=None):
    """Exact row count for one filter. One request, one integer."""
    fields = dict(ACCESS_ONLY)
    if extra:
        fields.update(extra)
    last = None
    for attempt in range(TRIES):
        try:
            result = client.get_logs(
                app_name, filter_fields=fields, page=1, items_per_page=1,
                from_epoch=window.start, to_epoch=window.end,
                timeout=REQUEST_TIMEOUT,
            )
            return result.get('count') or 0, None
        except WaasApiError as exc:
            last = exc
            if attempt < TRIES - 1:
                gevent.sleep(2.0 * (attempt + 1))
    return None, str(last)[:200]


# ----------------------------------------------------------------------------
# v2 account scoping
# ----------------------------------------------------------------------------
# A v2 login lands on the user's *default* account and the scope is baked into
# the token, so no header or query parameter can retarget it. Cumulus Media is
# the 4th of five accounts on this login, so every v2 call answered for the
# wrong (empty) account: `/applications/` returned count=0 and the bandwidth
# report 500'd. Both read as "this account has nothing", which is the failure
# mode that looks like good news.
#
# `POST /api_login/` accepts an undocumented `account_id` form field that mints
# a token scoped to that account. It is not in the v2 OpenAPI spec, which
# documents only `email` and `password` — verified 2026-12-10.
V2_BASE = 'https://api.waas.barracudanetworks.com/v2/waasapi'


def v2_scoped_token(account, target_account_id=None):
    """A v2 token for `target_account_id`, or the login's default."""
    data = {'email': account.waas_email, 'password': account.waas_password}
    if target_account_id:
        data['account_id'] = str(target_account_id)
    response = requests.post(f'{V2_BASE}/api_login/', data=data,
                             headers={'Accept': 'application/json'}, timeout=60)
    response.raise_for_status()
    return response.json()['key']


def discover_v2_scope(account, v4_names):
    """Find which of the login's accounts actually holds these applications.

    Name overlap against the v4 list is the test, for the same reason
    `traffic_hints.scope_matches` uses it: the two credential sets on one
    portal row are independent and nothing makes them agree. Returns
    ``(token, account_id, account_name)`` or ``(None, None, reason)``.
    """
    try:
        token = v2_scoped_token(account)
    except Exception as exc:
        return None, None, f'v2 login failed: {str(exc)[:80]}'

    listing = requests.get(f'{V2_BASE}/accounts/',
                           headers={'Accept': 'application/json', 'auth-api': token},
                           timeout=60)
    if not listing.ok:
        return None, None, f'v2 /accounts/ HTTP {listing.status_code}'
    candidates = (listing.json() or {}).get('accounts') or []

    wanted = set(v4_names)
    for candidate in candidates:
        try:
            scoped = v2_scoped_token(account, candidate.get('id'))
            apps = requests.get(f'{V2_BASE}/applications/',
                                headers={'Accept': 'application/json', 'auth-api': scoped},
                                timeout=120)
            names = {row.get('name') for row in (apps.json() or {}).get('results') or []}
        except Exception:
            continue
        if names & wanted:
            return scoped, candidate.get('id'), candidate.get('name')

    return None, None, (f'none of the {len(candidates)} accounts on this v2 login '
                        f'holds these applications')


# ----------------------------------------------------------------------------
# Stages
# ----------------------------------------------------------------------------

def stage_totals(lease, names, window, progress):
    out = {}

    def one(name):
        with lease.borrow() as client:
            value, error = count(client, name, window)
        out[name] = {'requests': value, 'error': error}
        progress()

    pool = gevent.pool.Pool(POOL_SIZE)
    started = time.time()
    pool.map(one, names)
    return out, time.time() - started


def stage_signals(lease, names, window, progress):
    out = {name: {} for name in names}

    def one(job):
        name, signal = job
        with lease.borrow() as client:
            value, error = count(client, name, window, SIGNALS[signal])
        out[name][signal] = value
        if error:
            out[name].setdefault('errors', {})[signal] = error
        progress()

    jobs = [(name, signal) for name in names for signal in SIGNALS]
    pool = gevent.pool.Pool(POOL_SIZE)
    started = time.time()
    pool.map(one, jobs)
    return out, time.time() - started


# ----------------------------------------------------------------------------
# Scoring (the part that would become app/traffic_advisor/scoring.py)
# ----------------------------------------------------------------------------

CRAWLER_SHARE_FLOOR = 0.15
NOT_FOUND_SHARE_FLOOR = 0.05
STATIC_SHARE_FLOOR = 0.25
GOOGLEOTHER_SHARE_FLOOR = 0.02


def share(part, whole):
    if part is None or not whole:
        return None
    return part / whole


def signals_for(row):
    """Named, measured signals — never a score. Each names its analysis layer."""
    total = row.get('requests') or 0
    found = []

    crawler = share(row.get('crawler'), total)
    if crawler is not None and crawler >= CRAWLER_SHARE_FLOOR:
        found.append(('crawler-heavy', f'{crawler:.0%} of requests', 'crawler analysis + robots proposal'))

    other = share(row.get('googleother'), total)
    if other is not None and other >= GOOGLEOTHER_SHARE_FLOOR:
        found.append(('googleother', f'{other:.0%} of requests', 'robots proposal'))

    nf = share(row.get('not_found'), total)
    if nf is not None and nf >= NOT_FOUND_SHARE_FLOOR:
        found.append(('404-storm', f'{nf:.0%} of requests', 'crawler / robots'))

    bad = row.get('bad_share')
    if bad is not None and bad >= 0.05:
        found.append(('attack-share', f'{bad:.0%} of metered bytes', 'abuse analysis / FP tuning'))

    st = share(row.get('static'), total)
    if st is not None and st >= STATIC_SHARE_FLOOR:
        found.append(('static-heavy', f'{st:.0%} of requests', 'cache analysis'))

    return found


def cost_for(total_rows):
    full = estimate(total_rows, MODE_FULL)
    sample = estimate(total_rows, MODE_SAMPLE)
    return {
        'full_seconds': full['seconds'],
        'full_bytes': full['bytes'],
        'sample_seconds': sample['seconds'],
        'sample_rows': sample['rows'],
        'full_needs_confirmation': total_rows > FULL_CONFIRM_ROW_THRESHOLD,
    }


def tier_for(row, signals, cost):
    if row.get('requests') is None:
        return 'unassessed'
    if (row.get('requests') or 0) < VOLUME_FLOOR:
        return 'below-floor'
    if not signals:
        return 'no-signal'
    return 'analyze-sampled' if cost['full_needs_confirmation'] else 'analyze-now'


# ----------------------------------------------------------------------------
# Rendering
# ----------------------------------------------------------------------------

TIER_ORDER = ['analyze-now', 'analyze-sampled', 'no-signal', 'below-floor', 'unassessed']
TIER_TITLE = {
    'analyze-now': 'ANALYZE NOW — signals present, full pull affordable',
    'analyze-sampled': 'ANALYZE SAMPLED — signals present, full pull is a long commitment',
    'no-signal': 'NO SIGNAL — enough traffic to analyse, nothing indicated by the counts',
    'below-floor': f'BELOW FLOOR — under {VOLUME_FLOOR:,} requests in the window',
    'unassessed': 'UNASSESSED — the count failed; this is not "no opportunity"',
}


def human_bytes(value):
    value = float(value or 0)
    for unit in ('B', 'KB', 'MB', 'GB', 'TB'):
        if value < 1024 or unit == 'TB':
            return f'{value:.1f} {unit}'
        value /= 1024


def render(data):
    rows = data['apps']
    window_days = data['window_days']
    scored = []
    for name, row in rows.items():
        sig = signals_for(row)
        cost = cost_for(row.get('requests') or 0)
        scored.append({
            'name': name, 'row': row, 'signals': sig, 'cost': cost,
            'tier': tier_for(row, sig, cost),
        })

    total_requests = sum(r['row'].get('requests') or 0 for r in scored)

    print()
    print('=' * 96)
    print(f'TRAFFIC ANALYSIS ADVISOR (prototype) — {data["account"]} — {window_days}-day window')
    print(f'generated {time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(data["generated_at"]))}')
    print('=' * 96)

    counted = [r for r in scored if r['row'].get('requests') is not None]
    failed = [r for r in scored if r['row'].get('requests') is None]
    print(f'{len(scored)} applications · {len(counted)} counted · {len(failed)} unassessed')
    print(f'{total_requests:,} requests across the account in {window_days} days')
    if data.get('bandwidth_available'):
        total_bytes = sum(r['row'].get('metered_bytes') or 0 for r in scored)
        print(f'v2 bandwidth: {data.get("v2_scope")} — '
              f'{total_bytes/1024**3:,.1f} GB metered in {window_days} days')
    else:
        print(f'v2 bandwidth: UNAVAILABLE ({data.get("bandwidth_error")}) '
              f'— no egress bytes or attack share for this account')

    ranked = sorted(counted, key=lambda r: r['row'].get('requests') or 0, reverse=True)
    cum = 0
    pareto = 0
    for r in ranked:
        cum += r['row'].get('requests') or 0
        pareto += 1
        if total_requests and cum / total_requests >= 0.8:
            break
    if total_requests:
        print(f'Pareto: {pareto} of {len(counted)} apps carry 80% of requests '
              f'({cum/total_requests:.0%} in the top {pareto})')

    by_bytes = [r for r in scored if (r['row'].get('metered_bytes') or 0) > 0]
    if by_bytes:
        by_bytes.sort(key=lambda r: r['row']['metered_bytes'], reverse=True)
        total_bytes = sum(r['row']['metered_bytes'] for r in by_bytes)
        cum_b, pareto_b = 0, 0
        for r in by_bytes:
            cum_b += r['row']['metered_bytes']
            pareto_b += 1
            if cum_b / total_bytes >= 0.8:
                break
        print(f'Pareto by metered bytes: {pareto_b} of {len(by_bytes)} apps carry 80% of bytes')
        print()
        print('--- TOP BY METERED BYTES — the ranking that matters for cost '.ljust(96, '-'))
        req_rank = {r['name']: i + 1 for i, r in enumerate(ranked)}
        for i, r in enumerate(by_bytes[:10], 1):
            mb = r['row']['metered_bytes']
            req = r['row'].get('requests') or 0
            per = mb / req if req else 0
            print(f'  {i:>2}. {r["name"][:44]:<46}{mb/1024**3:9.1f} GB'
                  f'{mb/total_bytes:>7.1%}   {per/1024:>8,.0f} KB/req'
                  f'   (#{req_rank.get(r["name"], "?")} by requests)')

    for tier in TIER_ORDER:
        group = [r for r in scored if r['tier'] == tier]
        if not group:
            continue
        group.sort(key=lambda r: r['row'].get('requests') or 0, reverse=True)
        print()
        print(f'--- {TIER_TITLE[tier]}  ({len(group)}) '.ljust(96, '-'))
        for r in group:
            req = r['row'].get('requests')
            req_text = f'{req:,}' if req is not None else '—'
            mb = r['row'].get('metered_bytes')
            mb_text = f'{mb/1024**3:>8.1f} GB' if mb else ('       —  ' if data.get('bandwidth_available') else '')
            print(f'  {r["name"][:52]:<52} {req_text:>14} req {mb_text}')
            if r['signals']:
                for code, evidence, layer in r['signals']:
                    print(f'      · {code:<14} {evidence:<22} → {layer}')
            if tier.startswith('analyze'):
                c = r['cost']
                print(f'      pull cost: full {format_duration(c["full_seconds"])} '
                      f'/ {human_bytes(c["full_bytes"])}  ·  '
                      f'sample {format_duration(c["sample_seconds"])} '
                      f'({c["sample_rows"]:,} rows)')
            if r['row'].get('error'):
                print(f'      error: {r["row"]["error"]}')

    print()
    print('--- LIMITATIONS (generated) '.ljust(96, '-'))
    limits = []
    if not data.get('bandwidth_available'):
        limits.append(f'No v2 bandwidth report for this account ({data.get("bandwidth_error")}). '
                      'Every figure here is request counts; none is bytes. An app can be '
                      'cheap in requests and expensive in metered traffic.')
    else:
        limits.append('metered_bytes counts in + out, not egress — measured at 1.49x FUP\'s '
                      'outbound figure. Never label it egress.')
        limits.append('Request counts and metered bytes rank this account differently. '
                      'Neither ordering is right on its own: bytes answer "what costs '
                      'money", requests answer "what loads the origin".')
    if failed:
        limits.append(f'{len(failed)} applications could not be counted and are excluded '
                      'from every total above, including the Pareto line.')
    skipped = [r for r in scored if r['tier'] == 'below-floor']
    if skipped:
        limits.append(f'{len(skipped)} applications below the {VOLUME_FLOOR:,}-request floor '
                      'were not asked about composition, so their signals are unknown '
                      'rather than absent.')
    limits.append('Crawler counts are a User-Agent substring test, not verified against '
                  'published IP ranges. An impostor claiming to be Googlebot counts here.')
    limits.append('No cache signal: CacheHit is not filterable server-side, so it needs '
                  'a row sample rather than a count.')
    for item in limits:
        print(f'  · {item}')
    print()
    return scored


# ----------------------------------------------------------------------------

def main():
    global VOLUME_FLOOR
    parser = argparse.ArgumentParser()
    parser.add_argument('--account-id', type=int, required=True)
    parser.add_argument('--days', type=int, default=30)
    parser.add_argument('--floor', type=int, default=VOLUME_FLOOR)
    parser.add_argument('--limit', type=int, default=None, help='only the first N apps')
    parser.add_argument('--resume', action='store_true', help='re-score the saved capture')
    args = parser.parse_args()

    VOLUME_FLOOR = args.floor
    TIER_TITLE['below-floor'] = f'BELOW FLOOR — under {VOLUME_FLOOR:,} requests in the window'

    flask_app = create_app()
    # create_app() configures logging; quieten it afterwards or the capture is
    # buried under request headers and full response bodies.
    logging.getLogger().setLevel(logging.CRITICAL)
    for noisy in ('app', 'app.waas_client', 'urllib3', 'urllib3.connectionpool'):
        logging.getLogger(noisy).setLevel(logging.CRITICAL)
    with flask_app.app_context():
        out_dir = os.path.join(flask_app.instance_path, 'traffic_advisor_proto')
        os.makedirs(out_dir, exist_ok=True)
        path = os.path.join(out_dir, f'account-{args.account_id}-{args.days}d.json')

        if args.resume:
            with open(path) as handle:
                render(json.load(handle))
            return

        account = WaasAccount.query.get(args.account_id)
        if account is None:
            sys.exit(f'no account {args.account_id}')

        now = int(time.time())
        window = Window(now - args.days * 86400, now)

        listing = WaasClient.from_account(account)
        names = [a.get('name') for a in extract_app_list(listing.list_applications()) if a.get('name')]
        if args.limit:
            names = names[:args.limit]
        print(f'{account.account_name}: {len(names)} applications (v4 list)', file=sys.stderr)

        bandwidth, bandwidth_error, v2_scope = {}, None, None
        if account.has_v2_credentials:
            token, v2_account_id, label = discover_v2_scope(account, names)
            if token is None:
                bandwidth_error = label
            else:
                v2_scope = f'{label} (id {v2_account_id})'
                print(f'v2 scope: {v2_scope}', file=sys.stderr)
                try:
                    scoped_client = WaasClient(api_key=token)
                    result = scoped_client.get_bandwidth_summary(quick_range='r_30d') or {}
                    for brow in (result.get('data') or {}).get('bandwidth_data') or []:
                        if not brow.get('name'):
                            continue
                        entry = bandwidth.setdefault(brow['name'],
                                                     {'metered_bytes': 0, 'bad_share': None})
                        entry['metered_bytes'] += int(brow.get('metered_bytes') or 0)
                        total, bad = brow.get('app_total_sum'), brow.get('app_bad_sum')
                        if total and bad is not None:
                            try:
                                entry['bad_share'] = max(entry['bad_share'] or 0.0,
                                                         min(1.0, float(bad) / float(total)))
                            except (TypeError, ValueError, ZeroDivisionError):
                                pass
                except WaasApiError as exc:
                    bandwidth_error = str(exc)[:120]
        else:
            bandwidth_error = 'account has no v2 credentials'

        lease = ClientLease(build_clients(account, CLIENT_POOL))

        done = [0]

        def progress(total):
            def tick():
                done[0] += 1
                if done[0] % 10 == 0 or done[0] == total:
                    print(f'  ... {done[0]}/{total}', file=sys.stderr)
            return tick

        def capture(totals, signals, seconds, calls):
            apps = {}
            for name in names:
                row = dict(totals.get(name) or {})
                row.update(signals.get(name) or {})
                if name in bandwidth:
                    row.update(bandwidth[name])
                apps[name] = row
            data = {
                'account': account.account_name,
                'account_id': account.id,
                'window_days': args.days,
                'window': [window.start, window.end],
                'generated_at': now,
                'apps': apps,
                'bandwidth_available': bool(bandwidth),
                'bandwidth_error': bandwidth_error,
                'v2_scope': v2_scope,
                'api_calls': calls,
                'seconds': seconds,
            }
            with open(path, 'w') as handle:
                json.dump(data, handle, indent=1)
            return data

        print(f'stage 1: {len(names)} counts', file=sys.stderr)
        totals, t1 = stage_totals(lease, names, window, progress(len(names)))
        print(f'stage 1 done in {t1:.1f}s', file=sys.stderr)
        # Written before stage 2 so a wall-clock kill keeps the volume pass.
        capture(totals, {}, t1, len(names))

        busy = [n for n, row in totals.items()
                if (row.get('requests') or 0) >= VOLUME_FLOOR]
        done[0] = 0
        jobs = len(busy) * len(SIGNALS)
        print(f'stage 2: {len(busy)} apps above floor x {len(SIGNALS)} signals = {jobs} counts',
              file=sys.stderr)
        signals, t2 = stage_signals(lease, busy, window, progress(jobs)) if busy else ({}, 0.0)
        print(f'stage 2 done in {t2:.1f}s', file=sys.stderr)

        data = capture(totals, signals, t1 + t2, len(names) + jobs)
        print(f'capture written to {path}', file=sys.stderr)
        render(data)


if __name__ == '__main__':
    main()
