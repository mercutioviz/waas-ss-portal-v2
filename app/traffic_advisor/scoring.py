"""Tiers, cost, and the two rankings.

The advisor is a ledger, not a leaderboard: expected yield on one side, the
price of the pull on the other. Yield and cost both track volume, so ranking
on yield alone points at the worst-value targets first.

**The two rankings disagree and that is the point.** On the account this was
built against, the app with 27% of all requests held 2% of the bytes, and the
app holding 48% of the bytes was third by requests. Bytes answer *what costs
money*; requests answer *what loads the origin*. Blending them into one score
would hide the disagreement and stop the output explaining itself, so both are
produced and each row carries its rank in the other.
"""
from app.logpull.preflight import (
    FULL_CONFIRM_ROW_THRESHOLD,
    estimate,
    format_duration,
)
from app.logpull.windows import MODE_FULL, MODE_SAMPLE
from app.traffic_advisor import signals as sig

TIER_ANALYZE_NOW = 'analyze-now'
TIER_ANALYZE_SAMPLED = 'analyze-sampled'
TIER_ADVISORY = 'advisory'
TIER_NO_SIGNAL = 'no-signal'
TIER_BELOW_FLOOR = 'below-floor'
TIER_UNASSESSED = 'unassessed'

#: Report order. Unassessed sits last but is never omitted — a failed count is
#: not a clean bill of health.
TIER_ORDER = (TIER_ANALYZE_NOW, TIER_ANALYZE_SAMPLED, TIER_ADVISORY,
              TIER_NO_SIGNAL, TIER_BELOW_FLOOR, TIER_UNASSESSED)

TIER_TITLES = {
    TIER_ANALYZE_NOW: 'Analyze now',
    TIER_ANALYZE_SAMPLED: 'Analyze sampled',
    TIER_ADVISORY: 'Advisory only',
    TIER_NO_SIGNAL: 'No signal',
    TIER_BELOW_FLOOR: 'Below the floor',
    TIER_UNASSESSED: 'Unassessed',
}

TIER_BLURBS = {
    TIER_ANALYZE_NOW: 'Signals present and a full pull is affordable.',
    TIER_ANALYZE_SAMPLED: 'Signals present, but a full pull is a multi-hour '
                          'commitment — sample first.',
    TIER_ADVISORY: 'A finding that needs no pull at all.',
    TIER_NO_SIGNAL: 'Enough traffic to analyse, but the counts indicate nothing. '
                    'That is not the same as nothing being there — see the limits.',
    TIER_BELOW_FLOOR: 'Too small on both requests and bytes for a finding to be '
                      'worth a pull. Composition was never measured, so these '
                      'signals are unknown rather than absent.',
    TIER_UNASSESSED: 'The count failed. Excluded from every total above, '
                     'including the shares.',
}

#: Signals that are actionable without running a pull at all.
ADVISORY_ONLY = frozenset({'heavy-responses'})


def cost(total_rows):
    """What a pull over this application would cost, in both modes."""
    full = estimate(total_rows or 0, MODE_FULL)
    sample = estimate(total_rows or 0, MODE_SAMPLE)
    return {
        'rows': total_rows or 0,
        'full_seconds': full['seconds'],
        'full_bytes': full['bytes'],
        'full_label': format_duration(full['seconds']),
        'sample_seconds': sample['seconds'],
        'sample_rows': sample['rows'],
        'sample_label': format_duration(sample['seconds']),
        'needs_confirmation': (total_rows or 0) > FULL_CONFIRM_ROW_THRESHOLD,
    }


def tier_for(row, found, pull_cost, bytes_available=True):
    """Which bucket this application belongs in, and why."""
    if row.get('requests') is None:
        return TIER_UNASSESSED
    if not sig.above_floor(row, bytes_available=bytes_available):
        return TIER_BELOW_FLOOR
    if not found:
        return TIER_NO_SIGNAL
    # A signal that needs no pull should not be filed under "run a pull".
    if all(s['code'] in ADVISORY_ONLY for s in found):
        return TIER_ADVISORY
    return TIER_ANALYZE_SAMPLED if pull_cost['needs_confirmation'] else TIER_ANALYZE_NOW


def score_app(name, row, bytes_available=True):
    """One application's full assessment."""
    derived = sig.derive(row)
    found = sig.findings(row, derived)
    pull_cost = cost(row.get('requests'))
    return {
        'name': name,
        'requests': row.get('requests'),
        'metered_bytes': row.get('metered_bytes'),
        'error': row.get('error'),
        'measures': row,
        'derived': derived,
        'signals': found,
        'cost': pull_cost,
        'tier': tier_for(row, found, pull_cost, bytes_available),
    }


def _rank(scored, key):
    """Rank map `{name: position}` over apps with a usable value for `key`."""
    ranked = sorted((a for a in scored if a.get(key)),
                    key=lambda a: a[key], reverse=True)
    return {a['name']: i + 1 for i, a in enumerate(ranked)}, ranked


def pareto(ranked, key, fraction=0.8):
    """How many applications carry `fraction` of the total for `key`."""
    total = sum(a[key] or 0 for a in ranked)
    if not total:
        return {'count': 0, 'of': len(ranked), 'share': 0.0, 'total': 0}
    running = 0
    for position, app in enumerate(ranked, 1):
        running += app[key] or 0
        if running / total >= fraction:
            return {'count': position, 'of': len(ranked),
                    'share': running / total, 'total': total}
    return {'count': len(ranked), 'of': len(ranked), 'share': 1.0, 'total': total}


def score_account(apps, bytes_available=True):
    """Assess every application and attach both rankings.

    `apps` is `{app_name: measures}`. Returns the scored list plus the
    account-level shape the report leads with.
    """
    scored = [score_app(name, row, bytes_available) for name, row in apps.items()]

    by_bytes_rank, by_bytes = _rank(scored, 'metered_bytes')
    by_requests_rank, by_requests = _rank(scored, 'requests')
    for app in scored:
        app['rank_bytes'] = by_bytes_rank.get(app['name'])
        app['rank_requests'] = by_requests_rank.get(app['name'])

    counted = [a for a in scored if a['requests'] is not None]
    return scored, {
        'apps_total': len(scored),
        'apps_counted': len(counted),
        'apps_unassessed': len(scored) - len(counted),
        'total_requests': sum(a['requests'] or 0 for a in counted),
        'total_bytes': sum(a['metered_bytes'] or 0 for a in scored),
        'pareto_requests': pareto(by_requests, 'requests'),
        'pareto_bytes': pareto(by_bytes, 'metered_bytes') if by_bytes else None,
        'top_by_bytes': [a['name'] for a in by_bytes[:10]],
        'top_by_requests': [a['name'] for a in by_requests[:10]],
        'bytes_available': bool(bytes_available and by_bytes),
    }


def group_by_tier(scored):
    """Tier -> applications, each tier ordered by its strongest signal.

    Ordering within a tier is by signal magnitude rather than by raw volume,
    so the row with 9.6M crawler requests leads the row with 1.1M even when
    the latter has the higher percentage.
    """
    groups = {tier: [] for tier in TIER_ORDER}
    for app in scored:
        groups.setdefault(app['tier'], []).append(app)
    for tier, members in groups.items():
        if tier in (TIER_BELOW_FLOOR, TIER_NO_SIGNAL, TIER_UNASSESSED):
            members.sort(key=lambda a: (a['metered_bytes'] or 0, a['requests'] or 0),
                         reverse=True)
        else:
            members.sort(key=lambda a: max((s['magnitude'] for s in a['signals']),
                                           default=0), reverse=True)
    return groups
