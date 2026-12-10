"""Assemble one advisor report, and say honestly what it could not see.

The limitations section is generated from what *this* run actually hit, never
boilerplate — which is what keeps it worth reading. Three of the rules below
exist because the prototype produced a confidently wrong line before them.
"""
from app.traffic_advisor import cluster, scoring
from app.traffic_advisor import signals as sig


def _gb(value):
    return (value or 0) / 1024 ** 3


def _limitations(summary, groups, context):
    """What this run could not establish. Generated, never boilerplate."""
    limits = []

    if not summary['bytes_available']:
        reason = context.get('bytes_error') or 'no usable v2 account for this row'
        limits.append(
            f'No bandwidth figures: {reason}. Every number here is a request '
            f'count. An application can be cheap in requests and expensive in '
            f'traffic — on one measured account the app with 27% of requests '
            f'held 2% of the bytes — so this ranking is half the picture.')
        limits.append(
            f'The size floor degraded to requests only '
            f'({sig.FLOOR_REQUESTS:,}). An application under it with heavy '
            f'responses would be excluded without ever being weighed by bytes.')
    else:
        limits.append(
            'metered_bytes counts traffic in **and** out, not egress — measured '
            'at 1.49x the FUP outbound figure. Read it as "what the account is '
            'metered on", and never quote it to a customer as egress.')
        limits.append(
            'Requests and metered bytes rank this account differently, and '
            'neither ordering is right on its own: bytes answer what costs '
            'money, requests answer what loads the origin.')

    unassessed = groups.get(scoring.TIER_UNASSESSED) or []
    if unassessed:
        limits.append(
            f'{len(unassessed)} application(s) could not be counted and are '
            f'excluded from every total above, including both Pareto lines. '
            f'Unreadable is not "no opportunity".')

    below = groups.get(scoring.TIER_BELOW_FLOOR) or []
    if below:
        limits.append(
            f'{len(below)} application(s) fell below the floor and were never '
            f'asked about composition, to keep the scan affordable. Their '
            f'signals are unknown, not absent.')

    limits.append(
        'Crawler counts are User-Agent substring tests, not verified against '
        'published IP ranges. Anything claiming to be Googlebot is counted as '
        'Googlebot. Verification needs the log rows themselves, which is the '
        'pull\'s job, not the triage\'s.')

    limits.append(
        'Static-asset counts exclude `.json` by subtraction, because `contains '
        '".js"` also matches `.json`. An application serving URLs that contain '
        'both is undercounted rather than over.')

    limits.append(
        'No cache measurement: CacheHit cannot be filtered server-side, so '
        'whether the edge cache is cold needs a row sample rather than a '
        'count. That is phase 2 and has not run here.')

    limits.append(
        'Signals overlap and must not be summed. A crawler fetching an '
        'uncacheable asset is counted by the crawler signal and the static '
        'signal both; adding them would double-count it while looking more '
        'authoritative than either.')

    if context.get('truncated'):
        limits.append(context['truncated'])

    return limits


def build(apps, context=None):
    """One report document from `{app_name: measures}`.

    `context` carries run facts the measures cannot: `window_days`,
    `account_name`, `bytes_available`, `bytes_error`, `v2_scope`.
    """
    context = dict(context or {})
    bytes_available = context.get('bytes_available', True)

    scored, summary = scoring.score_account(apps, bytes_available=bytes_available)
    groups = scoring.group_by_tier(scored)

    # Families are drawn only from applications whose composition was actually
    # measured; the rest have no shape to match on.
    candidate_tiers = (scoring.TIER_ANALYZE_NOW, scoring.TIER_ANALYZE_SAMPLED,
                       scoring.TIER_ADVISORY, scoring.TIER_NO_SIGNAL)
    found_families, singletons = cluster.families(scored, tiers=candidate_tiers)

    # Annotate members so the tier tables can collapse a family to its
    # representative instead of listing 16 rows that carry one recommendation.
    for index, family in enumerate(found_families):
        for member in family['members']:
            member['family'] = index
            member['family_representative'] = (member['name'] == family['representative'])

    candidates = [a for a in singletons
                  if a['tier'] in (scoring.TIER_ANALYZE_NOW,
                                   scoring.TIER_ANALYZE_SAMPLED,
                                   scoring.TIER_ADVISORY)]

    return {
        'account_name': context.get('account_name'),
        'window_days': context.get('window_days'),
        'v2_scope': context.get('v2_scope'),
        'summary': summary,
        'apps': scored,
        'tiers': [
            {
                'tier': tier,
                'title': scoring.TIER_TITLES[tier],
                'blurb': scoring.TIER_BLURBS[tier],
                'apps': groups.get(tier) or [],
            }
            for tier in scoring.TIER_ORDER
        ],
        'families': found_families,
        'family_pulls_saved': cluster.pull_savings(found_families),
        'candidates': candidates,
        'limitations': _limitations(summary, groups, context),
        'headline': headline(summary, found_families, groups),
    }


def headline(summary, found_families, groups):
    """The two or three sentences that lead the report."""
    lines = []
    lines.append(
        f'{summary["apps_counted"]} of {summary["apps_total"]} applications '
        f'counted, {summary["total_requests"]:,} requests'
        + (f', {_gb(summary["total_bytes"]):,.1f} GB metered'
           if summary['bytes_available'] else '')
        + '.')

    if summary['bytes_available'] and summary.get('pareto_bytes'):
        pb = summary['pareto_bytes']
        pr = summary['pareto_requests']
        lines.append(
            f'{pb["count"]} of {pb["of"]} applications carry 80% of the bytes; '
            f'{pr["count"]} carry 80% of the requests — and they are not the '
            f'same applications.')
    elif summary.get('pareto_requests'):
        pr = summary['pareto_requests']
        lines.append(f'{pr["count"]} of {pr["of"]} applications carry 80% of requests.')

    if found_families:
        biggest = found_families[0]
        lines.append(
            f'{biggest["size"]} applications share one traffic signature '
            f'({biggest["description"]}). Pull {biggest["representative"]} once '
            f'and the finding applies to all {biggest["size"]}.')

    actionable = len(groups.get(scoring.TIER_ANALYZE_NOW) or []) + \
        len(groups.get(scoring.TIER_ANALYZE_SAMPLED) or [])
    lines.append(f'{actionable} application(s) have a signal worth a pull.')
    return lines
