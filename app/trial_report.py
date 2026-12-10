"""Customer-facing trial report assembly for one application over one window.

This module measures nothing. The route (`app/routes/trial.py`) does every
fetch and hands plain dicts in; this layer decides what a reader meets, in
what order, and what the numbers are allowed to claim. No ORM, no
`WaasClient`, no Flask — testable with synthetic data alone, the same split
`app/review_service.py` and `app/logpull/report.py` use.

The question this report exists to answer is "was the trial worth buying",
and the single most load-bearing design rule is about where the numbers come
from:

- **Headline counts are exact.** They come from `count`-only queries against
  the logs API (`items_per_page=1`), which return a true total for a filter
  and a window rather than a page of rows.
- **Breakdowns are sampled.** Attack-type grouping needs actual rows, and
  rows are capped at 1000 per page. Every breakdown therefore carries its
  sampling factor measured against the exact total it sits beneath.

Mixing those two silently is how a report like this lies. `/review` fetches
one page and presents `len(rows)` as the total; over a 30-day window that is
a ~2% sample wearing a total's clothes. Nothing here may do that.

Three further rules inherited from `app/logpull/report.py`, for the same
reasons given there:

- **"Not measured" is not "measured zero."** A trend with no snapshots is
  missing; a trial with no tuning changes measured zero. They render
  differently because they mean opposite things.
- **Limits are generated, not boilerplate.** The list names what *this* run
  actually hit, so it stays worth reading.
- **Never add across instruments.** Blocked events and traffic requests are
  two different logs over the same stream. They are not parts of a whole and
  must not be summed into a headline that looks more authoritative than
  either.
"""

RATE_BASE = 10_000

#: Share of sampled blocked events sitting in groups that score as likely
#: false positives. Above this the trial has a tuning problem worth naming
#: before anyone discusses renewal.
FP_SHARE_WARNING = 0.30
FP_SHARE_GOOD = 0.10

#: `app/fp_scoring.py` scores 0-100; `app/review_service.py` calls >=70
#: "likely". Same threshold here so the two pages cannot disagree about the
#: same group.
FP_LIKELY_THRESHOLD = 70

#: Below this, the hourly trend has missed enough of the window that plotting
#: it without comment would understate the trial.
TREND_COVERAGE_FLOOR = 0.90

TOP_GROUP_LIMIT = 10


def _fmt_int(value):
    return f'{int(value or 0):,}'


def _fmt_rate(value):
    if value is None:
        return '—'
    return f'{value:,.1f}'


def _fmt_pct(value):
    if value is None:
        return '—'
    return f'{value * 100:.1f}%'


def _kpi(value, label, tone='plain', note=None):
    return {'value': value, 'label': label, 'tone': tone, 'note': note}


def _rate(numerator, denominator):
    """Events per RATE_BASE requests, or None when there is no denominator.

    Returning None rather than 0.0 for an empty denominator matters: a
    segment with no traffic has an *unknown* rate, and rendering it as zero
    would read as "nothing was blocked".
    """
    if not denominator:
        return None
    return (numerator or 0) / denominator * RATE_BASE


def _segment(label, counts, seconds):
    """One half of the window, reduced to comparable rates.

    Raw counts across two segments of different length and different traffic
    volume compare nothing, so everything a reader is invited to compare is
    normalised per RATE_BASE requests with the denominator kept visible.
    """
    counts = counts or {}
    traffic = counts.get('tr', 0) or 0
    waf = counts.get('wf', 0) or 0
    blocked = counts.get('deny', 0) or 0
    # The API reports WAF events and DENY events independently; anything
    # matched but not denied was allowed through. max() guards the case where
    # the two counts were taken a moment apart and the window was still
    # filling at its trailing edge.
    detected_allowed = max(0, waf - blocked)

    return {
        'label': label,
        'seconds': seconds,
        'days': round(seconds / 86400, 1) if seconds else 0,
        'requests_logged': traffic,
        'waf_events': waf,
        'blocked': blocked,
        'detected_allowed': detected_allowed,
        'block_rate': _rate(blocked, traffic),
        'detect_rate': _rate(detected_allowed, traffic),
    }


def _delta(current, baseline):
    """Relative change, or None when the baseline cannot support one."""
    if current is None or baseline is None or not baseline:
        return None
    return (current - baseline) / baseline


def _fp_share(fp_groups):
    """Share of *sampled* blocked events in likely-false-positive groups.

    Measured over blocked events only. A group that never denied anything
    cost the customer nothing, however it scores, and folding it in would
    inflate the one number this report uses to judge tuning quality.
    """
    groups = fp_groups or []
    blocked_total = sum(g.get('deny_count', 0) or 0 for g in groups)
    if not blocked_total:
        return None, 0, 0
    likely = [g for g in groups if (g.get('fp_confidence') or 0) >= FP_LIKELY_THRESHOLD]
    likely_blocked = sum(g.get('deny_count', 0) or 0 for g in likely)
    return likely_blocked / blocked_total, len(likely), likely_blocked


def _protection(security_config):
    """Protection mode, and whether blocking was actually switched on.

    `None` for `is_passive` where the config could not be read — unknown and
    passive are different claims, and only one of them invalidates every
    block count in the report.
    """
    config = security_config or {}
    mode = config.get('protection_mode') or config.get('mode')
    if mode is None:
        return {'mode': None, 'is_passive': None}
    return {'mode': mode, 'is_passive': str(mode).lower() == 'passive'}


def _top_groups(fp_groups, limit=TOP_GROUP_LIMIT):
    groups = sorted(fp_groups or [], key=lambda g: g.get('count', 0) or 0, reverse=True)
    return groups[:limit]


def _tuning(snapshots):
    """What the portal changed during the window.

    Counted from `ConfigSnapshot` rows, which are append-only — one per
    apply. `TemplateApplication` cannot answer this: it is upserted on a
    unique constraint, so three applies of one template leave one row.
    """
    entries = list(snapshots or [])
    by_type = {}
    for entry in entries:
        key = entry.get('resource_type') or 'unknown'
        by_type[key] = by_type.get(key, 0) + 1
    return {
        'count': len(entries),
        'reverted_count': sum(1 for e in entries if e.get('is_reverted')),
        'by_type': by_type,
        'entries': entries,
    }


def _trend(metric_snapshots, exact_blocked):
    """Hourly trend, plus a measured statement of how much of it is there.

    `SecurityMetricSnapshot` rows are built from a single 1000-row page per
    hour and carry no truncation flag, so a busy hour is silently capped and
    the stored `blocked_count` understates. There is no flag to read, but
    there is an exact total to compare against: summing the snapshots and
    dividing by the true count measures the shortfall directly, whether it
    came from truncation or from hours the capture never ran.
    """
    rows = list(metric_snapshots or [])
    if not rows:
        return None

    snapshot_sum = sum(r.get('blocked_count', 0) or 0 for r in rows)
    coverage = (snapshot_sum / exact_blocked) if exact_blocked else None

    return {
        'points': [
            {'captured_at': r.get('captured_at'), 'blocked_count': r.get('blocked_count', 0) or 0}
            for r in rows
        ],
        'sample_count': len(rows),
        'snapshot_sum': snapshot_sum,
        'exact_total': exact_blocked,
        'coverage': coverage,
        'complete': coverage is None or coverage >= TREND_COVERAGE_FLOOR,
    }


def _headline(window, tuning, fp_likely_count, sample):
    """The numbers that belong above the fold.

    Every one of these is exact except the last, which is flagged in its own
    note rather than relying on the reader to remember a caveat from further
    down the page.
    """
    kpis = [
        _kpi(_fmt_int(window['requests_logged']), 'Requests logged'),
        _kpi(_fmt_int(window['blocked']), 'Blocked',
             tone='good' if window['blocked'] else 'plain'),
        _kpi(_fmt_int(window['detected_allowed']), 'Detected, allowed through',
             tone='warn' if window['detected_allowed'] else 'plain',
             note='Matched a rule but was not blocked'),
        _kpi(_fmt_rate(window['block_rate']), f'Blocked per {RATE_BASE:,} requests'),
        _kpi(_fmt_int(tuning['count']), 'Tuning changes made',
             note='Recorded by this portal'),
    ]
    if sample.get('rows'):
        kpis.append(_kpi(
            _fmt_int(fp_likely_count), 'Likely false-positive groups',
            tone='warn' if fp_likely_count else 'good',
            note=f'From a {_fmt_int(sample["rows"])}-event sample',
        ))
    return kpis


def verdict(window, baseline, current, protection, fp_share, fp_likely_count, sample):
    """The report's one judgement, written here rather than in the template.

    It is a claim about measurements — what they support and what they do
    not — so it belongs with the measurements, following the same rule
    `app/traffic_comparison.py:verdict` states. The template renders it; it
    does not decide it.

    Returns None when the window carried no traffic at all, because every
    sentence below would be about a denominator of zero.
    """
    if not window['requests_logged'] and not window['blocked']:
        return None

    rate = _fmt_rate(window['block_rate'])

    if protection['is_passive']:
        return {
            'tone': 'warning',
            'headline': (
                f'This application ran in passive mode, so nothing was actually blocked. '
                f'The {_fmt_int(window["waf_events"])} WAF events below are what blocking '
                f'would have acted on.'
            ),
            'confidence': (
                'Passive mode is a measurement of what the ruleset would do, not of what '
                'it did. No conclusion about user impact can be drawn from it, because no '
                'user was ever affected.'
            ),
        }

    if not window['blocked']:
        return {
            'tone': 'neutral',
            'headline': (
                f'Nothing was blocked across {_fmt_int(window["requests_logged"])} logged '
                f'requests.'
            ),
            'confidence': (
                'A zero is not self-explanatory: it is consistent with clean traffic and '
                'equally consistent with a ruleset that is not engaging. The protection '
                'mode and attack-group sections below are what separate the two.'
            ),
        }

    if fp_share is None:
        tone = 'neutral'
        quality = 'No sample was available to judge how many of those blocks were false positives.'
    elif fp_share >= FP_SHARE_WARNING:
        tone = 'warning'
        quality = (
            f'{_fmt_pct(fp_share)} of sampled blocked events sit in groups scoring as likely '
            f'false positives — enough that the customer is probably feeling it.'
        )
    elif fp_share <= FP_SHARE_GOOD:
        tone = 'good'
        quality = (
            f'Only {_fmt_pct(fp_share)} of sampled blocked events sit in likely '
            f'false-positive groups.'
        )
    else:
        tone = 'neutral'
        quality = (
            f'{_fmt_pct(fp_share)} of sampled blocked events sit in likely false-positive '
            f'groups — worth reviewing before renewal, but not alarming.'
        )

    confidence = (
        f'The counts above are exact. The false-positive judgement is not: it is scored '
        f'over {_fmt_int(sample.get("rows") or 0)} sampled events using the heuristics on '
        f'the FP analysis page, and it flags candidates rather than confirming them. '
        f'The baseline comparison below is also uncontrolled — traffic volume, attack '
        f'campaigns and seasonality move independently of anything WaaS or this portal did.'
    )

    return {
        'tone': tone,
        'headline': (
            f'WaaS blocked {_fmt_int(window["blocked"])} requests '
            f'({rate} per {RATE_BASE:,}) across the trial window. {quality}'
        ),
        'confidence': confidence,
    }


def _missing(perf, security_config, trend, fp_groups, window, sample):
    """Analyses that did not run, each with what it was and how to get it.

    Strictly "this was not measured". A measured zero never appears here —
    zero tuning changes is a finding and lives in its own section, because
    an absent section and an empty one mean opposite things.
    """
    gaps = []

    if not security_config:
        gaps.append({
            'what': 'Protection mode',
            'why': 'The security configuration could not be read for this application, so '
                   'whether blocking was switched on is unknown.',
            'how': 'Open the application\'s Security Config page to confirm the mode, then '
                   'reload this report.',
        })

    if perf is None:
        gaps.append({
            'what': 'Traffic health',
            'why': 'The access-log sample could not be fetched, so status codes and latency '
                   'are not described.',
            'how': 'Reload the report; if it keeps failing, check the account\'s credentials '
                   'on the Accounts page.',
        })

    if trend is None:
        gaps.append({
            'what': 'Security trend',
            'why': 'No hourly metric snapshots exist for this application inside the window. '
                   'Capture begins once the account is active in the portal, so a window '
                   'that predates that has none.',
            'how': 'Nothing to run — the chart will fill in for future windows. The exact '
                   'totals above do not depend on it.',
        })

    if window['blocked'] and not fp_groups:
        gaps.append({
            'what': 'Attack-type breakdown',
            'why': f'{_fmt_int(window["blocked"])} requests were blocked, but no log rows '
                   f'could be sampled to group them by attack type.',
            'how': 'Reload the report, or narrow the window so the sample covers more of it.',
        })

    return gaps


def _limits(meta, window, sample, trend, tuning, protection, retention_days):
    """Known limits, generated from what this run actually hit.

    A fixed disclaimer paragraph degrades into something nobody reads. A list
    that names this window's specific gaps is what makes the rest credible.
    """
    limits = []

    rows = sample.get('rows') or 0
    if rows and window['waf_events']:
        factor = rows / window['waf_events']
        if factor < 1:
            limits.append(
                f'The attack-type breakdown and the false-positive judgement are based on '
                f'{_fmt_int(rows)} of {_fmt_int(window["waf_events"])} WAF events '
                f'({_fmt_pct(factor)} of the window). The headline counts are exact and are '
                f'not affected by this.'
            )

    stopped = sample.get('stopped_reason')
    if stopped == 'error':
        limits.append(
            f'The log sample stopped early after an API error, at '
            f'{_fmt_int(sample.get("pages_fetched") or 0)} of '
            f'{_fmt_int(sample.get("pages_requested") or 0)} pages. The breakdown is thinner '
            f'than intended.'
        )
    elif stopped == 'budget':
        limits.append(
            f'The log sample stopped at its time budget, at '
            f'{_fmt_int(sample.get("pages_fetched") or 0)} of '
            f'{_fmt_int(sample.get("pages_requested") or 0)} pages, so the page would return '
            f'promptly. The breakdown is thinner than intended.'
        )

    if trend and not trend['complete'] and trend['coverage'] is not None:
        limits.append(
            f'The trend chart accounts for {_fmt_pct(trend["coverage"])} of the '
            f'{_fmt_int(trend["exact_total"])} blocked requests measured over this window. '
            f'Hourly snapshots are built from a single 1,000-event page and record no '
            f'truncation flag, so a busy hour is capped silently. Read the shape of the '
            f'line, not its height.'
        )

    noun = 'change' if tuning['count'] == 1 else 'changes'
    limits.append(
        f'The "{_fmt_int(tuning["count"])} tuning {noun}" figure counts what this portal '
        f'recorded. Changes made directly in the WaaS console leave no record here, and URL '
        f'access rules created from the application page are written to the audit log '
        f'without a config snapshot. Treat it as a floor, not a total.'
    )

    if retention_days and meta.get('span_days', 0) > retention_days:
        limits.append(
            f'This window spans {meta["span_days"]} days. The logs API exposes roughly '
            f'{retention_days} days, so the earliest part of the window may return less '
            f'than it held at the time.'
        )

    if protection['is_passive'] is None:
        limits.append(
            'The protection mode could not be read, so whether the blocked counts represent '
            'requests actually stopped — or only ones that would have been — is not '
            'established by this report.'
        )

    limits.append(
        f'"Requests logged" is the traffic log\'s count for the window and is the '
        f'denominator for every rate above. Whether a blocked request also appears in the '
        f'traffic log is a property of the upstream platform that this report does not '
        f'determine, so rates are stated per logged request rather than per "total '
        f'request".'
    )

    limits.append(
        'Blocked events and traffic requests come from two different logs over the same '
        'stream. They are not parts of one total and must not be added together.'
    )

    return limits


def build(meta, *, counts, fp_groups=None, sample=None, snapshots=None,
          metric_snapshots=None, perf=None, security_config=None,
          retention_days=None):
    """Assemble the trial report document.

    meta: app_name, account_name, window_start, window_end (epoch seconds),
        span_days, baseline_days, baseline_seconds, current_seconds,
        generated_at.
    counts: {'baseline': {'tr','wf','deny'}, 'current': {...}} — exact totals
        from count-only queries, one dict per window half.
    sample: {'rows', 'pages_fetched', 'pages_requested', 'stopped_reason'}
        describing the WAF row sample the breakdowns rest on.
    """
    sample = dict(sample or {})
    counts = counts or {}

    baseline = _segment('baseline', counts.get('baseline'), meta.get('baseline_seconds', 0))
    current = _segment('current', counts.get('current'), meta.get('current_seconds', 0))

    window = _segment('window', {
        'tr': baseline['requests_logged'] + current['requests_logged'],
        'wf': baseline['waf_events'] + current['waf_events'],
        'deny': baseline['blocked'] + current['blocked'],
    }, (meta.get('baseline_seconds', 0) or 0) + (meta.get('current_seconds', 0) or 0))

    protection = _protection(security_config)
    tuning = _tuning(snapshots)
    trend = _trend(metric_snapshots, window['blocked'])
    fp_share, fp_likely_count, fp_likely_blocked = _fp_share(fp_groups)

    return {
        'meta': dict(meta),
        'headline': _headline(window, tuning, fp_likely_count, sample),
        'protection': protection,
        'window': window,
        'blocked': {
            'exact_total': window['blocked'],
            'top_groups': _top_groups(fp_groups),
            'group_count': len(fp_groups or []),
            'fp_share': fp_share,
            'fp_likely_count': fp_likely_count,
            'fp_likely_blocked': fp_likely_blocked,
        },
        'allowed': {
            'exact_total': window['requests_logged'],
            'perf': perf,
        },
        'comparison': {
            'baseline': baseline,
            'current': current,
            'block_rate_delta': _delta(current['block_rate'], baseline['block_rate']),
            'detect_rate_delta': _delta(current['detect_rate'], baseline['detect_rate']),
            'comparable': bool(baseline['requests_logged'] and current['requests_logged']),
        },
        'verdict': verdict(window, baseline, current, protection, fp_share,
                           fp_likely_count, sample),
        'tuning': tuning,
        'trend': trend,
        'sample': sample,
        'missing': _missing(perf, security_config, trend, fp_groups, window, sample),
        'limits': _limits(meta, window, sample, trend, tuning, protection, retention_days),
        'fmt': {
            'rate_base': RATE_BASE,
        },
    }
