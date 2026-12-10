"""What to count, and what the counts mean.

Every measure here is an **exact** count from the v4 logs API or a figure from
the v2 bandwidth report. Nothing is sampled and nothing is extrapolated, which
is what lets the advisor rank a hundred applications without pulling any rows.

Three things learned from running this against a live 95-application account,
each of which produced a confidently wrong recommendation first:

1. **`.js` also matches `.json`.** `contains` is a substring test with no
   anchoring, so one app read as "99% static assets, needs cache analysis"
   when 15,190,822 of its 15,203,662 `.js` matches were `.json` API calls.
   The static measure therefore counts `.json` separately and subtracts it.

2. **Featureless is not inert.** The largest application on that account by
   requests fired no signal at all — no crawlers, no 404s, no static — because
   it serves audio. 40,884,993 of its 40,889,099 requests were `.mp3`/`.aac`/
   `.m3u8`/`.ts`. A media measure exists so that app is classified rather than
   silently rendered as featureless.

3. **Share is not magnitude.** 74% of 12.8M requests is 9.6M crawler hits;
   90% of 1.2M is 1.1M. Ranking on share puts them in the same bucket, so
   every signal carries the absolute count it was derived from.

Clause semantics, which the filter definitions below depend on: clauses on the
**same field OR**, clauses on **different fields AND**, and there is no
same-field AND. That is why one crawler count with six OR'd substrings is both
cheaper and more correct than six counts — separate counts overlap, and
summing them double-counts a User-Agent matching two of them.
"""
from app.logpull.windows import ACCESS_ONLY

#: `contains` is case-sensitive, so a crawler test needs both casings. One
#: call, OR'd, because the alternative — one count per token — returns
#: overlapping numbers that cannot be added.
CRAWLER_TOKENS = ('bot', 'Bot', 'crawler', 'Crawler', 'spider', 'Spider')

#: Deliberately excludes `.js`: see module docstring. `.js` is measured as
#: `static_raw` and corrected by `json`.
STATIC_EXTENSIONS = ('.css', '.png', '.jpg', '.jpeg', '.gif', '.svg',
                     '.webp', '.ico', '.woff', '.woff2')

MEDIA_EXTENSIONS = ('.mp3', '.aac', '.m3u8', '.ts', '.mp4', '.m4a')


def _contains(field, values):
    return {field: [{'condition': 'contains', 'value': v} for v in values]}


def _filter(extra):
    """Access rows AND the extra condition. Different fields AND."""
    fields = dict(ACCESS_ONLY)
    fields.update(extra)
    return fields


#: Signal name -> filterFields payload. One exact count each, per application.
#: Order matters only for progress reporting.
COUNT_FILTERS = {
    'crawler': _filter(_contains('UserAgent', CRAWLER_TOKENS)),
    'googlebot': _filter(_contains('UserAgent', ('Googlebot',))),
    # GoogleOther is a separate product from Googlebot and is often the larger
    # consumer, so it is never folded into the Googlebot figure.
    'googleother': _filter(_contains('UserAgent', ('GoogleOther',))),
    'not_found': _filter({'HTTPStatus': [{'condition': 'is', 'value': '404'}]}),
    'static_raw': _filter(_contains('URL', ('.js',) + STATIC_EXTENSIONS)),
    'json': _filter(_contains('URL', ('.json',))),
    'media': _filter(_contains('URL', MEDIA_EXTENSIONS)),
}

#: The unfiltered volume count every application gets, before any of the above.
TOTAL_FILTER = dict(ACCESS_ONLY)

#: How many counts one application costs in the signal stage.
SIGNAL_COUNT = len(COUNT_FILTERS)


# ---------------------------------------------------------------------------
# Thresholds
# ---------------------------------------------------------------------------

#: An application smaller than *both* of these cannot carry a recoverable
#: saving worth a multi-hour pull. Two floors rather than one because requests
#: and bytes disagree: an app at 86,706 requests held 214 GB at 2.6 MB per
#: response, and a request-only floor silently dropped it.
FLOOR_REQUESTS = 100_000
FLOOR_BYTES = 50 * 1024 ** 3

#: Share thresholds at which a signal is worth naming. Chosen to fire on the
#: live account's actual distribution rather than on round numbers.
CRAWLER_SHARE = 0.15
GOOGLEOTHER_SHARE = 0.02
NOT_FOUND_SHARE = 0.05
STATIC_SHARE = 0.25
MEDIA_SHARE = 0.50
ATTACK_SHARE = 0.05

#: Bytes per request above which responses are heavy enough that compression
#: and cacheability are worth a look on their own. Still well past any HTML
#: document and past most images.
#:
#: 500 KB was the first guess and it was wrong in the worst possible place:
#: the application holding **48% of a live account's metered traffic** sits at
#: 461 KB per request and fired nothing. A threshold that misses the single
#: largest consumer on the account is not a conservative threshold, it is a
#: broken one. Small apps are not a risk here — composition is only measured
#: above the size floor, so a 2-request app at 904 KB/request is never asked.
HEAVY_RESPONSE_BYTES = 256 * 1024


def share(part, whole):
    """`part / whole`, or None when either is unavailable.

    None is not zero. A missing count and a measured zero are different
    claims, and the report renders them differently.
    """
    if part is None or not whole:
        return None
    try:
        return max(0.0, min(1.0, float(part) / float(whole)))
    except (TypeError, ValueError, ZeroDivisionError):
        return None


def static_count(row):
    """Static-asset requests, with `.json` removed from the `.js` match.

    Returns None — *unknown*, not zero — when either half is missing. The
    `.json` correction is not optional polish: without it one live app read
    as "99% static, needs cache analysis" when 15.19M of its 15.20M `.js`
    matches were `.json` API calls. An uncorrected figure is not a weaker
    version of the corrected one, it is a different and wrong claim, so a
    failed `.json` count has to suppress the signal rather than fall back to
    the raw number.

    Approximate in one direction only: a URL containing both `.json` and a
    real static extension is subtracted when it should not be, which
    understates static. Understating is the safe error — it loses a
    recommendation rather than inventing one.
    """
    raw = row.get('static_raw')
    json_hits = row.get('json')
    if raw is None or json_hits is None:
        return None
    return max(0, raw - json_hits)


def derive(row):
    """Shares and per-request weight for one application's raw measures.

    `row` carries whatever was measured: `requests`, the keys of
    `COUNT_FILTERS`, and optionally `metered_bytes` / `bad_share`.
    """
    total = row.get('requests') or 0
    static = static_count(row)
    metered = row.get('metered_bytes')

    return {
        'crawler_share': share(row.get('crawler'), total),
        'googleother_share': share(row.get('googleother'), total),
        'not_found_share': share(row.get('not_found'), total),
        'static_share': share(static, total),
        'media_share': share(row.get('media'), total),
        'static': static,
        'bytes_per_request': (metered / total) if (metered and total) else None,
        'bad_share': row.get('bad_share'),
    }


def _signal(code, evidence, layer, magnitude):
    """One named finding. `magnitude` is what ranking sorts on."""
    return {'code': code, 'evidence': evidence, 'layer': layer,
            'magnitude': magnitude}


def findings(row, derived=None):
    """Named signals for one application, strongest magnitude first.

    Never a score. Each signal says what was measured and which analysis layer
    would act on it, because "analyze this app" without naming the analysis is
    not advice a person can follow.
    """
    derived = derived if derived is not None else derive(row)
    total = row.get('requests') or 0
    out = []

    crawler = derived['crawler_share']
    if crawler is not None and crawler >= CRAWLER_SHARE:
        out.append(_signal('crawler-heavy',
                           f'{row.get("crawler"):,} of {total:,} requests ({crawler:.0%})',
                           'crawler analysis + robots proposal', row.get('crawler') or 0))

    other = derived['googleother_share']
    if other is not None and other >= GOOGLEOTHER_SHARE:
        out.append(_signal('googleother',
                           f'{row.get("googleother"):,} requests ({other:.0%})',
                           'robots proposal', row.get('googleother') or 0))

    not_found = derived['not_found_share']
    if not_found is not None and not_found >= NOT_FOUND_SHARE:
        out.append(_signal('404-storm',
                           f'{row.get("not_found"):,} requests ({not_found:.0%})',
                           'crawler / robots', row.get('not_found') or 0))

    static = derived['static_share']
    if static is not None and static >= STATIC_SHARE:
        out.append(_signal('static-heavy',
                           f'{derived["static"]:,} requests ({static:.0%}), .json excluded',
                           'cache analysis', derived['static'] or 0))

    media = derived['media_share']
    if media is not None and media >= MEDIA_SHARE:
        # Classification, not an accusation: media delivery is what this app
        # is for. It stops the app reading as featureless and tells the
        # operator why the other signals are quiet.
        out.append(_signal('media-delivery',
                           f'{row.get("media"):,} requests ({media:.0%})',
                           'classification — bytes, not bots', 0))

    weight = derived['bytes_per_request']
    if weight is not None and weight >= HEAVY_RESPONSE_BYTES:
        out.append(_signal('heavy-responses',
                           f'{weight/1024:,.0f} KB per request',
                           'cache analysis / origin compression',
                           int(row.get('metered_bytes') or 0)))

    bad = derived['bad_share']
    if bad is not None and bad >= ATTACK_SHARE:
        bad_bytes = int((row.get('metered_bytes') or 0) * bad)
        out.append(_signal('attack-share',
                           f'{bad:.1%} of metered bytes ({bad_bytes/1024**3:,.1f} GB)',
                           'abuse analysis / FP tuning', bad_bytes))

    out.sort(key=lambda s: s['magnitude'], reverse=True)
    return out


def above_floor(row, floor_requests=FLOOR_REQUESTS, floor_bytes=FLOOR_BYTES,
                bytes_available=True):
    """Is this application big enough for any finding to be worth acting on?

    Requests **or** bytes clears it. Where the bandwidth report is unavailable
    the byte test cannot run at all, and the caller must record that the floor
    degraded rather than letting a byte-heavy app fail a test nobody applied.
    """
    requests = row.get('requests')
    if requests is not None and requests >= floor_requests:
        return True
    if bytes_available:
        metered = row.get('metered_bytes')
        if metered is not None and metered >= floor_bytes:
            return True
    return False
