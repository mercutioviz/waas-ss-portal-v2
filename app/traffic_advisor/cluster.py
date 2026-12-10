"""Families: applications whose traffic has the same shape.

Without this the advisor emits a to-do list nobody works. On the account it
was built against, 46 of 57 assessed applications landed in "analyze now" —
because 32 of them are one customer's site farm, near-identical by
construction, and each carried 1.14M–1.17M crawler requests against twenty
different domains.

That uniformity is evidence, not noise. One crawler fleet is hitting every
site in the farm at the same rate, so **one pull characterises all of them**
and one robots.txt proposal applies to all of them. Reporting it as 32
separate recommendations overstates the work by a factor of 32 and buries the
finding that actually matters.

So applications are bucketed by a coarse signature of what their traffic is
made of, and a family is reported as one candidate with its members listed and
its totals pooled. The signature is deliberately coarse: it groups apps that
would receive the same advice, which is a weaker claim than saying they are
the same, and a weaker claim is the right one here.
"""
from app.traffic_advisor import signals as sig

#: Minimum members before a group is worth calling a family. Two apps that
#: look alike are a coincidence worth neither the abstraction nor the reader's
#: attention; three start to be a pattern.
MIN_FAMILY = 3

#: Share buckets. Coarse on purpose — 65% and 90% crawler traffic get the same
#: advice, so they belong in the same bucket.
def _bucket(value):
    """None -> 'unknown'; otherwise a coarse band label."""
    if value is None:
        return 'unknown'
    if value < 0.05:
        return 'none'
    if value < 0.25:
        return 'some'
    if value < 0.60:
        return 'much'
    return 'most'


def signature(app):
    """The shape of one application's traffic, as a hashable tuple."""
    derived = app.get('derived') or {}
    return (
        _bucket(derived.get('crawler_share')),
        _bucket(derived.get('not_found_share')),
        _bucket(derived.get('static_share')),
        _bucket(derived.get('media_share')),
    )


def is_classifiable(sig_tuple):
    """Does this signature say anything positive about the traffic?

    A family must be a shared *shape*, not a shared absence. Grouping on
    "nothing dominates" put a 6.8 TB JSON API, a 588 GB service, a 212 GB
    tracker and a 57 GB beta site into one family on a live account, and the
    report then claimed that pulling the first covered the other three. They
    had nothing in common except that none of the measures was large.

    So at least one dimension has to be genuinely dominant before a group is
    called a family. The rest stay singletons and are reported as themselves.
    """
    return any(bucket in ('much', 'most') for bucket in sig_tuple)


def describe_signature(sig_tuple):
    """A sentence naming what the family's traffic is made of."""
    crawler, not_found, static, media = sig_tuple
    parts = []
    if crawler in ('much', 'most'):
        parts.append('mostly crawler traffic' if crawler == 'most'
                     else 'substantial crawler traffic')
    if not_found in ('much', 'most'):
        parts.append('a large share of 404s')
    elif not_found == 'some':
        parts.append('a noticeable 404 rate')
    if static in ('much', 'most'):
        parts.append('static-asset heavy')
    if media in ('much', 'most'):
        parts.append('media delivery')
    return ', '.join(parts) if parts else 'no dominant traffic class'


def _representative(members):
    """The member to actually pull.

    Largest by metered bytes, falling back to requests. Picking the largest
    means the sample that characterises the family is the one with the most
    evidence in it — and if only one pull is ever run, it is run on the member
    where a fix is worth the most.
    """
    return max(members, key=lambda a: (a.get('metered_bytes') or 0,
                                       a.get('requests') or 0))


def families(scored, tiers=None, min_family=MIN_FAMILY):
    """Group assessed applications into families.

    Only applications that got as far as having signals measured are eligible
    — an app below the floor was never asked about its composition, so it has
    no shape to match on and grouping it would be an invention.

    Returns `(families, singletons)`; every input app appears in exactly one.
    """
    eligible, singletons = [], []
    for app in scored:
        if tiers is not None and app.get('tier') not in tiers:
            singletons.append(app)
        elif (app.get('derived') or {}).get('crawler_share') is None:
            singletons.append(app)
        else:
            eligible.append(app)

    buckets = {}
    for app in eligible:
        buckets.setdefault(signature(app), []).append(app)

    out = []
    for sig_tuple, members in buckets.items():
        if len(members) < min_family or not is_classifiable(sig_tuple):
            singletons.extend(members)
            continue
        members.sort(key=lambda a: (a.get('metered_bytes') or 0,
                                    a.get('requests') or 0), reverse=True)
        rep = _representative(members)
        out.append({
            'signature': sig_tuple,
            'description': describe_signature(sig_tuple),
            'members': members,
            'size': len(members),
            'representative': rep['name'],
            'total_requests': sum(a.get('requests') or 0 for a in members),
            'total_bytes': sum(a.get('metered_bytes') or 0 for a in members),
            'total_crawler': sum((a.get('measures') or {}).get('crawler') or 0
                                 for a in members),
            'cost': rep['cost'],
            'signals': rep['signals'],
        })

    out.sort(key=lambda f: (f['total_bytes'], f['total_requests']), reverse=True)
    singletons.sort(key=lambda a: (a.get('metered_bytes') or 0,
                                   a.get('requests') or 0), reverse=True)
    return out, singletons


def pull_savings(found_families):
    """Pulls avoided by treating families as one candidate each.

    The headline number for why this grouping exists: 32 members become one
    pull, so the account's work drops by 31 for that family alone.
    """
    return sum(f['size'] - 1 for f in found_families)
