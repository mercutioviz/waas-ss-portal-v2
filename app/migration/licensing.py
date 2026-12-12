"""Which WaaS license tier does this appliance actually fit on?

A migration is quoted before the account exists, so the useful question is not
"does this fit the tier we have" but "which tier do we have to buy". That is
pure arithmetic over the appliance's own shape — domains per application,
origin servers, distinct back ends — against the published per-tier limits, and
it needs no WaaS account and no network call. The assessment stays offline.

The limits and the arithmetic are `app/consolidation/license.py`, reused
wholesale rather than restated: it is already the one place those numbers live,
it is pure (dataclasses and nothing else), and a second copy would drift. What
differs is only the input — `Demand` is built from appliance objects here
instead of from `AppFacts`.

**The counter-intuitive result this exists to surface:** Advanced is *tighter*
than Legacy on the two limits an appliance is most likely to breach — 10
domains per application against Legacy's 30, and 3 origin servers against
Legacy's 10. An appliance with a dozen hostnames on one service does not fit
Advanced and does fit Legacy and Premium. Discovering that while a contract is
being negotiated is worth a great deal more than discovering it afterwards, and
nobody finds it by reading the appliance config directly.

What is deliberately *not* modelled:

- **Log export servers are reported as zero demand.** The appliance's syslog
  configuration is in the export, but whether a customer intends to keep those
  targets after migrating is a decision, not a fact in the file. Counting them
  would manufacture breaches out of an assumption.
- **No account is consulted.** If a target account is ever linked, comparing
  its real `license_plan` against `required_tier` is a small addition; the
  answer here is the one that does not depend on it.
"""
from __future__ import annotations

from app.consolidation.license import (LIMIT_LABELS, LIMITS, TIER_LABELS,
                                       TIER_ORDER, Demand, evaluate_all)


def _origins_by_service(inventory):
    """Distinct back-end addresses behind each service, keyed by service name.

    Uses the `parent` link, which is what states the relationship; a server
    whose parent names nothing in this export is left out rather than
    attributed to a guess.
    """
    from app.migration.sizing import parent_target

    structural = inventory.get('structural') or {}
    by_service = {}
    for obj in structural.get('servers', []):
        target = parent_target(obj.get('parent'))
        if not target:
            continue
        payload = obj.get('payload', {})
        address = (str(payload.get('ip-address') or '').strip()
                   or str(payload.get('hostname') or '').strip())
        if address:
            by_service.setdefault(target, set()).add(address)
    return by_service


def _demand_for_group(group, origins_by_service):
    """What one prospective WaaS application would need of a tier."""
    servers = set()
    for service_name in group['services']:
        servers |= origins_by_service.get(service_name.lower(), set())

    # One back end per distinct origin set is the consolidation model's
    # definition; here every service in a group is being merged into one
    # application, so the back ends are the distinct origin sets of its
    # members. Services sharing an origin set need no routing rule between
    # them, which is why this is counted per set and not per server.
    backends = set()
    for service_name in group['services']:
        addresses = origins_by_service.get(service_name.lower(), set())
        if addresses:
            backends.add(tuple(sorted(addresses)))

    return Demand(
        apps=len(group['services']),
        domains=len(group['hostnames']),
        backends=len(backends),
        origin_servers=len(servers),
        # See the module docstring: not a fact in the file.
        log_servers=0,
    )


def _tier_result(feasibility):
    return {
        'tier': feasibility.tier,
        'label': TIER_LABELS.get(feasibility.tier, feasibility.tier),
        'fits': feasibility.fits,
        'breaches': [{'limit': b.limit_name,
                      'label': LIMIT_LABELS.get(b.limit_name, b.limit_name),
                      'needed': b.needed, 'allowed': b.allowed,
                      'text': b.describe()}
                     for b in feasibility.breaches],
    }


def build_licensing(inventory, sizing):
    """Per-application tier fit, and the tier the whole appliance requires."""
    origins_by_service = _origins_by_service(inventory)
    groups = sizing.get('groups') or []

    applications = []
    for group in groups:
        d = _demand_for_group(group, origins_by_service)
        fits = {tier: _tier_result(f) for tier, f in evaluate_all(d).items()}
        applications.append({
            'label': group['label'],
            'services': group['services'],
            'domains': d.domains,
            'hostnames': group['hostnames'],
            'origin_servers': d.origin_servers,
            'backends': d.backends,
            'rules_needed': d.rules_needed,
            'fits': fits,
            'fitting_tiers': [t for t in TIER_ORDER if fits[t]['fits']],
        })

    # A tier works for this appliance only if every application fits it. The
    # weakest link decides, because one oversized application is enough to
    # make the tier wrong for the migration as a whole.
    usable = [t for t in TIER_ORDER
              if applications and all(a['fits'][t]['fits'] for a in applications)]

    return {
        'applications': applications,
        'usable_tiers': usable,
        'required_tier': usable[0] if usable else None,
        'limits': {t: vars(LIMITS[t]) for t in TIER_ORDER},
        'notes': _notes(applications, usable),
    }


def _notes(applications, usable):
    notes = []
    if not applications:
        notes.append('No services found, so no tier arithmetic was possible.')
        return notes

    if not usable:
        notes.append(
            'No single license tier fits every application as this appliance '
            'is configured. Either some applications are split further, or '
            'different applications land on different tiers. The per-'
            'application table below says which limit each one breaches.')
    else:
        labels = ', '.join(TIER_LABELS[t] for t in usable)
        notes.append(f'Every application fits on: {labels}.')

    # The finding the module exists for: a tier that is *not* usable while a
    # cheaper one is. Stated explicitly because it reverses the assumption
    # everyone brings to a tier table.
    for i, tier in enumerate(TIER_ORDER):
        if tier in usable:
            continue
        cheaper = [t for t in TIER_ORDER[:i] if t in usable]
        if not cheaper:
            continue
        breaching = [a for a in applications if not a['fits'][tier]['fits']]
        reasons = sorted({b['text'] for a in breaching
                          for b in a['fits'][tier]['breaches']})
        notes.append(
            f'{TIER_LABELS[tier]} does not fit, while '
            f'{TIER_LABELS[cheaper[0]]} does — '
            f'{len(breaching)} application(s) breach it ({"; ".join(reasons[:2])}). '
            f'Barracuda\'s tiers are not nested: Advanced allows 10 domains per '
            f'application and 3 origin servers where Legacy allows 30 and 10, '
            f'so an upgrade can reduce what an application is permitted to '
            f'hold. Check this before the tier is written into a quote.')

    biggest = max(applications, key=lambda a: a['domains'])
    if biggest['domains']:
        # Deliberately unnamed. The table directly above this note names every
        # application, so repeating it here buys nothing — and these notes are
        # carried verbatim into the customer-facing projection, where an
        # appliance service name is exactly what must not appear.
        # `tests/test_migration_shareable.py` enforces that.
        notes.append(
            f'The largest application carries {biggest["domains"]} hostname(s) '
            f'and {biggest["origin_servers"]} origin server(s).')

    notes.append(
        'SIEM log export targets are counted as zero: the appliance records '
        'its syslog servers, but whether they survive the migration is a '
        'decision rather than a fact in the file.')
    return notes
