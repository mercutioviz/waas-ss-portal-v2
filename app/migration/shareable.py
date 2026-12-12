"""The version of the assessment a customer can be sent.

The report everything else in this package builds is written for an SA: it
names back-end addresses, service names, certificate names and the appliance's
internal topology, because the SA needs them and already has the config. None
of that should leave the building in a document that gets forwarded.

So this is a **projection, not a second report**. It takes the finished result
dict and removes, rather than recomputes — any finding visible here was derived
by the same code that produced the internal version. A parallel report would
drift from the real one, and the first time the two disagreed nobody would know
which was right.

What is removed and why:

- **Back-end addresses and service names.** The customer's own internal
  topology, which is exactly the part of this document that would be most
  interesting to someone it was forwarded to by accident. The *finding* —
  "N origins are not publicly reachable" — survives, because that is the
  thing they have to act on.
- **Certificate names and issuers.** The counts, the expiry pressure and the
  private-key verdict stay. Which internal label the appliance filed a
  certificate under does not help anybody outside.
- **Hostnames.** Kept. They are public by definition — DNS already answers for
  them — and a sizing conversation without them is unreadable. This is the one
  judgement call here, and it is the reason this module has `include_hostnames`
  rather than assuming.
- **Object counts and type names.** Removed wholesale. The inventory is a
  description of the appliance's configuration and is of no use to the
  recipient of a summary.
- **The analyser's own limitations.** *Kept.* Trimming the caveats out of the
  customer-facing copy while keeping them internally would be the one edit here
  that is actually dishonest.

The result is a dict shaped for one template. It is not a redaction of a
document — it is a smaller document built from the same facts, which is why
there is no scrubbing pass and no regex over rendered text.
"""
from __future__ import annotations

def _public_names(names):
    """Hostnames only — `allowed-domains` entries that are IP addresses are not.

    "Hostnames are public by definition" is true right up until the list
    contains `172.30.1.9`, which a real export's did. An internal address
    reached this projection through the one field that was supposed to be
    safe to carry, which is why the leak test enumerates rather than trusts.
    """
    from app.migration.tls import is_address_literal

    return [n for n in names or [] if not is_address_literal(n)]


def _application(app, include_hostnames):
    """One prospective application, without the appliance's names for it."""
    out = {
        'domains': app.get('domains', 0),
        'origin_servers': app.get('origin_servers', 0),
        'rules_needed': app.get('rules_needed', 0),
        'fitting_tiers': list(app.get('fitting_tiers') or []),
    }
    if include_hostnames:
        out['hostnames'] = _public_names(app.get('hostnames'))
    return out


def build_shareable(result, include_hostnames=True):
    """Project a finished assessment into the version a customer may see."""
    if not result:
        return None

    headline = dict(result.get('headline') or {})
    sizing = result.get('sizing') or {}
    tls = result.get('tls') or {}
    reach = result.get('reachability') or {}
    lic = result.get('licensing') or {}

    sections = []
    for section in result.get('sections') or []:
        findings = [{
            'label': f.get('label'),
            'verdict_label': f.get('verdict_label'),
            'count': f.get('count'),
            'note': f.get('note'),
            'waas_equivalent': f.get('waas_equivalent'),
        } for f in section.get('findings') or []]
        sections.append({'key': section.get('key'),
                         'title': section.get('title'),
                         'blurb': section.get('blurb'),
                         'findings': findings})

    return {
        'headline': {
            'blockers': headline.get('blockers', 0),
            'decisions': headline.get('decisions', 0),
            'routine': headline.get('routine', 0),
            'apps_floor': headline.get('apps_floor', 0),
            'apps_ceiling': headline.get('apps_ceiling', 0),
            'required_tier': headline.get('required_tier'),
            'lead': headline.get('lead'),
        },
        'sections': sections,
        'sizing': {
            'floor': sizing.get('floor', 0),
            'ceiling': sizing.get('ceiling', 0),
            'hostname_count': sizing.get('hostname_count', 0),
            'hostnames': (_public_names(sizing.get('hostnames'))
                          if include_hostnames else []),
            # Why a pair of services collapses is a structural statement that
            # does not need the VIP it collapses on.
            'merge_count': len(sizing.get('merges') or []),
            'notes': list(sizing.get('notes') or []),
        },
        'certificates': {
            'count': tls.get('count', 0),
            'in_use_count': tls.get('in_use_count', 0),
            'without_private_key': len(tls.get('no_private_key') or []),
            'expired': len(tls.get('expired') or []),
            'expiring_soon': len(tls.get('expiring_soon') or []),
            'self_signed': len(tls.get('self_signed') or []),
            'uncovered_hostnames': (_public_names(tls.get('uncovered_hostnames'))
                                    if include_hostnames else []),
        },
        'reachability': {
            'origin_count': reach.get('origin_count', 0),
            'unreachable_count': len(reach.get('unreachable') or []),
            'distinct_unreachable_count': len(
                reach.get('distinct_unreachable') or []),
            'blocking': bool(reach.get('blocking')),
        },
        'licensing': {
            'usable_tiers': list(lic.get('usable_tiers') or []),
            'required_tier': lic.get('required_tier'),
            'applications': [_application(a, include_hostnames)
                             for a in lic.get('applications') or []],
            'notes': list(lic.get('notes') or []),
        },
        # Kept deliberately — see the module docstring.
        'limitations': list(result.get('limitations') or []),
        'include_hostnames': include_hostnames,
    }


def internal_values(result):
    """Every string the shareable view is supposed to drop.

    Exists for one test. A projection is only trustworthy if something checks
    that the things it claims to omit are actually absent from its output, and
    enumerating them here keeps that check honest as the report grows: a new
    section carrying back-end addresses fails the test rather than slipping
    through because nobody remembered to look.
    """
    values = set()
    reach = result.get('reachability') or {}
    for origin in reach.get('origins') or []:
        values.update(filter(None, (origin.get('address'), origin.get('name'),
                                    origin.get('service'))))
    for vip in reach.get('vips') or []:
        values.update(filter(None, (vip.get('address'), vip.get('name'))))

    for service in (result.get('sizing') or {}).get('services') or []:
        values.update(filter(None, (service.get('name'), service.get('ip'),
                                    service.get('certificate'),
                                    service.get('group'),
                                    service.get('vsite'))))

    for cert in (result.get('tls') or {}).get('certificates') or []:
        values.update(filter(None, (cert.get('name'), cert.get('issuer'))))

    for app in (result.get('licensing') or {}).get('applications') or []:
        values.update(filter(None, app.get('services') or []))
        if app.get('label'):
            values.add(app['label'])

    # Ports and single digits are not identifying, and a bare "443" appearing
    # in a count would make this check meaningless.
    return {v for v in values if isinstance(v, str) and len(v) > 4}
