"""Can WaaS actually reach these origins?

The question that decides whether a migration is possible at all, and it is
answerable from the export alone.

An appliance sits *inside* the network. Its back-end servers are routinely on
RFC1918 addresses, because the appliance is on the same private network and
nothing else needs to reach them. WaaS is a public cloud service: it reaches
origins over the internet. A back end on `172.30.3.7` is not reachable from it
in any configuration — that address means something different in every network
on earth.

This is not a capability gap, so it is not counted among the blockers. It is a
**prerequisite**: before the migration is scoped, someone has to decide how
each origin becomes reachable — a public address with WaaS-only firewall
rules, a NAT, or a tunnel. Discovering it after the config has been mapped is
how migrations stall.

Everything here is derived from addresses already in the file. No DNS query is
made and nothing is contacted, which keeps the assessment safe to run on a
customer's config before any engagement exists.
"""
from __future__ import annotations

import ipaddress

from app.migration.fields import text
from app.migration.sizing import parent_target

#: What a single address means for reachability from a public cloud service.
PUBLIC = 'public'
PRIVATE = 'private'
LOOPBACK = 'loopback'
HOSTNAME = 'hostname'
UNKNOWN = 'unknown'

KIND_LABELS = {
    PUBLIC: 'Publicly routable',
    PRIVATE: 'Not publicly routable (RFC1918, CGNAT or reserved)',
    LOOPBACK: 'Loopback or link-local',
    HOSTNAME: 'Named, not an address',
    UNKNOWN: 'Could not be classified',
}

#: Kinds WaaS cannot reach as they stand.
UNREACHABLE_KINDS = (PRIVATE, LOOPBACK)


def classify_address(value):
    """One address string → what it means for reachability.

    A hostname is reported as `HOSTNAME` rather than resolved: resolving it
    would mean a DNS lookup of a customer's internal name from this host,
    which is both a network call this feature does not make and a leak of what
    the customer runs.
    """
    text = str(value or '').strip()
    if not text:
        return UNKNOWN
    try:
        addr = ipaddress.ip_address(text)
    except ValueError:
        # Not an address at all. Anything with a dot or colon is a name.
        return HOSTNAME if any(ch in text for ch in '.:') else UNKNOWN

    if addr.is_loopback or addr.is_link_local or addr.is_unspecified:
        return LOOPBACK
    # `is_global`, not `is_private`. The question is "can a service on the
    # public internet route to this", and the two predicates disagree on
    # exactly the cases that matter: `is_private` calls carrier-grade NAT
    # (100.64.0.0/10) public, and documentation ranges like 203.0.113.0/24
    # private. `is_global` answers the question actually being asked.
    return PUBLIC if addr.is_global else PRIVATE


def _origin_facts(obj, service_names, via_content_rule=False):
    p = obj.get('payload', {})
    ip = text(p, 'ip_address')
    hostname = text(p, 'hostname')
    # `identifier` says which of the two the operator actually configured.
    # A back end named by hostname — one real export points at an AWS NLB —
    # is a different migration question from one named by address, so the
    # name wins when the appliance says that is what it is going by.
    if text(p, 'identifier').lower() == 'hostname' and hostname:
        address = hostname
    else:
        address = ip or hostname
    # Which service this back end sits behind, via the entry's `parent`. An
    # unresolvable parent leaves it blank rather than guessing: the address
    # and its verdict are correct either way, and only the grouping is lost.
    target = parent_target(obj.get('parent'))
    return {
        'name': text(p, 'name'),
        'address': address,
        'port': text(p, 'port'),
        'status': text(p, 'status'),
        'service': service_names.get(target, ''),
        'via_content_rule': via_content_rule,
        'kind': classify_address(address),
    }


def build_reachability(inventory, sizing):
    """Origin and VIP reachability, derived from addresses in the export."""
    structural = inventory.get('structural') or {}
    service_names = {s['name'].lower(): s['name']
                     for s in sizing.get('services', []) if s.get('name')}
    # Two sources. A back end can belong to the service directly (`servers`)
    # or to a content rule under it (`content-rule-servers`). One 10.x export
    # has only the latter, and reading `servers` alone reported "no back-end
    # servers found in this export" for an appliance that has one — the most
    # consequential finding in the report, silently absent.
    origins = [_origin_facts(o, service_names)
               for o in structural.get('servers', [])]
    origins += [_origin_facts(o, service_names, via_content_rule=True)
                for o in structural.get('content-rule-servers', [])]

    unreachable = [o for o in origins if o['kind'] in UNREACHABLE_KINDS]
    named = [o for o in origins if o['kind'] == HOSTNAME]
    public = [o for o in origins if o['kind'] == PUBLIC]

    vips = []
    for svc in sizing.get('services', []):
        kind = classify_address(svc.get('ip'))
        vips.append({'name': svc.get('name'), 'address': svc.get('ip'),
                     'kind': kind})
    private_vips = [v for v in vips if v['kind'] in UNREACHABLE_KINDS]

    return {
        'origins': origins,
        'origin_count': len(origins),
        'unreachable': unreachable,
        'named': named,
        'public': public,
        'vips': vips,
        'private_vips': private_vips,
        'distinct_unreachable': sorted({o['address'] for o in unreachable}),
        'blocking': bool(unreachable),
        'notes': _notes(origins, unreachable, named, public, private_vips),
    }


def _notes(origins, unreachable, named, public, private_vips):
    notes = []
    if not origins:
        notes.append('No back-end servers found in this export, so origin '
                     'reachability could not be assessed.')
        return notes

    if unreachable:
        # Distinct addresses, not server objects. Several services routinely
        # point at one machine — here the work is "make N addresses
        # reachable", and counting objects inflates it.
        distinct = sorted({o['address'] for o in unreachable})
        addresses = ', '.join(distinct[:4])
        notes.append(
            f'{len(unreachable)} of {len(origins)} back-end servers are on '
            f'private addresses, {len(distinct)} distinct ({addresses}'
            f'{"…" if len(distinct) > 4 else ""}). '
            f'WaaS reaches origins over the internet and cannot route to these '
            f'as they stand. Each needs a publicly reachable address — with '
            f'firewall rules restricting it to WaaS — or a tunnel. This is a '
            f'prerequisite rather than a configuration gap, and it is usually '
            f'the longest-lead item in the project because it involves the '
            f'network team rather than the WAF.')
    elif public:
        notes.append(
            f'All {len(public)} back-end servers are on publicly routable '
            f'addresses, so WaaS can reach them. Confirm the origin firewall '
            f'will accept WaaS and reject everything else.')

    if named:
        notes.append(
            f'{len(named)} back end(s) are configured by hostname rather than '
            f'address ({", ".join(sorted({o["address"] for o in named})[:3])}). '
            f'Whether those names resolve publicly has not been checked — no '
            f'DNS query is made by this report.')

    if private_vips:
        notes.append(
            f'{len(private_vips)} service VIP(s) are private, which is normal '
            f'for an appliance inside the network. It does mean the current '
            f'public entry point is in front of the appliance, so find out '
            f'what that is before planning the cutover.')
    return notes
