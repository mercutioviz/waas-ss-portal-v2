"""How many WaaS applications does this appliance become?

WaaS licenses per application, so this is the number that ends up in a
proposal. It is also the number most easily got wrong, because an appliance
service and a WaaS application are not the same unit:

- An appliance **service** is an IP and a port. The HTTP service and the HTTPS
  service for one site are two services and **one** WaaS application.
- A WaaS **application** is a set of hostnames sharing a back end and an
  app-wide policy.
- A service's hostnames live in its `website-profile.allowed-domains`, not on
  the service itself.

So the answer is a **range**, never a single figure. The floor assumes every
merge that looks possible is taken; the ceiling assumes none are. Both come
with the reason for each grouping, because a single confident number here is
one the customer gets billed on, and the assumptions behind it will not travel
with it otherwise.

**One caveat runs through this module.** The export states no parent for
per-service objects: a `website-profile` entry does not name the service it
belongs to. Checked against a real export, config entries carry only
`type`, `operation` and `payload` — no parent reference — so the only
available link is file order. Where this module relies on that, it says so,
and `Sizing.positional_attribution` tells the report to warn. If
`envelope.entry_keys` ever shows a parent field, use it instead.
"""
from __future__ import annotations

#: Service `type` values that mean "this is the TLS half of a site".
_TLS_TYPES = frozenset(('https', 'ssl', 'ftps', 'tls'))

#: Entry keys that would carry a parent reference if the format had one.
_PARENT_KEY_HINTS = ('parent', 'service', 'service_name', 'service-name',
                     'context', 'scope', 'owner')


def _hostnames_from_profiles(profiles):
    """Every hostname the appliance says it serves, deduplicated.

    Wildcards are kept as written: `*sb.example.com` is a real answer to "what
    does this serve", and normalising it away would hide that one WaaS
    application may cover a whole family of names.
    """
    seen = []
    for obj in profiles:
        for domain in obj.get('payload', {}).get('allowed-domains') or []:
            name = str(domain).strip().lower()
            if name and name not in seen:
                seen.append(name)
    return seen


def parent_target(parent):
    """The object name a `parent` reference points at.

    Barracuda writes it as a REST path — `/services/WEB-P-01-443` — but one
    export is not enough to be sure of the syntax, so this takes the last
    non-empty path segment and matches on that. A bare name, a leading slash,
    a trailing slash and a longer path all resolve the same way, which is the
    point: the link survives a format this feature has only seen once.
    """
    text = str(parent or '').strip().strip('/')
    if not text:
        return ''
    return text.rsplit('/', 1)[-1].strip().lower()


def _attribute_by_parent(objs, services):
    """Map per-service objects onto services via their `parent` reference.

    Returns `(by_service_name, matched, unmatched)`. An object whose parent
    names nothing in this export is counted as unmatched rather than guessed
    at — a hostname attributed to the wrong application is worse than one
    reported as unattributed.
    """
    by_name = {s['name'].lower(): s['name'] for s in services if s['name']}
    attributed, matched, unmatched = {}, 0, 0
    for obj in objs:
        target = parent_target(obj.get('parent'))
        service_name = by_name.get(target)
        if service_name is None:
            unmatched += 1
            continue
        matched += 1
        attributed.setdefault(service_name, []).append(obj)
    return attributed, matched, unmatched


def _service_facts(obj):
    p = obj.get('payload', {})
    return {
        'name': str(p.get('name') or p.get('app-id') or '').strip(),
        'ip': str(p.get('ip-address') or '').strip(),
        'port': str(p.get('port') or '').strip(),
        'type': str(p.get('type') or '').strip(),
        'certificate': str(p.get('certificate') or '').strip(),
        'group': str(p.get('group') or '').strip(),
        'vsite': str(p.get('vsite') or '').strip(),
        'status': str(p.get('status') or '').strip(),
        'is_tls': str(p.get('type') or '').strip().lower() in _TLS_TYPES,
    }


def _merge_key(service):
    """What makes two services the same site.

    The VIP. Two services on one IP differing only in port are the plain
    HTTP/HTTPS pair for a single site, which is one WaaS application. Falling
    back to the name keeps a service with no IP from merging with every other
    service that also lacks one.
    """
    return service['ip'] or f"name:{service['name']}"


def build_sizing(inventory):
    """Derive the application-count range from a parsed inventory."""
    structural = inventory.get('structural') or {}
    services = [_service_facts(o) for o in structural.get('services', [])]
    profiles = structural.get('website-profile', [])

    hostnames = _hostnames_from_profiles(profiles)
    wildcards = [h for h in hostnames if '*' in h]

    # Tie each website-profile's hostnames to the service that owns it. A
    # website-profile carries no name of its own, so its `parent` is the only
    # thing that says which site those hostnames belong to.
    by_service, matched, unmatched = _attribute_by_parent(profiles, services)
    for svc in services:
        svc['hostnames'] = _hostnames_from_profiles(
            by_service.get(svc['name'], []))

    # Ceiling: no merging at all, one application per service.
    ceiling = len(services)

    # Floor: every service sharing a VIP becomes one application.
    groups = {}
    for svc in services:
        groups.setdefault(_merge_key(svc), []).append(svc)

    merges = []
    for key, members in sorted(groups.items()):
        if len(members) < 2:
            continue
        ports = sorted({m['port'] for m in members})
        merges.append({
            'key': key,
            'names': sorted(m['name'] for m in members),
            'ports': ports,
            'saved': len(members) - 1,
            'reason': ('Same VIP on ports ' + ', '.join(ports) +
                       ' — one site reached over both HTTP and HTTPS becomes '
                       'one WaaS application.'),
        })

    floor = len(groups)

    # The merge groups themselves, not just the ones that merge. Each is one
    # prospective WaaS application, which is the unit licensing limits apply
    # to — `merges` only lists groups with more than one member and so cannot
    # answer "does this application fit a tier".
    group_list = []
    for key, members in sorted(groups.items()):
        names = sorted(m['name'] for m in members)
        group_list.append({
            'key': key,
            'services': names,
            # The group's own name: the single service's, or the shared VIP.
            'label': names[0] if len(names) == 1 else key,
            'hostnames': sorted({h for m in members for h in m['hostnames']}),
        })

    entry_keys = (inventory.get('envelope') or {}).get('entry_keys') or []
    has_parent_key = any(
        any(hint in str(k).lower() for hint in _PARENT_KEY_HINTS)
        for k in entry_keys)

    return {
        'floor': floor,
        'ceiling': ceiling,
        'services': services,
        'service_count': len(services),
        'hostnames': hostnames,
        'hostname_count': len(hostnames),
        'wildcards': wildcards,
        'merges': merges,
        'groups': group_list,
        'apps_saved': ceiling - floor,
        # True when hostnames could only be attributed to services by file
        # order. The report turns this into a visible caveat rather than
        # letting a positional guess read as fact.
        'positional_attribution': bool(profiles) and not has_parent_key,
        'attributed_profiles': matched,
        'unattributed_profiles': unmatched,
        'profile_count': len(profiles),
        'notes': _notes(services, hostnames, wildcards, floor, ceiling),
    }


def _notes(services, hostnames, wildcards, floor, ceiling):
    """Plain statements a reader can check, not prose."""
    notes = []
    if not services:
        notes.append(
            'No services found in this export, so no application count could '
            'be derived. Check that this is a Complete Configuration export.')
        return notes

    if floor == ceiling:
        notes.append(
            f'No two services share a VIP, so the count is {ceiling} either '
            f'way — there is no HTTP/HTTPS pair to collapse.')
    else:
        notes.append(
            f'{ceiling} services collapse to {floor} applications if every '
            f'HTTP/HTTPS pair on a shared VIP is merged.')

    if hostnames:
        notes.append(
            f'{len(hostnames)} distinct hostnames are configured across the '
            f'website profiles. WaaS applications are named by hostname, so '
            f'this is the figure to sanity-check the count against.')
    else:
        notes.append(
            'No hostnames were found in any website profile. Without them the '
            'application count rests on services alone, which is the weaker '
            'basis of the two.')

    if wildcards:
        notes.append(
            f'{len(wildcards)} hostname(s) are wildcards ({", ".join(wildcards[:3])}'
            f'{"…" if len(wildcards) > 3 else ""}). One WaaS application can '
            f'serve a wildcard, so these may cover more sites than the count '
            f'suggests — or fewer applications than the hostname list implies.')

    inactive = [s['name'] for s in services if s['status'].lower() not in ('on', '')]
    if inactive:
        notes.append(
            f'{len(inactive)} service(s) are not On ({", ".join(inactive[:3])}'
            f'{"…" if len(inactive) > 3 else ""}). Decide whether they are '
            f'migrating before counting them.')

    return notes
