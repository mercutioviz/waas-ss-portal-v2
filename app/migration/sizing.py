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

from app.migration.fields import field, text

#: Service `type` values that mean "this is the TLS half of a site".
_TLS_TYPES = frozenset(('https', 'ssl', 'ftps', 'tls'))

#: Entry keys that would carry a parent reference if the format had one.
_PARENT_KEY_HINTS = ('parent', 'service', 'service_name', 'service-name',
                     'context', 'scope', 'owner')


#: A `bwaf::` prefixed value is a macro the appliance resolves at runtime,
#: not an address. `bwaf::SYSTEM_IP` is every service's `ip-address` on the
#: 10.x exports seen — so reading it literally gave every service the same
#: "VIP", collapsing an entire appliance into one application. It also meant
#: reachability classified the VIP as a hostname.
MACRO_PREFIX = 'bwaf::'


def is_macro(value):
    """Is this a `bwaf::` macro rather than a literal value?"""
    return str(value or '').strip().lower().startswith(MACRO_PREFIX)


def resolve_macro(value, system_ip=''):
    """Substitute the one macro whose value the export actually records.

    `Metadata.System IP Address` is the appliance's own address, so
    `bwaf::SYSTEM_IP` can be resolved to something real. Any other macro is
    left as written: inventing a value for a token whose meaning is not in
    the file would be worse than reporting the token.
    """
    text = str(value or '').strip()
    if not is_macro(text):
        return text
    if text.lower() == MACRO_PREFIX + 'system_ip' and system_ip:
        return str(system_ip).strip()
    return text


def _system_ip(inventory):
    """The appliance's own address, from the export's `Metadata` block.

    The only value in the file that can resolve `bwaf::SYSTEM_IP`. It is
    stored as a JSON string in `envelope.other_top_level_sections` rather
    than as structured data, because the parser keeps non-array top-level
    sections verbatim — see `parse.py`.
    """
    import json

    sections = ((inventory.get('envelope') or {})
                .get('other_top_level_sections') or {})
    for raw in sections.values():
        if not isinstance(raw, str):
            continue
        try:
            data = json.loads(raw)
        except (ValueError, TypeError):
            continue
        value = text(data, 'system_ip_address', 'system_ip')
        if value:
            return value
    return ''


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


def _hostnames_from_content_rules(rules):
    """Hostnames from `content-rules.host-match`.

    The other place hostnames live, and on 10.x the *only* place:
    `website-profile.allowed-domains` is empty on every pre-12 export seen,
    so a report reading only that one said an appliance served no hostnames
    at all — and licensing then concluded every application fit every tier.

    `host-match: "*"` is dropped. It means "any host", which is the absence
    of a hostname rather than a hostname, and carrying it through would put a
    bare `*` into the certificate coverage check and the customer summary.
    """
    seen = []
    for obj in rules:
        host = str(field(obj.get('payload', {}), 'host_match',
                         'host', default='') or '').strip().lower()
        if not host or host == '*':
            continue
        if host not in seen:
            seen.append(host)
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


def _service_facts(obj, system_ip=''):
    p = obj.get('payload', {})
    raw_ip = text(p, 'ip_address')
    return {
        'name': text(p, 'name') or text(p, 'app_id'),
        'ip': resolve_macro(raw_ip, system_ip),
        'ip_is_macro': is_macro(raw_ip),
        'ip_unresolved_macro': is_macro(raw_ip) and is_macro(
            resolve_macro(raw_ip, system_ip)),
        'port': text(p, 'port'),
        'type': text(p, 'type'),
        'certificate': text(p, 'certificate'),
        'group': text(p, 'group'),
        'vsite': text(p, 'vsite'),
        'status': text(p, 'status'),
        'is_tls': text(p, 'type').lower() in _TLS_TYPES,
    }


def _merge_key(service):
    """What makes two services the same site.

    The VIP. Two services on one IP differing only in port are the plain
    HTTP/HTTPS pair for a single site, which is one WaaS application. Falling
    back to the name keeps a service with no IP from merging with every other
    service that also lacks one.

    An **unresolved macro is not a VIP**. Every 10.x service reads
    `bwaf::SYSTEM_IP`, so merging on it collapsed whole appliances into a
    single application — four distinct services on four ports became one.
    Where the macro resolves (the export records the system IP in
    `Metadata`), services really do share that address and merging is right;
    where it does not, the name is the safer key, because over-merging
    understates the application count a customer gets billed for.
    """
    if service.get('ip_unresolved_macro') or not service['ip']:
        return f"name:{service['name']}"
    return service['ip']


def build_sizing(inventory):
    """Derive the application-count range from a parsed inventory."""
    structural = inventory.get('structural') or {}
    system_ip = _system_ip(inventory)
    services = [_service_facts(o, system_ip)
                for o in structural.get('services', [])]
    profiles = structural.get('website-profile', [])
    content_rules = structural.get('content-rules', [])

    # Two sources, because which one is populated depends on the firmware:
    # 12.3 fills `website-profile.allowed-domains`, 10.x leaves it empty and
    # puts the hostname on the content rule instead.
    hostnames = _hostnames_from_profiles(profiles)
    for host in _hostnames_from_content_rules(content_rules):
        if host not in hostnames:
            hostnames.append(host)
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
