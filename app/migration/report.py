"""What the assessment is allowed to claim.

The headline is three counts, not an adjective: **blockers**, **decisions**,
**routine**. A rating like "Complex" invites an argument about the word; three
counts, each clickable through to the objects that produced them, invite a
conversation about the work. They also map onto what someone actually has to
do, which a rating never does.

Two rules hold this together:

- **Evidence-weighted.** A finding is emitted only for a type that is present
  in *this* export, with the object count and the names behind it. "WaaS does
  not support LDAP" is noise; "authentication is configured on 5 services and
  WaaS has no equivalent" is a decision someone has to make.
- **Quiet verdicts stay quiet.** `NOT_APPLICABLE` and `LEARNED` never become
  findings. Reporting VLANs and SNMP as losses, or 13,598 learned profiles as
  migration work, would rate every appliance impossible and make the whole
  report worthless.

Unmapped types are reported as a limitation of *this tool*, in those words —
never as a finding about the customer's appliance.
"""
from __future__ import annotations

from app.migration.capability import (CARRIED, LEARNED, NO_EQUIVALENT,
                                      NOT_APPLICABLE, RESHAPED,
                                      UNVERIFIED, VERDICT_LABELS, gate_is_on,
                                      lookup, unmapped_types)
from app.migration.fields import field as payload_field, normalise_key
from app.migration.licensing import build_licensing
from app.migration.reachability import build_reachability
from app.migration.sizing import build_sizing
from app.migration.tls import build_tls

#: How the three headline buckets map onto capability verdicts.
BUCKET_BLOCKER = 'blockers'
BUCKET_DECISION = 'decisions'
BUCKET_ROUTINE = 'routine'

BUCKET_OF = {
    NO_EQUIVALENT: BUCKET_BLOCKER,
    RESHAPED: BUCKET_DECISION,
    CARRIED: BUCKET_ROUTINE,
}

BUCKET_TITLES = {
    BUCKET_BLOCKER: 'Blockers',
    BUCKET_DECISION: 'Decisions needed',
    BUCKET_ROUTINE: 'Routine carry-over',
}

BUCKET_BLURBS = {
    BUCKET_BLOCKER: ('Configured here, with no WaaS equivalent. Each one needs '
                     'an answer before the migration is agreed, not during it.'),
    BUCKET_DECISION: ('WaaS does these differently. Migration work rather than '
                      'loss, but someone has to choose how.'),
    BUCKET_ROUTINE: ('Direct equivalents. Barracuda\'s own Appliance Config '
                     'Import carries most of these across.'),
}


#: Where an enabled-count came from, worst evidence last. `values` is the
#: field tally every parse records; `structural` is the retained payloads,
#: which is all an inventory saved before tallies existed can offer on replay.
SOURCE_VALUES = 'values'
SOURCE_STRUCTURAL = 'structural'


def _enabled_from_values(cap, type_info):
    """Enabled-count from the parsed field tally, or None if not recorded."""
    wanted = normalise_key(cap.gate)
    for field_info in type_info.get('fields', []):
        if normalise_key(field_info.get('name')) != wanted:
            continue
        values = field_info.get('values')
        if values is None:
            return None
        on = sum(n for value, n in values.items() if gate_is_on(value))
        # An object that does not state the field at all has not said the
        # feature is off, so it counts towards the gap. Same asymmetry as
        # `gate_is_on`.
        silent = type_info.get('count', 0) - field_info.get('present', 0)
        return on + max(0, silent)
    return None


#: Distinguishes "the gate says empty" from "there is no gate field here".
_ABSENT = object()


def _enabled_from_structural(cap, structural):
    """Enabled-count from retained payloads, or None if the type has none."""
    objects = structural.get(cap.appliance_type)
    if not objects:
        return None
    enabled = 0
    for obj in objects:
        value = payload_field(obj.get('payload', {}), cap.gate,
                              default=_ABSENT)
        # A payload that never mentions the gate has not said the feature is
        # off — the same asymmetry `gate_is_on` applies to a value it does not
        # recognise, applied to a field that is not there at all.
        if value is _ABSENT or gate_is_on(value):
            enabled += 1
    return enabled


def _enabled(cap, type_info, structural):
    """How many objects of this type actually switch the feature on.

    Returns `(count, source)`, both None when the export records a gate this
    inventory cannot read — on replay of an inventory saved before field
    tallies existed, for a type whose payloads were never retained. The
    caller then falls back to the object count and says where that came from,
    rather than reporting a confident zero it has no basis for.
    """
    if not cap.gate:
        return None, None
    count = _enabled_from_values(cap, type_info)
    if count is not None:
        return count, SOURCE_VALUES
    count = _enabled_from_structural(cap, structural)
    if count is not None:
        return count, SOURCE_STRUCTURAL
    return None, None


def _finding(cap, type_info, enabled=None, enabled_source=None):
    """One capability verdict plus the evidence from this export."""
    edits = type_info.get('operations', {}).get('EDIT', 0)
    return {
        'type': cap.appliance_type,
        'label': cap.label,
        'verdict': cap.verdict,
        'verdict_label': VERDICT_LABELS[cap.verdict],
        'waas': cap.waas,
        'note': cap.note,
        'source': cap.source,
        'confidence': cap.confidence,
        'unverified': cap.confidence == UNVERIFIED,
        'native_import': cap.native_import,
        # The number the report ranks and leads on: objects that actually
        # switch the feature on where the export says, the configured object
        # count where it does not.
        'count': (enabled if enabled is not None
                  else type_info.get('configured', type_info.get('count', 0))),
        'total_count': type_info.get('count', 0),
        'gate': cap.gate,
        'enabled_source': enabled_source,
        'names': type_info.get('names', [])[:8],
        'name_count': type_info.get('name_count', 0),
        'edited': edits,
    }


def build_findings(inventory):
    """Capability findings for the types actually present, worst first.

    A gated type the export says is switched off everywhere is not a finding.
    It is still *reported* — in `not_enabled` — because "we looked and it is
    off" and "we did not look" are different answers, and the second is what
    silence reads as.
    """
    buckets = {BUCKET_BLOCKER: [], BUCKET_DECISION: [], BUCKET_ROUTINE: []}
    quiet = {NOT_APPLICABLE: [], LEARNED: []}
    not_enabled = []
    structural = inventory.get('structural') or {}

    for type_info in inventory.get('types', []):
        name = type_info['type']
        cap = lookup(name)
        if cap is None:
            continue
        if cap.verdict in quiet:
            quiet[cap.verdict].append({
                'type': name, 'label': cap.label,
                'count': type_info.get('count', 0), 'note': cap.note,
            })
            continue
        bucket = BUCKET_OF.get(cap.verdict)
        if not bucket:
            continue
        enabled, source = _enabled(cap, type_info, structural)
        finding = _finding(cap, type_info, enabled, source)
        if enabled == 0:
            not_enabled.append(finding)
        else:
            buckets[bucket].append(finding)

    for items in buckets.values():
        # Most objects first within a bucket: a gap configured on five
        # services outranks one configured on a single object.
        items.sort(key=lambda f: (-f['count'], f['label']))
    not_enabled.sort(key=lambda f: (-f['total_count'], f['label']))

    return buckets, quiet, not_enabled


def _headline(buckets, sizing, tls_result, reach, lic):
    """The three counts, plus the one sentence worth leading with.

    The lead is chosen by consequence, not by section order: a capability gap
    outranks an unreachable origin, which outranks a missing private key,
    which outranks a tier that will not hold the appliance — that is the order
    in which they kill a migration, and the last one kills it commercially
    rather than technically.
    """
    blockers = buckets[BUCKET_BLOCKER]
    lead = None

    if blockers:
        top = blockers[0]
        # "is configured on 98 objects" is the sentence that gets quoted into
        # a proposal. Only say it where the export was actually read on the
        # point; otherwise say what is true — the objects are there.
        unread = top['gate'] and top['enabled_source'] is None
        verb = 'is present on' if unread else 'is configured on'
        lead = (f"{top['label']} {verb} {top['count']} "
                f"object{'s' if top['count'] != 1 else ''} and has no WaaS "
                f"equivalent.")
    elif reach['unreachable']:
        lead = (f"{len(reach['unreachable'])} back-end server(s) are on "
                f"private addresses that WaaS cannot reach.")
    elif tls_result['no_private_key']:
        lead = (f"{len(tls_result['no_private_key'])} certificate(s) have no "
                f"private key in this export.")
    elif lic['applications'] and not lic['usable_tiers']:
        lead = ('No single license tier holds every application as this '
                'appliance is configured.')
    elif buckets[BUCKET_DECISION]:
        lead = ('No blockers found. The work is in how WaaS structures things '
                'differently.')
    else:
        lead = 'No blockers and nothing needing rework was found in this export.'

    return {
        'blockers': len(blockers),
        'decisions': len(buckets[BUCKET_DECISION]),
        'routine': len(buckets[BUCKET_ROUTINE]),
        'apps_floor': sizing['floor'],
        'apps_ceiling': sizing['ceiling'],
        'certificates': tls_result['count'],
        'certificates_without_key': len(tls_result['no_private_key']),
        'origins_unreachable': len(reach['unreachable']),
        'required_tier': lic['required_tier'],
        'lead': lead,
    }


def build_limitations(inventory, sizing, buckets):
    """What this report could not determine. Its own shortcomings, named."""
    limits = []

    unmapped = unmapped_types(inventory.get('types', []))
    if unmapped:
        limits.append(
            f'{len(unmapped)} object type(s) in this export have no entry in '
            f'the capability table, so nothing is claimed about them: '
            f'{", ".join(unmapped[:8])}'
            f'{"…" if len(unmapped) > 8 else ""}. This is a gap in the '
            f'analyzer, not in the appliance configuration.')

    # A gated type whose gate could not be read is counted by objects, which
    # is the behaviour this whole mechanism exists to correct. Say so: the
    # alternative is a number that looks like the corrected one and is not.
    ungated = sorted({f['label'] for items in buckets.values() for f in items
                      if f['gate'] and f['enabled_source'] is None})
    if ungated:
        limits.append(
            f'{len(ungated)} finding(s) are counted by object rather than by '
            f'whether the feature is switched on, because this inventory does '
            f'not record the field that says: {", ".join(ungated[:5])}'
            f'{"…" if len(ungated) > 5 else ""}. The appliance writes these '
            f'once per service whether used or not, so treat the counts as an '
            f'upper bound. An inventory saved before per-field values were '
            f'recorded is the usual cause — re-upload the export to resolve '
            f'it.')

    unverified = [f['label'] for items in buckets.values()
                  for f in items if f['unverified']]
    if unverified:
        limits.append(
            f'{len(unverified)} verdict(s) are marked unverified and were '
            f'reasoned from the API specification rather than confirmed '
            f'against a live account: {", ".join(sorted(unverified)[:5])}'
            f'{"…" if len(unverified) > 5 else ""}.')

    if sizing.get('positional_attribution'):
        limits.append(
            'Config entries carry no parent reference, so hostnames could not '
            'be attributed to individual services — only to the configuration '
            'as a whole. The application count is derived from services and '
            'VIPs; treat the hostname list as the set served overall.')

    limits.append(
        'Only what the export records was considered. Anything configured '
        'outside the appliance — DNS, upstream load balancers, firewall rules '
        '— is not visible here.')
    return limits


def build_report(inventory, now=None):
    """The whole assessment, as a plain dict the template renders."""
    sizing = build_sizing(inventory)
    tls_result = build_tls(inventory, sizing, now=now)
    reach = build_reachability(inventory, sizing)
    lic = build_licensing(inventory, sizing)
    buckets, quiet, not_enabled = build_findings(inventory)

    return {
        'headline': _headline(buckets, sizing, tls_result, reach, lic),
        'reachability': reach,
        'licensing': lic,
        'sections': [
            {'key': key, 'title': BUCKET_TITLES[key],
             'blurb': BUCKET_BLURBS[key], 'findings': buckets[key]}
            for key in (BUCKET_BLOCKER, BUCKET_DECISION, BUCKET_ROUTINE)
        ],
        'sizing': sizing,
        'tls': tls_result,
        'not_applicable': quiet[NOT_APPLICABLE],
        'learned': quiet[LEARNED],
        # Configured-looking but switched off on every object that has it.
        'not_enabled': not_enabled,
        'native_import_gaps': [
            f for items in (buckets[BUCKET_BLOCKER], buckets[BUCKET_DECISION])
            for f in items if not f['native_import']
        ],
        'limitations': build_limitations(inventory, sizing, buckets),
    }
