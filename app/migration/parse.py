"""Bytes from an appliance export → an object inventory.

This module is deliberately **credulous about structure and strict about
nothing**. Barracuda does not document the export file field-by-field, so a
parser written to a guessed schema would reject real files or, worse, quietly
skip the parts it did not expect. Phase 1's job is the opposite: describe
whatever actually arrived, in enough detail to write the schema down.

So the output here is an *inventory*, not a model. It answers the questions in
`docs/MIGRATION_ASSESSMENT.md` §1 — what is the envelope, what object types
appear and how many of each, what fields does each type carry, which fields
hold nested objects, and what did the appliance encrypt. That inventory is what
§2's capability table gets keyed on, and `model.py` can only be written once it
exists.

The expected envelope, from Barracuda's release notes and import docs:

    {"config": [{"type": ..., "operation": "CREATE", "payload": {...}}, ...]}

It is **not confirmed against a real file**, which is precisely why
`detect_envelope` reports what it found rather than asserting it. An export
that does not match is inventoried on a best-effort basis and says so, instead
of raising.

What *does* raise is a file that is not JSON at all — most often the `.bak`
system backup, which is checksummed and optionally encrypted. That gets a
message naming the right menu item rather than a decoding traceback.
"""
from __future__ import annotations

import json

from app.migration.scrub import ScrubReport, scrub

#: `{"config": [{type, operation, payload}, ...]}` — the shape Barracuda's
#: documentation implies.
ENVELOPE_TYPED_LIST = 'typed_list'
#: Valid JSON whose shape we did not recognise. Inventoried anyway.
ENVELOPE_UNKNOWN = 'unknown'

#: Longest example value kept for a field. Certificates and rule bodies run to
#: kilobytes; an inventory needs the shape, not the content.
EXAMPLE_MAX_CHARS = 120

#: Top-level keys that have been consumed by envelope detection and should not
#: be reported as leftovers.
_KNOWN_ENVELOPE_KEYS = ('config',)

#: Key names searched, in order, for the appliance firmware version.
_VERSION_KEYS = ('version', 'firmware_version', 'firmware', 'build',
                 'appliance_version', 'system_version')

#: Prefix Barracuda gives objects its adaptive profiling *learned* rather than
#: an operator configuring them: `adaptive_parameter_725e23...`. On a real
#: export these dominate everything — 13,598 of 17,079 objects in the first
#: one seen. They are relearned by WaaS rather than migrated, so counting them
#: alongside hand-written configuration makes a routine migration look
#: enormous. Tracked per type so the report can net them out.
_ADAPTIVE_PREFIX = 'adaptive_'

#: Cap on distinct object names recorded per type. `action-policies` alone has
#: 242; the inventory needs to show the shape, not transcribe the file.
MAX_NAMES_PER_TYPE = 40

#: Cap on characters kept from a non-array top-level section such as Metadata.
MAX_SECTION_CHARS = 4000

#: Types whose **full payloads** are kept, not just field statistics.
#:
#: The inventory is a summary — one sample per type — which is right for
#: `action-policies` at 2,659 objects and useless for sizing, which needs every
#: service and every hostname. These types are small (5, 6, 11 objects on a
#: real unit) and carry the structure the report is built from.
STRUCTURAL_TYPES = frozenset((
    'services', 'servers', 'website-profile', 'certificates',
    'service-groups', 'vsites', 'security-policies', 'url-policies',
    'authentication', 'ssl-client-authentication', 'ssl-policy',
    'load-balancing', 'ftp-security',
    # --- present on 10.x exports, absent from 12.3 ---
    # The first export seen was 12.3 and had none of these, so the analyser
    # was blind to them until older firmware arrived. Each is load-bearing:
    #
    # `content-rules` carry `host-match`, which is where hostnames live when
    # `website-profile.allowed-domains` is empty — as it is on every 10.x
    # export seen. Without them sizing reports zero hostnames and licensing
    # concludes that everything fits.
    # `content-rule-servers` are back ends belonging to a content rule rather
    # than to the service; one export has these and no `servers` at all, so
    # reachability reported "no back-end servers found" for an appliance that
    # has one.
    # `signed-certificate` and `self-signed-certificate` are how 10.x stores
    # server certificates. On 12.3 they live under `certificates`, which on
    # 10.x holds the trusted CA store instead.
    # `authorization-policies` carry a `host` and name the access-control
    # rules that WaaS has no equivalent for.
    'content-rules', 'content-rule-servers',
    'signed-certificate', 'self-signed-certificate',
    'authorization-policies',
))

#: Ceiling on retained payloads per structural type, so a pathological export
#: cannot turn the inventory into a copy of itself.
MAX_STRUCTURAL_OBJECTS = 500

#: Cap on distinct values recorded per string field. A field with more values
#: than this is per-object data (a URL, a name) rather than a setting, and
#: transcribing it would turn the inventory into a copy of the file. Past the
#: cap the distribution is dropped entirely rather than truncated: a partial
#: tally reads like a complete one and would be acted on as if it were.
#:
#: Why this exists at all: the appliance writes one `ftp-security`,
#: `authentication` and `ocsp-stapling` object **per service**, enabled or
#: not, so the object count says nothing about whether a feature is in use.
#: The on/off field is what distinguishes them, and one `example` value cannot
#: — a 12.0 export reads `attack-prevention-status: "No"` on all 80 services
#: while the report called FTP security a blocker on 80 objects.
MAX_FIELD_VALUES = 12


class MigrationParseError(Exception):
    """The uploaded file could not be read as an appliance config export.

    Carries a message written for the person who uploaded it, not for a log.
    """


def _decode(raw):
    """Bytes → text, with a message that names the likely mistake."""
    if isinstance(raw, str):
        return raw
    if not raw:
        raise MigrationParseError(
            'The uploaded file is empty.')
    # A UTF-8 BOM is common from Windows-side handling and json.loads rejects it.
    if raw[:3] == b'\xef\xbb\xbf':
        raw = raw[3:]
    try:
        return raw.decode('utf-8')
    except UnicodeDecodeError:
        raise MigrationParseError(
            'This file is not text, so it is not the JSON configuration '
            'export. If it came from ADVANCED → Backups as a system '
            'backup (.bak), that format is checksummed and cannot be read — '
            'use "Export WAF Configuration File" and choose Complete '
            'Configuration instead.')


def _load(text):
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        head = text.lstrip()[:40].replace('\n', ' ')
        raise MigrationParseError(
            f'This file is not valid JSON (at line {exc.lineno}, column '
            f'{exc.colno}: {exc.msg}). It begins "{head}". Export the '
            'configuration with ADVANCED → Backups → Export WAF '
            'Configuration File, choosing Complete Configuration.')


def _example(value):
    """A short, safe stand-in for a field's value."""
    if isinstance(value, str):
        if len(value) > EXAMPLE_MAX_CHARS:
            return value[:EXAMPLE_MAX_CHARS] + '…'
        return value
    if isinstance(value, dict):
        return f'<object: {len(value)} keys>'
    if isinstance(value, list):
        return f'<list: {len(value)} items>'
    if value is None:
        return None
    return value


def _kind(value):
    if value is None:
        return 'null'
    if isinstance(value, bool):
        return 'bool'
    if isinstance(value, (int, float)):
        return 'number'
    if isinstance(value, str):
        return 'string'
    if isinstance(value, list):
        return 'list'
    if isinstance(value, dict):
        return 'object'
    return type(value).__name__


def _is_object_list(value):
    """A list of dicts — i.e. nested child objects, not a scalar array."""
    return (isinstance(value, list) and value
            and all(isinstance(v, dict) for v in value))


def detect_envelope(doc):
    """What shape is this document? Reports, never asserts.

    Returns ``(kind, entries, info)`` where `entries` is the best candidate
    list of config objects found, possibly empty.
    """
    info = {'top_level_keys': [], 'detail': ''}

    if isinstance(doc, dict):
        info['top_level_keys'] = sorted(doc.keys())
        config = doc.get('config')
        if isinstance(config, list):
            info['detail'] = 'Top-level "config" array, as documented.'
            return ENVELOPE_TYPED_LIST, config, info

        # Not the documented shape. Look for any top-level array of objects
        # and say which one we used, rather than returning nothing useful.
        for key, value in doc.items():
            if _is_object_list(value):
                info['detail'] = (
                    f'No top-level "config" array; inventoried the "{key}" '
                    f'array instead.')
                return ENVELOPE_UNKNOWN, value, info

        info['detail'] = (
            'A JSON object with no array of configuration objects at the top '
            'level. This may be a partial or "Only Changes" export.')
        return ENVELOPE_UNKNOWN, [], info

    if isinstance(doc, list):
        info['detail'] = 'A bare top-level array, with no "config" wrapper.'
        kind = ENVELOPE_TYPED_LIST if _is_object_list(doc) else ENVELOPE_UNKNOWN
        return kind, doc, info

    info['detail'] = f'Top level is a bare {_kind(doc)}, not an object or array.'
    return ENVELOPE_UNKNOWN, [], info


def _split_entry(entry):
    """One config entry → ``(type, operation, payload)``.

    Tolerant about naming because the field names are unconfirmed: an entry
    that carries its body inline rather than under ``payload`` still gets
    inventoried, with the envelope keys removed.
    """
    if not isinstance(entry, dict):
        return None, None, None

    obj_type = entry.get('type') or entry.get('object_type') or entry.get('resource')
    operation = entry.get('operation') or entry.get('op') or entry.get('action')

    payload = entry.get('payload')
    if payload is None:
        payload = entry.get('parameters') or entry.get('data') or entry.get('attributes')
    if payload is None:
        # Inline body: everything that is not envelope metadata.
        payload = {k: v for k, v in entry.items()
                   if k not in ('type', 'object_type', 'resource',
                                'operation', 'op', 'action')}

    if not isinstance(payload, dict):
        payload = {'_value': payload}

    return obj_type, operation, payload


def split_type_path(raw):
    """A config entry's ``type`` → ``(type, object name)``.

    The field is a REST v3 *path*, not a bare type: real exports carry
    `action-policies/DOCTYPE-element` and
    `internal-attack-patterns/log4j-rce-vulnerability`, where the trailing
    segment identifies the object rather than naming a kind of object.

    Treating the whole string as a type is what made the first real export
    look like it held 441 distinct types when it held 107 — `action-policies`
    alone split into 242 of them. Since the capability table is keyed on these
    strings, getting this wrong would have meant 242 table entries for one
    concept.
    """
    text = str(raw).strip().strip('/')
    if not text:
        return '', None
    head, sep, tail = text.partition('/')
    return head, (tail or None) if sep else None


def _parent_of(entry):
    """The entry's `parent` reference, as the file writes it.

    Barracuda states it as a REST path (`/services/WEB-P-01-443`), but that is
    one export's worth of evidence, so it is carried through as a string and
    interpreted downstream rather than parsed into fields here. A non-string
    parent is stringified so the inventory stays JSON-safe; an absent one is
    `None`, which is the signal to fall back to file order.
    """
    if not isinstance(entry, dict):
        return None
    value = entry.get('parent')
    if value is None or isinstance(value, (dict, list)):
        return None if value is None else json.dumps(value)[:200]
    text = str(value).strip()
    return text[:200] or None


def _normalise_key(key):
    """Key names as written, flattened to the one spelling we match on."""
    return str(key).strip().lower().replace('-', '_').replace(' ', '_')


def find_version(doc, _depth=0):
    """The appliance firmware version, if the export records it.

    Searches one level into nested sections, because a real export puts it
    under a top-level `Metadata` object rather than beside `config`.
    """
    if not isinstance(doc, dict):
        return None
    # Spaces as well as dashes: the real export's Metadata block spells it
    # "Firmware Version", in title case with a space. Normalising only `-`
    # missed it and reported every appliance as version-unknown.
    lowered = {_normalise_key(k): v for k, v in doc.items()}
    for key in _VERSION_KEYS:
        value = lowered.get(key)
        if isinstance(value, (str, int, float)) and str(value).strip():
            return str(value).strip()
    if _depth == 0:
        for value in doc.values():
            if isinstance(value, dict):
                found = find_version(value, _depth + 1)
                if found:
                    return found
    return None


class _TypeAccumulator:
    """Field statistics for one object type."""

    def __init__(self, obj_type):
        self.type = obj_type
        self.count = 0
        self.fields = {}      # name -> {'present', 'kinds', 'example'}
        self.nested = {}      # name -> set of child keys
        self.sample = None    # first payload seen, scrubbed
        self.path_names = set()  # trailing path segments, e.g. attack names
        self.adaptive = 0     # objects named `adaptive_*` (learned, not configured)
        self.operations = {}  # CREATE = factory default, EDIT = operator changed it
        self._sample_is_adaptive = False

    def add(self, payload, path_name=None, operation=None):
        self.count += 1
        if operation:
            key = str(operation)
            self.operations[key] = self.operations.get(key, 0) + 1
        if path_name:
            self.path_names.add(path_name)

        name = payload.get('name')
        is_adaptive = isinstance(name, str) and name.startswith(_ADAPTIVE_PREFIX)
        if is_adaptive:
            self.adaptive += 1

        # Prefer a hand-configured object as the sample: an `adaptive_*` one
        # has a hash for a name and teaches nothing the others don't.
        if self.sample is None or (self._sample_is_adaptive and not is_adaptive):
            self.sample = payload
            self._sample_is_adaptive = is_adaptive

        for name, value in payload.items():
            field = self.fields.setdefault(
                name, {'present': 0, 'kinds': set(), 'example': None,
                       'values': {}, 'values_capped': False})
            field['present'] += 1
            field['kinds'].add(_kind(value))
            # Keep the first non-empty example; an empty string teaches nothing.
            if field['example'] in (None, '') and value not in (None, '', [], {}):
                field['example'] = _example(value)

            # Tally string values so a reader can tell "present on 80 services"
            # from "enabled on 80 services". Strings only: a gate field is
            # always one ("Yes"/"No", "On"/"Off", "Enable"/"Disable"), and
            # restricting it keeps every key JSON-safe.
            # The tally's one invariant: it accounts for **every** object
            # holding the field, or it is dropped. A tally that silently
            # skipped some objects reads exactly like a complete one, and a
            # reader deciding "is this feature off everywhere" would act on
            # it. So anything untallyable — a non-string, a value longer than
            # a setting (a PEM blob, a response page), or more distinct values
            # than a setting has — gives up on the field for good.
            if not field['values_capped']:
                values = field['values']
                if (not isinstance(value, str)
                        or len(value) > EXAMPLE_MAX_CHARS
                        or (value not in values
                            and len(values) >= MAX_FIELD_VALUES)):
                    field['values_capped'] = True
                    field['values'] = {}
                else:
                    values[value] = values.get(value, 0) + 1

            if _is_object_list(value):
                child_keys = self.nested.setdefault(name, set())
                for child in value:
                    child_keys.update(child.keys())

    def to_dict(self):
        fields = [
            {
                'name': name,
                'present': f['present'],
                'always': f['present'] == self.count,
                'kinds': sorted(f['kinds']),
                'example': f['example'],
                # None, not {}, when there is no usable distribution: an empty
                # dict would read as "no object sets this field".
                'values': (None if f['values_capped'] or not f['values']
                           else dict(f['values'])),
            }
            for name, f in sorted(self.fields.items())
        ]
        names = sorted(self.path_names)
        return {
            'type': self.type,
            'count': self.count,
            # The two numbers that matter for sizing: how much of this type is
            # learned state WaaS will rebuild, and how much a human chose.
            'adaptive': self.adaptive,
            'configured': self.count - self.adaptive,
            # `EDIT` means the operator changed this object from its factory
            # default — a free "a human chose this" signal, without needing to
            # diff against a base config.
            'operations': dict(self.operations),
            'edited': self.operations.get('EDIT', 0),
            'name_count': len(names),
            'names': names[:MAX_NAMES_PER_TYPE],
            'names_truncated': max(0, len(names) - MAX_NAMES_PER_TYPE),
            'field_count': len(fields),
            'fields': fields,
            'nested': [
                {'name': name, 'child_keys': sorted(keys)}
                for name, keys in sorted(self.nested.items())
            ],
            'sample': self.sample,
        }


def parse_export(raw):
    """Parse an uploaded appliance export into an inventory dict.

    Raises `MigrationParseError` with a reader-facing message when the file is
    not JSON. A file that is valid JSON but an unexpected shape does **not**
    raise — it is inventoried on a best-effort basis and the envelope section
    says what was found.
    """
    doc = _load(_decode(raw))

    envelope_kind, entries, envelope_info = detect_envelope(doc)

    report = ScrubReport()
    accumulators = {}
    operations = {}
    structural = {}
    entry_keys = set()
    untyped = 0
    unreadable = 0

    for position, entry in enumerate(entries):
        if isinstance(entry, dict):
            entry_keys.update(str(k) for k in entry)
        raw_type, operation, payload = _split_entry(entry)
        if payload is None:
            unreadable += 1
            continue

        obj_type, path_name = split_type_path(raw_type) if raw_type else ('', None)
        if not obj_type:
            obj_type = '(untyped)'
            untyped += 1

        if operation:
            operations[str(operation)] = operations.get(str(operation), 0) + 1

        clean = scrub(payload, report)

        acc = accumulators.get(obj_type)
        if acc is None:
            acc = accumulators[obj_type] = _TypeAccumulator(obj_type)
        acc.add(clean, path_name, operation)

        if obj_type in STRUCTURAL_TYPES:
            kept = structural.setdefault(obj_type, [])
            if len(kept) < MAX_STRUCTURAL_OBJECTS:
                # `parent` is the real link between a per-service object and
                # its service — a `website-profile` entry carries no name of
                # its own, so without it the hostnames it holds cannot be
                # attributed to anything. It is kept verbatim, whatever shape
                # it is in, rather than parsed here: one export is not enough
                # to know the format, and a wrong guess loses the data.
                #
                # `position` is kept as the fallback for exports that omit it.
                # File order is a far weaker link, so anything relying on it
                # has to say so.
                kept.append({'position': position, 'name': path_name,
                             'parent': _parent_of(entry),
                             'operation': str(operation) if operation else None,
                             'payload': clean})

    types = sorted((a.to_dict() for a in accumulators.values()),
                   key=lambda t: (-t['count'], t['type']))

    # Non-array top-level sections, with their contents. `Metadata` is where a
    # real export records the firmware version and serial, so reporting only
    # that the key exists — as the first version did — throws away the one
    # piece of provenance the file carries about the appliance itself.
    extras = {}
    if isinstance(doc, dict):
        for key, value in sorted(doc.items()):
            if key in _KNOWN_ENVELOPE_KEYS or _is_object_list(value):
                continue
            rendered = json.dumps(scrub(value, report), default=str)
            extras[key] = (rendered[:MAX_SECTION_CHARS] + '…'
                           if len(rendered) > MAX_SECTION_CHARS else rendered)

    return {
        'envelope': {
            'kind': envelope_kind,
            'recognised': envelope_kind == ENVELOPE_TYPED_LIST,
            'top_level_keys': envelope_info['top_level_keys'],
            'detail': envelope_info['detail'],
            'entry_count': len(entries),
            'untyped_entries': untyped,
            'unreadable_entries': unreadable,
            'other_top_level_keys': sorted(extras),
            'other_top_level_sections': extras,
            # Every key seen on a config entry. Settles whether entries carry
            # a parent reference beyond type/operation/payload — which decides
            # whether per-service objects can be attributed to their service
            # by anything better than file order.
            'entry_keys': sorted(entry_keys),
        },
        'appliance_version': find_version(doc),
        'operations': sorted(
            ({'operation': k, 'count': v} for k, v in operations.items()),
            key=lambda e: (-e['count'], e['operation'])),
        'type_count': len(types),
        'object_count': sum(t['count'] for t in types),
        # Learned profiling state versus objects a human configured. The split
        # is the difference between "17,079 objects to migrate" and the ~3,500
        # that actually represent decisions someone made.
        'adaptive_count': sum(t['adaptive'] for t in types),
        'configured_count': sum(t['configured'] for t in types),
        'types': types,
        # Full payloads for the handful of types the report is built from.
        'structural': structural,
        'secrets': report.to_dict(),
    }
