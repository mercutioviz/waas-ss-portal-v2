"""Parsing a Barracuda WAF appliance configuration export.

The parser's job in phase 1 is to *describe* an unfamiliar file, not to
validate it against a schema we have guessed at. So the tests that matter most
here are the ones asserting it does something useful with input it did not
expect — an unrecognised envelope must still produce an inventory, because an
inventory is how the real schema gets written down.
"""
import json

import pytest

from app.migration.parse import (ENVELOPE_TYPED_LIST, ENVELOPE_UNKNOWN,
                                 MigrationParseError, detect_envelope,
                                 find_version, parse_export, split_type_path)
from app.migration.scrub import REDACTED


def export(entries, **extra):
    """A documented-shape export as bytes."""
    doc = {'config': entries}
    doc.update(extra)
    return json.dumps(doc).encode('utf-8')


def entry(obj_type, payload, operation='CREATE'):
    return {'type': obj_type, 'operation': operation, 'payload': payload}


SERVICE = entry('services', {
    'name': 'web-prod', 'ip_address': '10.0.0.10', 'port': 443,
    'type': 'https', 'vsite': 'default',
    'servers': [{'name': 'app1', 'ip': '10.1.0.1', 'port': 8080},
                {'name': 'app2', 'ip': '10.1.0.2', 'port': 8080}],
})


class TestRejectsWhatItCannotRead:
    def test_empty_file(self):
        with pytest.raises(MigrationParseError, match='empty'):
            parse_export(b'')

    def test_binary_names_the_bak_mistake(self):
        with pytest.raises(MigrationParseError, match=r'\.bak'):
            parse_export(b'\x00\x01\x02\xff\xfe binary backup blob')

    def test_non_json_text_points_at_the_right_menu(self):
        with pytest.raises(MigrationParseError, match='Export WAF Configuration File'):
            parse_export(b'this is not json')

    def test_json_error_reports_position(self):
        with pytest.raises(MigrationParseError, match='line 1'):
            parse_export(b'{"config": [}')

    def test_strips_utf8_bom(self):
        raw = b'\xef\xbb\xbf' + export([SERVICE])
        assert parse_export(raw)['object_count'] == 1


class TestEnvelopeDetection:
    def test_documented_shape_is_recognised(self):
        kind, entries, info = detect_envelope({'config': [SERVICE]})
        assert kind == ENVELOPE_TYPED_LIST
        assert entries == [SERVICE]
        assert 'config' in info['top_level_keys']

    def test_bare_array_is_accepted(self):
        kind, entries, _ = detect_envelope([SERVICE])
        assert kind == ENVELOPE_TYPED_LIST
        assert entries == [SERVICE]

    def test_falls_back_to_any_object_array(self):
        kind, entries, info = detect_envelope({'objects': [SERVICE]})
        assert kind == ENVELOPE_UNKNOWN
        assert entries == [SERVICE]
        assert 'objects' in info['detail']

    def test_object_with_no_array_says_so(self):
        kind, entries, info = detect_envelope({'meta': {'a': 1}})
        assert kind == ENVELOPE_UNKNOWN
        assert entries == []
        assert 'Only Changes' in info['detail']

    def test_bare_scalar(self):
        kind, entries, info = detect_envelope(42)
        assert kind == ENVELOPE_UNKNOWN
        assert entries == []
        assert 'number' in info['detail']

    def test_unrecognised_shape_still_inventories(self):
        """The point of the fallback: an unfamiliar file is still useful."""
        raw = json.dumps({'objects': [SERVICE]}).encode()
        inv = parse_export(raw)
        assert inv['envelope']['recognised'] is False
        assert inv['object_count'] == 1


class TestInventory:
    def test_counts_objects_and_types(self):
        inv = parse_export(export([SERVICE, SERVICE, entry('certificates', {'name': 'c1'})]))
        assert inv['object_count'] == 3
        assert inv['type_count'] == 2
        assert inv['types'][0]['type'] == 'services'
        assert inv['types'][0]['count'] == 2

    def test_types_sorted_by_count_descending(self):
        inv = parse_export(export([
            entry('rare', {'a': 1}),
            entry('common', {'a': 1}), entry('common', {'a': 1}),
        ]))
        assert [t['type'] for t in inv['types']] == ['common', 'rare']

    def test_records_field_presence_and_kinds(self):
        inv = parse_export(export([
            entry('svc', {'name': 'a', 'port': 80}),
            entry('svc', {'name': 'b'}),
        ]))
        fields = {f['name']: f for f in inv['types'][0]['fields']}
        assert fields['name']['always'] is True
        assert fields['port']['always'] is False
        assert fields['port']['present'] == 1
        assert fields['name']['kinds'] == ['string']

    def test_detects_nested_object_lists(self):
        inv = parse_export(export([SERVICE]))
        nested = inv['types'][0]['nested']
        assert nested[0]['name'] == 'servers'
        assert nested[0]['child_keys'] == ['ip', 'name', 'port']

    def test_scalar_array_is_not_nested(self):
        inv = parse_export(export([entry('svc', {'ciphers': ['a', 'b']})]))
        assert inv['types'][0]['nested'] == []

    def test_truncates_long_examples(self):
        inv = parse_export(export([entry('certs', {'body': 'x' * 5000})]))
        example = inv['types'][0]['fields'][0]['example']
        assert len(example) < 200
        assert example.endswith('…')

    def test_summarises_container_examples(self):
        inv = parse_export(export([SERVICE]))
        fields = {f['name']: f for f in inv['types'][0]['fields']}
        assert fields['servers']['example'] == '<list: 2 items>'

    def test_counts_operations(self):
        inv = parse_export(export([
            entry('a', {'x': 1}, operation='CREATE'),
            entry('b', {'x': 1}, operation='UPDATE'),
            entry('c', {'x': 1}, operation='CREATE'),
        ]))
        ops = {o['operation']: o['count'] for o in inv['operations']}
        assert ops == {'CREATE': 2, 'UPDATE': 1}

    def test_sample_is_the_first_object(self):
        inv = parse_export(export([entry('svc', {'name': 'first'}),
                                   entry('svc', {'name': 'second'})]))
        assert inv['types'][0]['sample']['name'] == 'first'


class TestFieldValueDistribution:
    """Whether a per-service feature is *on*, not merely present.

    The appliance writes one `ftp-security` object per service whether or not
    FTP security is used, so counting objects reports a feature as configured
    on 80 services when nobody has enabled it. One example value cannot tell
    the two apart; the distribution can.
    """

    def test_records_how_many_objects_hold_each_value(self):
        inv = parse_export(export([
            entry('ftp-security', {'attack-prevention-status': 'No'}),
            entry('ftp-security', {'attack-prevention-status': 'No'}),
            entry('ftp-security', {'attack-prevention-status': 'Yes'}),
        ]))
        fields = {f['name']: f for f in inv['types'][0]['fields']}
        assert fields['attack-prevention-status']['values'] == {'No': 2, 'Yes': 1}

    def test_high_cardinality_fields_record_no_distribution(self):
        """A per-object value is not a distribution, and would bloat the file."""
        inv = parse_export(export([
            entry('url-profiles', {'url': f'/page-{i}'}) for i in range(40)
        ]))
        fields = {f['name']: f for f in inv['types'][0]['fields']}
        assert fields['url']['values'] is None

    def test_non_string_values_are_not_counted(self):
        inv = parse_export(export([entry('svc', {'servers': [{'ip': '1'}]})]))
        fields = {f['name']: f for f in inv['types'][0]['fields']}
        assert fields['servers']['values'] is None

    def test_long_values_are_not_transcribed(self):
        """A setting is short. A PEM blob in the tally is a copy of the file."""
        inv = parse_export(export([
            entry('certificates', {'content': 'MIIEtjCCA56gAw' * 40})
            for _ in range(3)]))
        fields = {f['name']: f for f in inv['types'][0]['fields']}
        assert fields['content']['values'] is None

    def test_one_long_value_invalidates_the_whole_tally(self):
        """A tally missing an object reads as complete and would be acted on."""
        inv = parse_export(export([
            entry('svc', {'status': 'Off'}),
            entry('svc', {'status': 'x' * 400}),
        ]))
        fields = {f['name']: f for f in inv['types'][0]['fields']}
        assert fields['status']['values'] is None

    def test_a_non_string_occurrence_invalidates_the_tally(self):
        """A tally must account for every object holding the field, or none."""
        inv = parse_export(export([
            entry('svc', {'status': 'Off'}),
            entry('svc', {'status': ['Off']}),
        ]))
        fields = {f['name']: f for f in inv['types'][0]['fields']}
        assert fields['status']['values'] is None

    def test_a_tally_accounts_for_every_object_that_has_the_field(self):
        inv = parse_export(export([
            entry('svc', {'status': 'Off'}),
            entry('svc', {'status': 'On'}),
            entry('svc', {'other': 'x'}),
        ]))
        fields = {f['name']: f for f in inv['types'][0]['fields']}
        assert sum(fields['status']['values'].values()) == fields['status']['present']

    def test_missing_objects_do_not_inflate_a_value(self):
        inv = parse_export(export([
            entry('svc', {'status': 'On'}),
            entry('svc', {}),
        ]))
        fields = {f['name']: f for f in inv['types'][0]['fields']}
        assert fields['status']['values'] == {'On': 1}


class TestTypePathSplit:
    """`type` is a REST v3 path, not a bare type.

    A real export carries `action-policies/DOCTYPE-element`, where the second
    segment names the object. Treating the whole string as a type made one
    16MB export look like 441 types when it held 107 — and would have meant
    242 capability-table entries for `action-policies` alone.
    """

    def test_splits_path_into_type_and_name(self):
        assert split_type_path('action-policies/DOCTYPE-element') == (
            'action-policies', 'DOCTYPE-element')

    def test_bare_type_has_no_name(self):
        assert split_type_path('services') == ('services', None)

    def test_tolerates_surrounding_slashes_and_blanks(self):
        assert split_type_path('/services/') == ('services', None)
        assert split_type_path('') == ('', None)

    def test_deeper_paths_keep_the_remainder_as_the_name(self):
        assert split_type_path('a/b/c') == ('a', 'b/c')

    def test_entries_group_under_one_type(self):
        inv = parse_export(export([
            entry('action-policies/sql-injection', {'action': 'Deny'}),
            entry('action-policies/xss-in-url', {'action': 'Deny'}),
            entry('services', {'name': 'web'}),
        ]))
        assert inv['type_count'] == 2
        policies = next(t for t in inv['types'] if t['type'] == 'action-policies')
        assert policies['count'] == 2
        assert policies['name_count'] == 2
        assert policies['names'] == ['sql-injection', 'xss-in-url']

    def test_name_list_is_capped_but_counted(self):
        from app.migration.parse import MAX_NAMES_PER_TYPE
        n = MAX_NAMES_PER_TYPE + 15
        inv = parse_export(export([
            entry(f'action-policies/attack-{i:03}', {'action': 'Deny'})
            for i in range(n)]))
        t = inv['types'][0]
        assert t['name_count'] == n
        assert len(t['names']) == MAX_NAMES_PER_TYPE
        assert t['names_truncated'] == 15


class TestAdaptiveObjects:
    """Learned profiling state versus objects a human configured.

    On the first real export, 13,598 of 17,079 objects were `adaptive_*`.
    Counting those as migration work makes a routine move look enormous, when
    WaaS relearns them rather than importing them.
    """

    def test_counts_adaptive_separately(self):
        inv = parse_export(export([
            entry('url-profiles', {'name': 'adaptive_url_abc123', 'url': '/a'}),
            entry('url-profiles', {'name': 'adaptive_url_def456', 'url': '/b'}),
            entry('url-profiles', {'name': 'hand-written', 'url': '/c'}),
        ]))
        t = inv['types'][0]
        assert t['count'] == 3
        assert t['adaptive'] == 2
        assert t['configured'] == 1

    def test_totals_are_reported(self):
        inv = parse_export(export([
            entry('parameter-profiles', {'name': 'adaptive_parameter_x'}),
            entry('services', {'name': 'web'}),
        ]))
        assert inv['adaptive_count'] == 1
        assert inv['configured_count'] == 1

    def test_sample_prefers_a_configured_object(self):
        """An `adaptive_*` object has a hash for a name and teaches nothing."""
        inv = parse_export(export([
            entry('url-profiles', {'name': 'adaptive_url_abc', 'url': '/gen'}),
            entry('url-profiles', {'name': 'real-one', 'url': '/hand'}),
        ]))
        assert inv['types'][0]['sample']['name'] == 'real-one'

    def test_unnamed_objects_are_not_adaptive(self):
        inv = parse_export(export([entry('ssl-policy', {'enabled': 'Yes'})]))
        assert inv['types'][0]['adaptive'] == 0


class TestTopLevelSections:
    """A real export puts the firmware version in a `Metadata` object beside
    `config`, so recording only the key name throws away the provenance."""

    def test_section_contents_are_captured(self):
        raw = export([SERVICE], Metadata={'firmware_version': '12.3.0.011',
                                          'serial': '894080'})
        inv = parse_export(raw)
        assert '894080' in inv['envelope']['other_top_level_sections']['Metadata']

    def test_version_is_found_inside_a_nested_section(self):
        raw = export([SERVICE], Metadata={'firmware_version': '12.3.0.011'})
        assert parse_export(raw)['appliance_version'] == '12.3.0.011'

    def test_top_level_version_still_wins_when_present(self):
        raw = export([SERVICE], version='9.9')
        assert parse_export(raw)['appliance_version'] == '9.9'

    def test_sections_are_scrubbed(self):
        raw = export([SERVICE], Metadata={'password': 'hunter2'})
        inv = parse_export(raw)
        assert 'hunter2' not in json.dumps(inv)

    def test_long_sections_are_truncated(self):
        from app.migration.parse import MAX_SECTION_CHARS
        raw = export([SERVICE], Metadata={'blob': 'x' * (MAX_SECTION_CHARS * 2)})
        rendered = parse_export(raw)['envelope']['other_top_level_sections']['Metadata']
        assert len(rendered) <= MAX_SECTION_CHARS + 1


class TestTolerantEntryShapes:
    def test_untyped_entries_are_grouped_not_dropped(self):
        inv = parse_export(export([{'payload': {'a': 1}}]))
        assert inv['envelope']['untyped_entries'] == 1
        assert inv['types'][0]['type'] == '(untyped)'

    def test_inline_body_without_payload_key(self):
        inv = parse_export(export([{'type': 'svc', 'operation': 'CREATE',
                                    'name': 'web', 'port': 443}]))
        fields = {f['name'] for f in inv['types'][0]['fields']}
        assert fields == {'name', 'port'}

    def test_alternative_envelope_key_names(self):
        inv = parse_export(export([{'object_type': 'svc', 'op': 'CREATE',
                                    'parameters': {'name': 'web'}}]))
        assert inv['types'][0]['type'] == 'svc'
        assert inv['operations'][0]['operation'] == 'CREATE'

    def test_non_dict_entries_counted_as_unreadable(self):
        inv = parse_export(export(['just a string', 7]))
        assert inv['envelope']['unreadable_entries'] == 2

    def test_scalar_payload_is_wrapped(self):
        inv = parse_export(export([{'type': 'svc', 'payload': 'bare'}]))
        assert inv['types'][0]['fields'][0]['name'] == '_value'


class TestSecretsNeverSurvive:
    def test_passwords_are_redacted_in_the_inventory(self):
        inv = parse_export(export([entry('ldap', {
            'name': 'corp', 'host': 'ldap.example.com',
            'bind_password': 'hunter2'})]))
        assert 'hunter2' not in json.dumps(inv)
        assert inv['secrets']['total_redacted'] == 1

    def test_encrypted_wrappers_are_counted_and_emptied(self):
        inv = parse_export(export([entry('certs', {
            'name': 'c1', 'passphrase': {'encrypted': 'true', 'value': 'c:SEKRIT'}})]))
        assert 'SEKRIT' not in json.dumps(inv)
        assert inv['secrets']['encrypted_wrappers'] == 1

    def test_redacted_key_names_are_reported(self):
        inv = parse_export(export([entry('ldap', {'bind_password': 'x'})]))
        keys = [e['key'] for e in inv['secrets']['redacted_keys']]
        assert 'bind_password' in keys

    def test_sample_payload_is_scrubbed_too(self):
        """The sample is rendered verbatim on the report page."""
        inv = parse_export(export([entry('ldap', {'bind_password': 'hunter2'})]))
        assert inv['types'][0]['sample']['bind_password'] == REDACTED


class TestApplianceVersion:
    def test_found_at_top_level(self):
        assert find_version({'version': '12.1.0.014'}) == '12.1.0.014'

    def test_alternative_key(self):
        assert find_version({'firmware_version': '11.0'}) == '11.0'

    def test_absent_is_none(self):
        assert find_version({'config': []}) is None

    def test_surfaced_in_the_inventory(self):
        inv = parse_export(export([SERVICE], version='12.1.0.014'))
        assert inv['appliance_version'] == '12.1.0.014'


class TestOtherTopLevelKeys:
    def test_non_object_arrays_are_flagged_for_review(self):
        inv = parse_export(export([SERVICE], metadata={'exported_by': 'admin'}))
        assert 'metadata' in inv['envelope']['other_top_level_keys']

    def test_config_itself_is_not_flagged(self):
        inv = parse_export(export([SERVICE]))
        assert 'config' not in inv['envelope']['other_top_level_keys']


class TestPurity:
    def test_package_imports_no_flask(self):
        """`app/migration/` must stay a pure function of its input, so the
        report can be replayed against captured exports."""
        import pathlib
        pkg = pathlib.Path(__file__).resolve().parent.parent / 'app' / 'migration'
        for path in pkg.glob('*.py'):
            source = path.read_text()
            assert 'import flask' not in source, path
            assert 'from flask' not in source, path


class TestMetadataAndParent:
    """Both pinned from the real export's actual spelling, which is not the
    spelling that was guessed at first."""

    def test_firmware_version_is_found_in_title_case_with_a_space(self):
        """Regression: the real export writes "Firmware Version", and
        normalising only dashes reported every appliance as version-unknown."""
        raw = json.dumps({
            'Metadata': {'Firmware Version': '12.3.0.011',
                         'Serial Number': '894080'},
            'config': [],
        }).encode()
        assert parse_export(raw)['appliance_version'] == '12.3.0.011'

    @pytest.mark.parametrize('key', [
        'Firmware Version', 'firmware-version', 'firmware_version', 'version'])
    def test_version_key_spellings(self, key):
        raw = json.dumps({'Metadata': {key: '9.9'}, 'config': []}).encode()
        assert parse_export(raw)['appliance_version'] == '9.9'

    def test_parent_is_retained_on_structural_objects(self):
        """Without it a website-profile — which carries no name of its own —
        cannot be tied to the service whose hostnames it holds."""
        raw = json.dumps({'config': [
            {'type': 'services', 'operation': 'CREATE',
             'payload': {'name': 'web-443', 'ip-address': '10.0.0.1'}},
            {'type': 'website-profile', 'operation': 'EDIT',
             'parent': '/services/web-443',
             'payload': {'allowed-domains': ['app.example.com']}},
        ]}).encode()
        result = parse_export(raw)
        profile = result['structural']['website-profile'][0]
        assert profile['parent'] == '/services/web-443'
        assert 'parent' in result['envelope']['entry_keys']

    def test_absent_parent_is_none_not_a_string(self):
        raw = json.dumps({'config': [
            {'type': 'services', 'payload': {'name': 'a'}}]}).encode()
        assert result_parent(parse_export(raw)) is None

    def test_a_structured_parent_is_kept_as_json_not_dropped(self):
        """Defensive: one export is not enough to promise it is always a
        string, and losing the link silently is the bad outcome."""
        raw = json.dumps({'config': [
            {'type': 'services', 'parent': {'type': 'vsites', 'name': 'x'},
             'payload': {'name': 'a'}}]}).encode()
        parent = result_parent(parse_export(raw))
        assert parent and 'vsites' in parent


def result_parent(result):
    return result['structural']['services'][0]['parent']
