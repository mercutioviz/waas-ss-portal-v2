"""Tests for PoC mode — the geo-only enforcement toggle.

PoC mode drops every *blocking* violation-response policy to "Allow and Log"
except the GeoIP one, so a proof-of-concept can show geo blocking enforcing
while nothing else does. See docs/superpowers/specs/2026-12-18-poc-mode-design.md.

These cover app/poc_mode.py, which is pure: no Flask, no app context.
"""

from app.poc_mode import (
    classify_policies,
    geoip_status,
    is_blocking,
    is_geoip_policy,
    normalize_policies,
)


class TestNormalizePolicies:
    def test_accepts_bare_list(self):
        assert normalize_policies([{'name': 'a'}]) == [{'name': 'a'}]

    def test_unwraps_policies_key(self):
        assert normalize_policies({'policies': [{'name': 'a'}]}) == [{'name': 'a'}]

    def test_handles_none_and_junk(self):
        assert normalize_policies(None) == []
        assert normalize_policies('nope') == []
        assert normalize_policies({'policies': None}) == []

    def test_drops_non_dict_entries(self):
        assert normalize_policies(['nope', {'name': 'a'}]) == [{'name': 'a'}]


class TestIsGeoipPolicy:
    def test_matched_by_exact_name(self):
        assert is_geoip_policy({'name': 'GeoIP Policy Matched(342)'}) is True

    def test_matched_by_id_suffix(self):
        assert is_geoip_policy({'name': 'Geo Policy(342)'}) is True

    def test_rejects_other_policies(self):
        assert is_geoip_policy({'name': 'SQL Injection in Parameter(101)'}) is False

    def test_rejects_policy_without_a_name(self):
        assert is_geoip_policy({}) is False


class TestIsBlocking:
    def test_protect_actions_block(self):
        assert is_blocking({'action': 'Protect and Log'}) is True
        assert is_blocking({'action': 'Protect with no Log'}) is True

    def test_allow_and_none_do_not_block(self):
        assert is_blocking({'action': 'Allow and Log'}) is False
        assert is_blocking({'action': 'None'}) is False

    def test_missing_action_does_not_block(self):
        assert is_blocking({}) is False


class TestClassifyPolicies:
    def test_splits_and_never_includes_geoip(self):
        policies = [
            {'name': 'SQL Injection(101)', 'action': 'Protect and Log'},
            {'name': 'XSS(102)', 'action': 'Protect with no Log'},
            {'name': 'GeoIP Policy Matched(342)', 'action': 'Protect and Log'},
            {'name': 'Quiet(103)', 'action': 'Allow and Log'},
        ]
        result = classify_policies(policies)
        assert [p['name'] for p in result['to_change']] == ['SQL Injection(101)', 'XSS(102)']
        assert result['geoip']['name'] == 'GeoIP Policy Matched(342)'
        assert [p['name'] for p in result['untouched']] == ['Quiet(103)']

    def test_geoip_is_absent_when_the_table_has_none(self):
        result = classify_policies([{'name': 'XSS(102)', 'action': 'Protect and Log'}])
        assert result['geoip'] is None

    def test_skips_policies_without_a_name(self):
        result = classify_policies([{'action': 'Protect and Log'}])
        assert result['to_change'] == []
        assert result['untouched'] == []

    def test_handles_an_empty_table(self):
        assert classify_policies([]) == {'geoip': None, 'to_change': [], 'untouched': []}


class TestGeoipStatus:
    GEO_ON = {'name': 'GeoIP Policy Matched(342)', 'action': 'Protect and Log'}
    GEO_OFF = {'name': 'GeoIP Policy Matched(342)', 'action': 'Allow and Log'}

    def test_enforcing(self):
        assert geoip_status([self.GEO_ON]) == 'enforcing'

    def test_not_enforcing(self):
        assert geoip_status([self.GEO_OFF]) == 'not_enforcing'

    def test_missing(self):
        assert geoip_status([{'name': 'XSS(102)', 'action': 'Protect and Log'}]) == 'missing'
