"""Tests for PoC mode — the geo-only enforcement toggle.

PoC mode drops every *blocking* violation-response policy to "Allow and Log"
except the GeoIP one, so a proof-of-concept can show geo blocking enforcing
while nothing else does. See docs/superpowers/specs/2026-12-18-poc-mode-design.md.

These cover app/poc_mode.py, which is pure: no Flask, no app context.
"""

from app.poc_mode import (
    all_succeeded,
    failures,
    refusals,
    apply_poc_mode,
    classify_policies,
    error_summary,
    geoip_status,
    is_blocking,
    is_geoip_policy,
    normalize_policies,
    restore_policies,
)
from app.waas_client import WaasApiError, WaasClient


class StubClient:
    """Records PATCHes instead of hitting the real WaaS API."""

    def __init__(self, fail_on=None, refuse_on=None):
        self.fail_on = fail_on
        self.refuse_on = refuse_on
        self.calls = []

    def update_violation_response_policy(self, app_id, policy_name, data):
        if policy_name == self.refuse_on:
            # What WaaS actually returns for a policy whose action it will not
            # let you change, e.g. Malformed Content Length(123).
            raise WaasApiError(
                'WaaS API error: HTTP 400', status_code=400,
                response_data={'action': ['Follow up action is not editable']},
            )
        if policy_name == self.fail_on:
            raise WaasApiError(
                'WaaS API error: HTTP 400', status_code=400,
                response_data={'score': ['Must be a multiple of 20']},
            )
        self.calls.append((app_id, policy_name, data))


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


class TestApplyPocMode:
    def test_patches_only_the_action_field(self):
        stub = StubClient()
        results = apply_poc_mode(
            stub, 'app-1',
            [{'name': 'XSS(102)', 'action': 'Protect and Log', 'score': 100}],
        )
        assert stub.calls == [('app-1', 'XSS(102)', {'action': 'Allow and Log'})]
        assert results == [{'name': 'XSS(102)', 'success': True, 'refused': False, 'error': None}]

    def test_continues_past_a_failure(self):
        stub = StubClient(fail_on='XSS(102)')
        results = apply_poc_mode(stub, 'app-1', [
            {'name': 'XSS(102)', 'action': 'Protect and Log'},
            {'name': 'SQLi(101)', 'action': 'Protect and Log'},
        ])
        assert [r['success'] for r in results] == [False, True]
        assert stub.calls == [('app-1', 'SQLi(101)', {'action': 'Allow and Log'})]

    def test_empty_list_does_nothing(self):
        stub = StubClient()
        assert apply_poc_mode(stub, 'app-1', []) == []
        assert stub.calls == []


class TestRestorePolicies:
    def test_replays_the_recorded_object_without_name(self):
        stub = StubClient()
        restore_policies(stub, 'app-1', [
            {'name': 'XSS(102)', 'action': 'Protect and Log', 'deny_response': 'Send Response'},
        ])
        assert stub.calls == [
            ('app-1', 'XSS(102)', {'action': 'Protect and Log', 'deny_response': 'Send Response'}),
        ]

    def test_skips_recorded_entries_without_a_name(self):
        stub = StubClient()
        results = restore_policies(stub, 'app-1', [{'action': 'Protect and Log'}])
        assert stub.calls == []
        assert results == []


class TestResultHelpers:
    def test_all_succeeded_and_error_summary(self):
        ok = [{'name': 'a', 'success': True, 'refused': False, 'error': None}]
        bad = ok + [{'name': 'XSS(102)', 'success': False, 'refused': False, 'error': 'boom'}]
        assert all_succeeded(ok) is True
        assert all_succeeded(bad) is False
        assert error_summary(ok) is None
        assert 'XSS(102)' in error_summary(bad)

    def test_all_succeeded_is_false_for_an_empty_run(self):
        assert all_succeeded([]) is False


class TestPolicyNameEncoding:
    def test_name_is_percent_encoded_in_the_url(self, app, monkeypatch):
        seen = {}
        client = WaasClient(api_key='k')
        monkeypatch.setattr(
            client, '_make_request',
            lambda method, endpoint, **kw: seen.update(method=method, endpoint=endpoint),
        )
        client.update_violation_response_policy(
            'app-1', 'GeoIP Policy Matched(342)', {'action': 'None'},
        )
        assert seen['method'] == 'PATCH'
        assert 'GeoIP%20Policy%20Matched%28342%29' in seen['endpoint']

    def test_a_slash_in_a_name_cannot_escape_the_path_segment(self, app, monkeypatch):
        seen = {}
        client = WaasClient(api_key='k')
        monkeypatch.setattr(
            client, '_make_request',
            lambda method, endpoint, **kw: seen.update(endpoint=endpoint),
        )
        client.update_violation_response_policy('app-1', 'a/b', {})
        assert 'a%2Fb' in seen['endpoint']


class TestRefusedPolicies:
    """WaaS refuses to make some policies non-blocking — protocol violations
    like Malformed Content Length(123). That is an expected outcome, not a
    failure: the POC is fine, and the policy never changed so there is nothing
    to restore either."""

    def test_a_refusal_is_not_a_failure(self):
        stub = StubClient(refuse_on='Malformed Content Length(123)')
        results = apply_poc_mode(stub, 'app-1', [
            {'name': 'Malformed Content Length(123)', 'action': 'Protect and Log'},
            {'name': 'XSS(102)', 'action': 'Protect and Log'},
        ])
        assert [r['refused'] for r in results] == [True, False]
        assert [r['success'] for r in results] == [False, True]
        assert failures(results) == []
        assert [r['name'] for r in refusals(results)] == ['Malformed Content Length(123)']
        assert error_summary(results) is None

    def test_a_genuine_error_is_still_a_failure(self):
        stub = StubClient(fail_on='XSS(102)')
        results = apply_poc_mode(stub, 'app-1', [{'name': 'XSS(102)', 'action': 'Protect and Log'}])
        assert results[0]['refused'] is False
        assert len(failures(results)) == 1

    def test_error_detail_comes_from_the_api_response_body(self):
        stub = StubClient(fail_on='XSS(102)')
        results = apply_poc_mode(stub, 'app-1', [{'name': 'XSS(102)', 'action': 'Protect and Log'}])
        # The generic "HTTP 400" is useless; the API said why.
        assert 'Must be a multiple of 20' in results[0]['error']
        assert 'Must be a multiple of 20' in error_summary(results)

    def test_restore_tolerates_a_refused_policy(self):
        """The bug this exists for: a refused policy is recorded in the
        snapshot, so restore PATCHes it too and gets the same refusal. If that
        counted as a failure, PoC mode could never be turned off."""
        stub = StubClient(refuse_on='Malformed Content Length(123)')
        results = restore_policies(stub, 'app-1', [
            {'name': 'Malformed Content Length(123)', 'action': 'Protect and Log'},
            {'name': 'XSS(102)', 'action': 'Protect and Log'},
        ])
        assert failures(results) == []
        assert len(refusals(results)) == 1


class TestMapper:
    def test_a_custom_mapper_is_used_and_order_is_preserved(self):
        stub = StubClient()
        seen = {}

        def mapper(fn, items):
            items = list(items)
            seen['count'] = len(items)
            return [fn(i) for i in reversed(items)][::-1]

        results = apply_poc_mode(stub, 'app-1', [
            {'name': 'A(1)', 'action': 'Protect and Log'},
            {'name': 'B(2)', 'action': 'Protect and Log'},
        ], mapper=mapper)
        assert seen['count'] == 2
        assert [r['name'] for r in results] == ['A(1)', 'B(2)']
