"""The customer-facing projection, and the one test that makes it trustworthy.

A projection is only worth having if something checks that what it claims to
omit is actually absent. `internal_values()` enumerates every internal string
the full report holds, and the leak test asserts none of them survive — so a
new section carrying back-end addresses fails here rather than slipping through
because nobody remembered to look.
"""
import json

import pytest

from app.migration.report import build_report
from app.migration.shareable import build_shareable, internal_values
# Reuse the route suite's fixtures rather than defining a second set that can
# drift: pytest picks these up as fixtures when imported into the namespace.
from tests.test_migration_routes import (logged_in_client, make_assessment,  # noqa: F401
                                         other_user, user)

EXPORT = {
    'Metadata': {'Firmware Version': '12.3.0.011'},
    'config': [
        {'type': 'services', 'operation': 'CREATE',
         'parent': '/restapi/v3', 'payload': {
             'name': 'WEB-P-01-443', 'ip-address': '172.30.1.6', 'port': '443',
             'type': 'HTTPS', 'certificate': 'prod_wildcard_internal',
             'group': 'ProdGroup', 'vsite': 'default', 'status': 'On'}},
        {'type': 'servers', 'operation': 'CREATE',
         'parent': '/restapi/v3/services/WEB-P-01-443',
         'payload': {'name': 'Server_WEB-P-01-443', 'ip-address': '172.30.3.5',
                     'port': '443'}},
        {'type': 'website-profile', 'operation': 'EDIT',
         'parent': '/restapi/v3/services/WEB-P-01-443',
         'payload': {'allowed-domains': ['app.example.com', '172.30.1.9',
                                         '*.example.com']}},
        {'type': 'authentication', 'operation': 'EDIT',
         'parent': '/restapi/v3/services/WEB-P-01-443',
         'payload': {'authentication-service': 'ldap'}},
        {'type': 'certificates', 'operation': 'CREATE',
         'parent': '/restapi/v3.1/certificates',
         'payload': {'name': 'prod_wildcard_internal',
                     'allow_private_key_export': 'Yes',
                     'signed_certificate': ''}},
        {'type': 'snmp', 'operation': 'CREATE', 'payload': {'enabled': 'Yes'}},
    ],
}


@pytest.fixture(scope='module')
def result():
    from app.migration.parse import parse_export
    return build_report(parse_export(json.dumps(EXPORT).encode()))


class TestNoInternalDetailEscapes:
    def test_nothing_internal_survives_the_projection(self, result):
        share = build_shareable(result)
        blob = json.dumps(share)
        leaked = sorted(v for v in internal_values(result) if v in blob)
        assert leaked == []

    def test_the_leak_check_is_actually_looking_at_something(self, result):
        """A leak test that tracks nothing passes forever."""
        tracked = internal_values(result)
        assert 'WEB-P-01-443' in tracked
        assert '172.30.3.5' in tracked
        assert 'prod_wildcard_internal' in tracked

    def test_internal_values_are_present_in_the_full_report(self, result):
        """The other half: confirm the full report really does carry them, so
        the projection is removing something rather than the report never
        having had it."""
        blob = json.dumps(result)
        for value in ('WEB-P-01-443', '172.30.3.5', 'prod_wildcard_internal'):
            assert value in blob

    def test_address_literals_do_not_ride_along_with_hostnames(self, result):
        """`allowed-domains` mixes names and addresses, so "hostnames are
        public by definition" is true only after the addresses are dropped.
        A real export put 172.30.1.9 in that list."""
        share = build_shareable(result)
        assert 'app.example.com' in share['sizing']['hostnames']
        assert '172.30.1.9' not in share['sizing']['hostnames']

    def test_omitting_hostnames_removes_them_everywhere(self, result):
        share = build_shareable(result, include_hostnames=False)
        blob = json.dumps(share)
        assert share['sizing']['hostnames'] == []
        assert 'app.example.com' not in blob


class TestFindingsSurvive:
    def test_the_blocker_count_and_its_findings_are_kept(self, result):
        share = build_shareable(result)
        assert share['headline']['blockers'] >= 1
        labels = [f['label'] for s in share['sections'] for f in s['findings']]
        assert any('Authentication' in label for label in labels)

    def test_reachability_survives_as_counts(self, result):
        share = build_shareable(result)
        assert share['reachability']['blocking'] is True
        assert share['reachability']['unreachable_count'] == 1
        assert share['reachability']['distinct_unreachable_count'] == 1

    def test_the_sizing_range_survives(self, result):
        share = build_shareable(result)
        assert share['sizing']['floor'] == 1
        assert share['sizing']['ceiling'] == 1

    def test_certificate_facts_survive_as_counts(self, result):
        share = build_shareable(result)
        assert share['certificates']['count'] == 1
        assert 'certificates' in share

    def test_limitations_are_kept_not_trimmed(self, result):
        """Removing the caveats from the forwardable copy would be the one
        edit here that is dishonest rather than tidy."""
        full = result.get('limitations') or []
        share = build_shareable(result)
        assert share['limitations'] == list(full)


class TestEdges:
    def test_an_empty_result_projects_to_nothing(self):
        assert build_shareable(None) is None
        assert build_shareable({}) is None


class TestShareableRoute:
    def test_renders_without_internal_detail(self, logged_in_client, db, user):
        from app.migration.parse import parse_export
        from app.models import MigrationAssessment

        inventory = parse_export(json.dumps(EXPORT).encode())
        assessment = MigrationAssessment(
            user_id=user.id, source_filename='x.json', source_bytes=1)
        assessment.inventory = inventory
        assessment.result = build_report(inventory)
        db.session.add(assessment)
        db.session.commit()

        resp = logged_in_client.get(f'/migration/{assessment.id}/share')
        assert resp.status_code == 200
        body = resp.data.decode()
        assert 'WEB-P-01-443' not in body
        assert '172.30.3.5' not in body
        assert 'prod_wildcard_internal' not in body
        # The findings still made it.
        assert 'Authentication' in body
        assert 'app.example.com' in body

    def test_hostnames_can_be_omitted(self, logged_in_client, db, user):
        from app.migration.parse import parse_export
        from app.models import MigrationAssessment

        inventory = parse_export(json.dumps(EXPORT).encode())
        assessment = MigrationAssessment(
            user_id=user.id, source_filename='x.json', source_bytes=1)
        assessment.inventory = inventory
        assessment.result = build_report(inventory)
        db.session.add(assessment)
        db.session.commit()

        resp = logged_in_client.get(
            f'/migration/{assessment.id}/share?hostnames=0')
        assert resp.status_code == 200
        assert 'app.example.com' not in resp.data.decode()

    def test_another_users_assessment_is_not_shareable(self, logged_in_client,
                                                       db, other_user):
        theirs = make_assessment(db, other_user)
        assert logged_in_client.get(
            f'/migration/{theirs.id}/share').status_code == 404

    def test_requires_login(self, client):
        """`client` only — `logged_in_client` *is* `client` with a session
        set, so asking for both in one test makes this assertion vacuous."""
        assert client.get('/migration/1/share').status_code in (302, 401)
