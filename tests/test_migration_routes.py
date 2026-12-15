"""Migration Assessment blueprint.

No WaaS account is involved anywhere in this feature, so there is no account
fixture here and nothing is stubbed out — the routes make no network calls at
all. What these tests guard is ownership, the upload rejection paths, and the
promise that the uploaded file never reaches disk or the database intact.
"""
import io
import json

import pytest

from app.models import AuditLog, MigrationAssessment, User


@pytest.fixture
def user(app, db):
    u = User(username='mig-tester', email='mt@example.com', role='user', is_active=True)
    u.set_password('x')
    db.session.add(u)
    db.session.commit()
    return u


@pytest.fixture
def other_user(app, db):
    u = User(username='mig-stranger', email='ms@example.com', role='user', is_active=True)
    u.set_password('x')
    db.session.add(u)
    db.session.commit()
    return u


@pytest.fixture
def logged_in_client(client, user):
    with client.session_transaction() as sess:
        sess['_user_id'] = str(user.id)
        sess['_fresh'] = True
    return client


EXPORT = {
    'version': '12.1.0.014',
    'config': [
        {'type': 'services', 'operation': 'CREATE', 'payload': {
            'name': 'web-prod', 'ip_address': '10.0.0.10', 'port': 443,
            'servers': [{'name': 'app1', 'ip': '10.1.0.1'}]}},
        {'type': 'certificates', 'operation': 'CREATE', 'payload': {
            'name': 'wildcard', 'passphrase': {'encrypted': 'true', 'value': 'c:SEKRIT'}}},
    ],
}


def upload_bytes(raw, filename='config.json', label=''):
    return {'config_file': (io.BytesIO(raw), filename), 'label': label}


def make_assessment(db, user, inventory=None, **kwargs):
    a = MigrationAssessment(user_id=user.id, source_bytes=10, **kwargs)
    a.inventory = inventory if inventory is not None else {
        'envelope': {'kind': 'typed_list', 'recognised': True,
                     'top_level_keys': ['config'], 'detail': 'ok',
                     'entry_count': 1, 'untyped_entries': 0,
                     'unreadable_entries': 0, 'other_top_level_keys': [],
                     'other_top_level_sections': {}},
        'appliance_version': None, 'operations': [], 'type_count': 1,
        'object_count': 1, 'adaptive_count': 0, 'configured_count': 1,
        'types': [{'type': 'services', 'count': 1, 'adaptive': 0,
                   'configured': 1, 'name_count': 0, 'names': [],
                   'names_truncated': 0, 'field_count': 1,
                   'fields': [{'name': 'name', 'present': 1, 'always': True,
                               'kinds': ['string'], 'example': 'web'}],
                   'nested': [], 'sample': {'name': 'web'}}],
        'secrets': {'total_redacted': 0, 'encrypted_wrappers': 0, 'redacted_keys': []},
    }
    db.session.add(a)
    db.session.commit()
    return a


class TestAuth:
    @pytest.mark.parametrize('path', ['/migration/', '/migration/1/report',
                                      '/migration/1/inventory.json'])
    def test_requires_login(self, client, path):
        resp = client.get(path)
        assert resp.status_code in (301, 302)
        assert '/auth/login' in resp.headers['Location']

    def test_index_renders_for_a_logged_in_user(self, logged_in_client):
        resp = logged_in_client.get('/migration/')
        assert resp.status_code == 200
        assert b'Migration Assessment' in resp.data


class TestOwnership:
    def test_cannot_read_another_users_assessment(self, client, db, other_user, user):
        theirs = make_assessment(db, other_user)
        with client.session_transaction() as sess:
            sess['_user_id'] = str(user.id)
            sess['_fresh'] = True
        assert client.get(f'/migration/{theirs.id}/report').status_code == 404
        assert client.get(f'/migration/{theirs.id}/inventory.json').status_code == 404

    def test_cannot_delete_another_users_assessment(self, client, db, other_user, user):
        theirs = make_assessment(db, other_user)
        with client.session_transaction() as sess:
            sess['_user_id'] = str(user.id)
            sess['_fresh'] = True
        resp = client.post(f'/migration/{theirs.id}/delete')
        assert resp.status_code == 404
        assert db.session.get(MigrationAssessment, theirs.id) is not None

    def test_history_shows_only_your_own(self, logged_in_client, db, user, other_user):
        make_assessment(db, user, label='Mine')
        make_assessment(db, other_user, label='Theirs')
        resp = logged_in_client.get('/migration/')
        assert b'Mine' in resp.data
        assert b'Theirs' not in resp.data


class TestUpload:
    def test_accepts_a_documented_export(self, logged_in_client, db):
        raw = json.dumps(EXPORT).encode()
        resp = logged_in_client.post(
            '/migration/upload', data=upload_bytes(raw, label='Acme'),
            content_type='multipart/form-data', follow_redirects=False)
        assert resp.status_code == 302

        a = MigrationAssessment.query.one()
        assert a.label == 'Acme'
        assert a.source_bytes == len(raw)
        assert a.appliance_version == '12.1.0.014'
        assert a.inventory['object_count'] == 2

    def test_records_a_sha256_of_the_file(self, logged_in_client):
        import hashlib
        raw = json.dumps(EXPORT).encode()
        logged_in_client.post('/migration/upload', data=upload_bytes(raw),
                              content_type='multipart/form-data')
        a = MigrationAssessment.query.one()
        assert a.source_sha256 == hashlib.sha256(raw).hexdigest()

    def test_secrets_never_reach_the_database(self, logged_in_client):
        raw = json.dumps(EXPORT).encode()
        logged_in_client.post('/migration/upload', data=upload_bytes(raw),
                              content_type='multipart/form-data')
        a = MigrationAssessment.query.one()
        assert 'SEKRIT' not in (a.inventory_data or '')

    def test_raw_file_is_not_stored(self, logged_in_client):
        """Only the inventory is persisted — there is no column holding the
        upload, and the inventory is not simply the file."""
        raw = json.dumps(EXPORT).encode()
        logged_in_client.post('/migration/upload', data=upload_bytes(raw),
                              content_type='multipart/form-data')
        a = MigrationAssessment.query.one()
        assert not hasattr(a, 'source_data')
        # The ip_address of a backend appears in the inventory (it is part of
        # the finding); the point is that the file itself is not round-tripped.
        assert a.inventory_data != raw.decode()

    def test_upload_folder_stays_empty(self, logged_in_client, app, tmp_path):
        import os
        raw = json.dumps(EXPORT).encode()
        logged_in_client.post('/migration/upload', data=upload_bytes(raw),
                              content_type='multipart/form-data')
        upload_dir = app.config.get('UPLOAD_FOLDER')
        if upload_dir and os.path.isdir(upload_dir):
            assert os.listdir(upload_dir) == []

    def test_rejects_non_json_extension(self, logged_in_client):
        resp = logged_in_client.post(
            '/migration/upload', data=upload_bytes(b'{}', filename='backup.bak'),
            content_type='multipart/form-data', follow_redirects=True)
        assert b'checksummed' in resp.data
        assert MigrationAssessment.query.count() == 0

    def test_rejects_unparseable_json_with_a_readable_message(self, logged_in_client):
        resp = logged_in_client.post(
            '/migration/upload', data=upload_bytes(b'not json at all'),
            content_type='multipart/form-data', follow_redirects=True)
        assert b'Export WAF Configuration File' in resp.data
        assert MigrationAssessment.query.count() == 0

    def test_rejects_empty_file(self, logged_in_client):
        resp = logged_in_client.post(
            '/migration/upload', data=upload_bytes(b''),
            content_type='multipart/form-data', follow_redirects=True)
        assert MigrationAssessment.query.count() == 0

    def test_requires_a_file(self, logged_in_client):
        resp = logged_in_client.post(
            '/migration/upload', data={'label': 'nothing'},
            content_type='multipart/form-data', follow_redirects=True)
        assert MigrationAssessment.query.count() == 0

    def test_unrecognised_shape_is_accepted_and_flagged(self, logged_in_client):
        raw = json.dumps({'objects': [{'type': 'svc', 'payload': {'name': 'a'}}]}).encode()
        logged_in_client.post('/migration/upload', data=upload_bytes(raw),
                              content_type='multipart/form-data')
        a = MigrationAssessment.query.one()
        assert a.inventory['envelope']['recognised'] is False


class TestUploadSizeLimit:
    """`/migration/` raises its own body ceiling, per request.

    An appliance export runs to tens of megabytes; `MAX_CONTENT_LENGTH` is
    16MB and suits certificate uploads. These tests pin the two apart, using
    small numbers so they stay fast.
    """

    def test_accepts_a_body_over_the_global_limit(self, logged_in_client, app):
        app.config['MAX_CONTENT_LENGTH'] = 1024
        app.config['MIGRATION_MAX_UPLOAD_BYTES'] = 10 * 1024 * 1024

        # Comfortably over MAX_CONTENT_LENGTH, well under the migration limit.
        padded = dict(EXPORT)
        padded['config'] = EXPORT['config'] + [
            {'type': 'padding', 'operation': 'CREATE',
             'payload': {'blob': 'x' * 40000}}]
        raw = json.dumps(padded).encode()
        assert len(raw) > 1024

        resp = logged_in_client.post('/migration/upload', data=upload_bytes(raw),
                                     content_type='multipart/form-data')
        assert resp.status_code == 302
        assert MigrationAssessment.query.count() == 1

    def test_rejects_a_body_over_the_migration_limit(self, logged_in_client, app):
        app.config['MIGRATION_MAX_UPLOAD_BYTES'] = 1024
        raw = json.dumps({'config': [{'type': 'big', 'payload': {'b': 'x' * 40000}}]}).encode()

        resp = logged_in_client.post('/migration/upload', data=upload_bytes(raw),
                                     content_type='multipart/form-data')
        assert resp.status_code == 413
        assert MigrationAssessment.query.count() == 0

    def test_413_page_names_the_limit_that_applied(self, logged_in_client, app):
        app.config['MAX_CONTENT_LENGTH'] = 16 * 1024 * 1024
        app.config['MIGRATION_MAX_UPLOAD_BYTES'] = 2 * 1024 * 1024
        raw = b'x' * (3 * 1024 * 1024)

        resp = logged_in_client.post('/migration/upload', data=upload_bytes(raw),
                                     content_type='multipart/form-data')
        assert resp.status_code == 413
        # The migration ceiling (2MB), not MAX_CONTENT_LENGTH (16MB).
        assert b'2 MB' in resp.data
        assert b'MIGRATION_MAX_UPLOAD_BYTES' in resp.data

    def test_hook_does_not_leak_to_other_blueprints(self, client, app):
        """The raise is per-request, so an unrelated endpoint keeps the
        global ceiling.

        Uses an anonymous client on purpose: a logged-in one is redirected
        away from /auth/login before the form is ever parsed, so the limit
        never gets a chance to fire and the test passes for the wrong reason.
        """
        app.config['MAX_CONTENT_LENGTH'] = 1024
        app.config['MIGRATION_MAX_UPLOAD_BYTES'] = 10 * 1024 * 1024
        client.get('/migration/')  # run the blueprint hook at least once

        resp = client.post('/auth/login',
                           data={'username': 'x' * 5000, 'password': 'y'})
        assert resp.status_code == 413


class TestReport:
    def test_renders_the_inventory(self, logged_in_client, db, user):
        a = make_assessment(db, user, label='Acme WAF')
        resp = logged_in_client.get(f'/migration/{a.id}/report')
        assert resp.status_code == 200
        assert b'Acme WAF' in resp.data
        assert b'services' in resp.data

    def test_warns_when_the_envelope_was_unfamiliar(self, logged_in_client, db, user):
        a = make_assessment(db, user)
        inv = a.inventory
        inv['envelope']['recognised'] = False
        inv['envelope']['detail'] = 'Something unexpected'
        a.inventory = inv
        db.session.commit()
        resp = logged_in_client.get(f'/migration/{a.id}/report')
        assert b'Unfamiliar file shape' in resp.data

    def test_inventory_json_round_trips(self, logged_in_client, db, user):
        a = make_assessment(db, user)
        resp = logged_in_client.get(f'/migration/{a.id}/inventory.json')
        assert resp.status_code == 200
        body = resp.get_json()
        assert body['inventory']['object_count'] == 1
        assert body['assessment']['id'] == a.id

    def test_missing_assessment_is_404(self, logged_in_client):
        assert logged_in_client.get('/migration/9999/report').status_code == 404


class TestAssessmentRendering:
    """End-to-end: upload an export shaped like the real one and read the
    rendered page. Templates are not type-checked, so this is the only thing
    that catches a field the report builds but the page names wrongly."""

    EXPORT_WITH_BLOCKER = {
        'Metadata': {'firmware_version': '12.3.0.011'},
        'config': [
            {'type': 'services', 'operation': 'CREATE', 'payload': {
                'name': 'web-443', 'ip-address': '10.0.0.1', 'port': '443',
                'type': 'HTTPS', 'certificate': 'wildcard', 'status': 'On'}},
            {'type': 'services', 'operation': 'CREATE', 'payload': {
                'name': 'web-80', 'ip-address': '10.0.0.1', 'port': '80',
                'type': 'HTTP', 'status': 'On'}},
            {'type': 'website-profile', 'operation': 'EDIT', 'payload': {
                'allowed-domains': ['app.example.com', '*.example.com']}},
            {'type': 'authentication', 'operation': 'EDIT', 'payload': {
                'authentication-service': 'internal',
                'password-expired-url': '/expired'}},
            {'type': 'snmp', 'operation': 'CREATE', 'payload': {'enabled': 'Yes'}},
            {'type': 'parameter-profiles', 'operation': 'CREATE', 'payload': {
                'name': 'adaptive_parameter_abc123'}},
            {'type': 'action-policies/sql-injection', 'operation': 'EDIT',
             'payload': {'action': 'Deny'}},
        ],
    }

    def _upload(self, client):
        raw = json.dumps(self.EXPORT_WITH_BLOCKER).encode()
        client.post('/migration/upload', data=upload_bytes(raw),
                    content_type='multipart/form-data')
        return MigrationAssessment.query.one()

    def test_report_names_the_authentication_blocker(self, logged_in_client):
        a = self._upload(logged_in_client)
        resp = logged_in_client.get(f'/migration/{a.id}/report')
        assert resp.status_code == 200
        body = resp.data.decode()
        assert 'Authentication' in body
        assert 'No WaaS equivalent' in body or 'Blockers' in body
        assert a.result['headline']['blockers'] >= 1

    def test_a_switched_off_feature_renders_as_checked_not_as_a_blocker(
            self, logged_in_client):
        """The page has to show the negative result, or it reads as unexamined."""
        export = json.loads(json.dumps(self.EXPORT_WITH_BLOCKER))
        export['config'].append(
            {'type': 'ftp-security', 'operation': 'EDIT',
             'payload': {'attack-prevention-status': 'No'}})
        logged_in_client.post(
            '/migration/upload',
            data=upload_bytes(json.dumps(export).encode()),
            content_type='multipart/form-data')
        a = MigrationAssessment.query.one()
        body = logged_in_client.get(f'/migration/{a.id}/report').data.decode()

        assert 'Present but switched off' in body
        assert 'attack-prevention-status' in body
        assert 'FTP service security' not in [
            f['label'] for s in a.result['sections']
            if s['key'] == 'blockers' for f in s['findings']]

    def test_report_separates_uses_from_objects(self, logged_in_client):
        """A gap on 1 of 80 services is not a gap on 80 services."""
        export = json.loads(json.dumps(self.EXPORT_WITH_BLOCKER))
        export['config'] += [
            {'type': 'ftp-security', 'operation': 'EDIT',
             'payload': {'attack-prevention-status': v}}
            for v in ('Yes', 'No', 'No')]
        logged_in_client.post(
            '/migration/upload',
            data=upload_bytes(json.dumps(export).encode()),
            content_type='multipart/form-data')
        a = MigrationAssessment.query.one()
        body = logged_in_client.get(f'/migration/{a.id}/report').data.decode()

        finding = next(f for s in a.result['sections']
                       if s['key'] == 'blockers' for f in s['findings']
                       if f['type'] == 'ftp-security')
        assert (finding['count'], finding['total_count']) == (1, 3)
        assert 'of 3 objects' in body

    def test_report_shows_the_application_range(self, logged_in_client):
        a = self._upload(logged_in_client)
        resp = logged_in_client.get(f'/migration/{a.id}/report')
        # Two services on one VIP collapse to one application.
        assert a.result['sizing']['floor'] == 1
        assert a.result['sizing']['ceiling'] == 2
        assert b'applications' in resp.data

    def test_report_does_not_report_snmp_as_a_loss(self, logged_in_client):
        a = self._upload(logged_in_client)
        assert 'snmp' in [q['type'] for q in a.result['not_applicable']]
        for section in a.result['sections']:
            assert 'snmp' not in [f['type'] for f in section['findings']]

    def test_adaptive_objects_are_netted_out(self, logged_in_client):
        a = self._upload(logged_in_client)
        assert a.result['learned']
        assert a.inventory['adaptive_count'] == 1

    def test_private_key_field_survives_scrubbing(self, logged_in_client):
        """Regression: the first scrubber ate allow_private_key_export."""
        export = json.loads(json.dumps(self.EXPORT_WITH_BLOCKER))
        export['config'].append({
            'type': 'certificates', 'operation': 'CREATE', 'payload': {
                'name': 'wildcard', 'allow_private_key_export': 'No',
                'signed_certificate': ''}})
        logged_in_client.post('/migration/upload',
                              data=upload_bytes(json.dumps(export).encode()),
                              content_type='multipart/form-data')
        a = MigrationAssessment.query.one()
        assert a.result['tls']['no_private_key'] == ['wildcard']

    def test_rerun_replays_against_the_stored_inventory(self, logged_in_client, db):
        """Why inventory_data and result_data are separate columns: an
        improved capability table reaches exports already on file."""
        a = self._upload(logged_in_client)
        a.result = {'headline': {'blockers': 999}, 'sections': []}
        db.session.commit()

        resp = logged_in_client.post(f'/migration/{a.id}/rebuild',
                                     follow_redirects=True)
        assert resp.status_code == 200
        refreshed = db.session.get(MigrationAssessment, a.id)
        assert refreshed.result['headline']['blockers'] != 999
        assert refreshed.inventory is not None

    def test_rerun_requires_post_and_ownership(self, logged_in_client, db,
                                               other_user):
        a = self._upload(logged_in_client)
        assert logged_in_client.get(f'/migration/{a.id}/rebuild').status_code == 405
        theirs = make_assessment(db, other_user)
        assert logged_in_client.post(
            f'/migration/{theirs.id}/rebuild').status_code == 404

    def test_private_origins_surface_in_the_rendered_report(self, logged_in_client):
        export = json.loads(json.dumps(self.EXPORT_WITH_BLOCKER))
        export['config'].append({
            'type': 'servers', 'operation': 'CREATE', 'payload': {
                'name': 'origin-1', 'ip-address': '172.30.3.7', 'port': '443'}})
        logged_in_client.post('/migration/upload',
                              data=upload_bytes(json.dumps(export).encode()),
                              content_type='multipart/form-data')
        a = MigrationAssessment.query.one()
        assert a.result['reachability']['blocking'] is True
        resp = logged_in_client.get(f'/migration/{a.id}/report')
        assert b'Origin reachability' in resp.data
        assert b'172.30.3.7' in resp.data

    def test_report_is_rebuilt_when_absent(self, logged_in_client, db):
        """The assessment is a pure function of the inventory, so an improved
        capability table reaches assessments already on file."""
        a = self._upload(logged_in_client)
        a.result_data = None
        db.session.commit()
        resp = logged_in_client.get(f'/migration/{a.id}/report')
        assert resp.status_code == 200
        assert db.session.get(MigrationAssessment, a.id).result is not None


class TestDelete:
    def test_removes_the_row(self, logged_in_client, db, user):
        a = make_assessment(db, user)
        resp = logged_in_client.post(f'/migration/{a.id}/delete',
                                     follow_redirects=True)
        assert resp.status_code == 200
        assert MigrationAssessment.query.count() == 0

    def test_requires_post(self, logged_in_client, db, user):
        a = make_assessment(db, user)
        assert logged_in_client.get(f'/migration/{a.id}/delete').status_code == 405


class TestNavigation:
    def test_listed_in_the_navbar(self, logged_in_client):
        resp = logged_in_client.get('/migration/')
        assert b'/migration/' in resp.data
        assert b'Migration Assessment' in resp.data


class TestLiveProbe:
    """The only route here that touches the network."""

    def _assessment(self, client):
        client.post('/migration/upload',
                    data=upload_bytes(json.dumps(
                        TestAssessmentRendering.EXPORT_WITH_BLOCKER).encode()),
                    content_type='multipart/form-data')
        return MigrationAssessment.query.one()

    def test_uploading_never_probes(self, logged_in_client, monkeypatch):
        """The property the whole feature rests on: an assessment can be run
        on a customer's config without contacting anybody. If this ever fails,
        the feature has become a scanner."""
        import socket

        def forbidden(*a, **k):
            raise AssertionError('upload made a network call')

        monkeypatch.setattr(socket, 'getaddrinfo', forbidden)
        monkeypatch.setattr(socket, 'create_connection', forbidden)
        a = self._assessment(logged_in_client)
        assert a.result is not None
        assert a.liveness is None
        assert a.liveness_at is None

    def test_probe_requires_post(self, logged_in_client):
        a = self._assessment(logged_in_client)
        assert logged_in_client.get(f'/migration/{a.id}/probe').status_code == 405

    def test_probe_respects_ownership(self, logged_in_client, db, other_user):
        theirs = make_assessment(db, other_user)
        assert logged_in_client.post(
            f'/migration/{theirs.id}/probe').status_code == 404

    def test_probe_stores_a_result_and_audits_it(self, logged_in_client, db,
                                                 monkeypatch):
        from app.routes import migration as route_module

        captured = {}

        def fake_build(sizing, tls_result, user_agent=None, **kw):
            captured['user_agent'] = user_agent
            return {'checked': [{'hostname': 'app.example.com',
                                 'status': 'live', 'addresses': ['93.184.216.34'],
                                 'issuer_cn': 'Public CA'}],
                    'notes': ['ok'], 'skipped': [], 'truncated': False,
                    'live': ['app.example.com'], 'dead': [],
                    'private_only': [], 'tls_failed': [],
                    'foreign_issuers': [], 'total_names': 1,
                    'user_agent': user_agent or '', 'ran_at': ''}

        monkeypatch.setattr(route_module, 'build_liveness', fake_build)
        a = self._assessment(logged_in_client)
        resp = logged_in_client.post(f'/migration/{a.id}/probe',
                                     follow_redirects=True)
        assert resp.status_code == 200

        refreshed = db.session.get(MigrationAssessment, a.id)
        assert refreshed.liveness['live'] == ['app.example.com']
        assert refreshed.liveness_at is not None
        # Resolved in the request, where the app context is real.
        assert captured['user_agent'] == 'WaaS Support Portal Agent'

        # The audit entry names the hosts contacted: if a customer ever asks
        # why their DNS saw this portal, that answer has to exist.
        logged = AuditLog.query.filter_by(action='migration_probe').one()
        assert 'app.example.com' in (logged.details or '')
        assert logged.resource_id == a.id
        assert logged.resource_type == 'migration_assessment'

    def test_a_failed_probe_leaves_the_assessment_intact(self, logged_in_client,
                                                         db, monkeypatch):
        from app.routes import migration as route_module

        def boom(*a, **k):
            raise OSError('resolver exploded')

        monkeypatch.setattr(route_module, 'build_liveness', boom)
        a = self._assessment(logged_in_client)
        resp = logged_in_client.post(f'/migration/{a.id}/probe',
                                     follow_redirects=True)
        assert resp.status_code == 200
        refreshed = db.session.get(MigrationAssessment, a.id)
        assert refreshed.liveness is None
        assert refreshed.result is not None

    def test_rebuild_does_not_discard_a_probe_result(self, logged_in_client, db,
                                                     monkeypatch):
        """Why liveness lives in its own column: a probe is not derivable
        from the inventory, so a re-run must neither drop it nor silently
        reissue network calls."""
        from app.routes import migration as route_module
        monkeypatch.setattr(route_module, 'build_liveness',
                            lambda *a, **k: {'checked': [], 'notes': [],
                                             'skipped': [], 'truncated': False,
                                             'live': [], 'dead': [],
                                             'private_only': [], 'tls_failed': [],
                                             'foreign_issuers': [],
                                             'total_names': 0, 'user_agent': '',
                                             'ran_at': 'marker'})
        a = self._assessment(logged_in_client)
        logged_in_client.post(f'/migration/{a.id}/probe')

        logged_in_client.post(f'/migration/{a.id}/rebuild')
        refreshed = db.session.get(MigrationAssessment, a.id)
        assert refreshed.liveness['ran_at'] == 'marker'
