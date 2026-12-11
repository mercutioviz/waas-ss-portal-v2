"""Migration Assessment blueprint.

No WaaS account is involved anywhere in this feature, so there is no account
fixture here and nothing is stubbed out — the routes make no network calls at
all. What these tests guard is ownership, the upload rejection paths, and the
promise that the uploaded file never reaches disk or the database intact.
"""
import io
import json

import pytest

from app.models import MigrationAssessment, User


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
