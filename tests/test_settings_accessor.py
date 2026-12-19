"""Tests for the `encrypted` value type on SystemSettings and the accessor."""
from datetime import timedelta

import pytest

from app import create_app, settings
from app.models import SystemSettings, User, REDACTED
from app.settings_registry import REGISTRY
from app.waas_client import WaasClient
from tests.test_settings_registry import CONFIG_KEYS_NEEDING_TIMEDELTA


def test_encrypted_setting_round_trips(app, db):
    with app.app_context():
        SystemSettings.set_setting('mail_password', 's3cret', value_type='encrypted')
        assert SystemSettings.get_setting('mail_password') == 's3cret'


def test_encrypted_value_is_not_stored_in_plaintext(app, db):
    with app.app_context():
        SystemSettings.set_setting('mail_password', 's3cret', value_type='encrypted')
        row = SystemSettings.query.filter_by(key='mail_password').first()
        assert 's3cret' not in row.value


def test_get_all_settings_redacts_encrypted(app, db):
    with app.app_context():
        SystemSettings.set_setting('mail_password', 's3cret', value_type='encrypted')
        assert SystemSettings.get_all_settings()['mail_password'] == REDACTED


def test_undecryptable_value_returns_default(app, db):
    # Review Focus 1: SECRET_KEY rotated out from under a stored secret.
    with app.app_context():
        SystemSettings.set_setting('mail_password', 's3cret', value_type='encrypted')
        app.config['SECRET_KEY'] = 'a-different-key'
        assert SystemSettings.get_setting('mail_password', default='fallback') == 'fallback'


def test_get_returns_default_when_unset(app):
    with app.app_context():
        assert settings.get('session_lifetime_minutes') == 480


def test_set_then_get_returns_new_value(app, db):
    with app.app_context():
        settings.set('session_lifetime_minutes', 120)
        assert settings.get('session_lifetime_minutes') == 120


def test_set_stores_the_registered_value_type(app, db):
    with app.app_context():
        settings.set('mail_use_tls', False)
        settings.set('mail_password', 'hunter2')
        assert settings.get('mail_use_tls') is False
        assert SystemSettings.query.filter_by(key='mail_use_tls').first().value_type == 'bool'
        assert 'hunter2' not in SystemSettings.query.filter_by(key='mail_password').first().value


def test_set_records_the_user_who_changed_it(app, db):
    # The passthrough the audit trail depends on: without it every change
    # would be attributed to nobody.
    with app.app_context():
        admin = User(username='settings-admin', email='settings-admin@example.com',
                     role='admin', is_active=True)
        admin.set_password('x')
        db.session.add(admin)
        db.session.commit()

        settings.set('lockout_threshold', 7, user_id=admin.id)

        row = SystemSettings.query.filter_by(key='lockout_threshold').first()
        assert row.updated_by == admin.id
        assert settings.get('lockout_threshold') == 7


def test_get_rejects_an_unregistered_key(app):
    with app.app_context():
        with pytest.raises(KeyError):
            settings.get('not_a_setting')


def test_set_rejects_an_unregistered_key(app, db):
    with app.app_context():
        with pytest.raises(KeyError):
            settings.set('not_a_setting', 1)
        assert SystemSettings.query.filter_by(key='not_a_setting').first() is None


def test_out_of_bounds_stored_value_falls_back_to_default(app, db):
    # Review Focus 2: hand-edited DB, or a bound tightened in a later release.
    with app.app_context():
        SystemSettings.set_setting('session_lifetime_minutes', 999999, value_type='int')
        settings.clear_cache(app)
        assert settings.get('session_lifetime_minutes') == 480


def test_non_numeric_stored_value_falls_back_to_default(app, db):
    with app.app_context():
        SystemSettings.set_setting('waas_api_timeout', 'abc', value_type='string')
        settings.clear_cache(app)
        assert settings.get('waas_api_timeout') == 30


def test_undecryptable_stored_value_falls_back_to_default(app, db):
    # Review Focus 1, through the accessor: the sync hook runs on every
    # request, so a rotated SECRET_KEY must not raise there.
    with app.app_context():
        settings.set('mail_password', 's3cret')
        app.config['SECRET_KEY'] = 'a-different-key'
        settings.clear_cache(app)
        assert settings.get('mail_password') == REGISTRY['mail_password'].default


def test_orphan_row_is_ignored(app, db):
    # Review Focus 4: a key removed from the registry in a later release.
    with app.app_context():
        SystemSettings.set_setting('retired_setting', 'x', value_type='string')
        assert 'retired_setting' not in settings.all_effective()


def test_all_effective_covers_every_registered_key(app, db):
    with app.app_context():
        settings.set('traffic_hint_retention_days', 11)
        effective = settings.all_effective()
        assert set(effective) == set(REGISTRY)
        assert effective['traffic_hint_retention_days'] == 11
        assert effective['session_lifetime_minutes'] == 480


def test_all_effective_redacts_encrypted_settings(app, db):
    with app.app_context():
        settings.set('mail_password', 's3cret')
        assert settings.all_effective()['mail_password'] == REDACTED


def test_cache_is_isolated_between_app_instances(app, db, tmp_path):
    with app.app_context():
        settings.set('session_lifetime_minutes', 120)
        assert settings.get('session_lifetime_minutes') == 120

    other = create_app('testing')
    other.config['SQLALCHEMY_DATABASE_URI'] = f'sqlite:///{tmp_path}/other.db'
    with other.app_context():
        db.create_all()
        try:
            assert settings.get('session_lifetime_minutes') == 480
        finally:
            db.session.remove()
            db.drop_all()


def test_sync_applies_session_lifetime_as_timedelta(app, db):
    with app.app_context():
        settings.set('session_lifetime_minutes', 90)
        settings.sync_to_config(app)
        assert app.config['PERMANENT_SESSION_LIFETIME'] == timedelta(minutes=90)


def test_sync_applies_remember_cookie_duration(app, db):
    with app.app_context():
        settings.set('remember_cookie_days', 3)
        settings.sync_to_config(app)
        assert app.config['REMEMBER_COOKIE_DURATION'] == timedelta(days=3)


def test_waas_client_picks_up_the_administered_timeout(app, db, monkeypatch):
    # The case an earlier draft got wrong: written to the DB, never read.
    with app.app_context():
        settings.set('waas_api_timeout', 55)
        settings.sync_to_config(app)
        client = WaasClient(api_key='k')
        assert client.default_timeout == 55


def test_timedelta_units_cover_exactly_the_classified_keys():
    # settings._TIMEDELTA_UNITS is a second, independent statement of the
    # same split tests/test_settings_registry.py pins as authoritative. Tie
    # them together here: adding a config_key setting to one without the
    # other must fail a test, not push a bare int where a timedelta was
    # needed and reproduce the minutes-as-seconds bug silently.
    assert set(settings._TIMEDELTA_UNITS) == set(CONFIG_KEYS_NEEDING_TIMEDELTA)


def test_hook_runs_on_a_request(client, db):
    # Drive it through a real request rather than calling sync directly.
    app = client.application
    with app.app_context():
        settings.set('session_lifetime_minutes', 123)
    resp = client.get('/auth/login')
    assert resp.status_code == 200
    assert app.config['PERMANENT_SESSION_LIFETIME'] == timedelta(minutes=123)
