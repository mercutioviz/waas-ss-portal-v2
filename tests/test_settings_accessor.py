"""Tests for the `encrypted` value type on SystemSettings."""
from app.models import SystemSettings, REDACTED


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
