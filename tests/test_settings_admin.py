"""Tests for the admin-configurable settings feature (Tasks 6-10).

`tests/conftest.py` provides only `app` and `db`; `client` comes from
pytest-flask (keyed off `app`). Every other fixture here is local, and is
written to be reusable by the later tasks appended to this file: `user`,
`account`, `logged_in_admin`.

This file currently covers Task 6 (the retention sweeps and the storage page
read their windows from `app.settings` instead of the module constants in
`app.background_tasks`) and Task 7 (the `mail_*` settings' save-time apply
hook, and the "send test email" action).
"""
from datetime import datetime, timedelta

import pytest

from app import settings
from app.background_tasks import run_log_pull, run_site_profile_cleanup
from app.logpull.windows import MODE_SAMPLE
from app.models import AuditLog, LogPull, SiteProfile, SystemSettings, User, WaasAccount


def raises_oserror(*args, **kwargs):
    """Stands in for `mail.send` to simulate an unreachable SMTP relay,
    without any real network connection."""
    raise OSError('Connection refused')


@pytest.fixture
def user(app, db):
    u = User(username='settings-tester', email='settings-tester@example.com',
              role='user', is_active=True)
    u.set_password('x')
    db.session.add(u)
    db.session.commit()
    return u


@pytest.fixture
def admin_user(app, db):
    u = User(username='settings-admin', email='settings-admin@example.com',
              role='admin', is_active=True)
    u.set_password('x')
    db.session.add(u)
    db.session.commit()
    return u


@pytest.fixture
def account(app, db, user):
    acc = WaasAccount(user_id=user.id, account_name='Acme WaaS', is_active=True)
    acc.api_key = 'v4-key'
    db.session.add(acc)
    db.session.commit()
    return acc


@pytest.fixture
def logged_in_admin(client, admin_user):
    """The test client, authenticated as an admin user."""
    with client.session_transaction() as sess:
        sess['_user_id'] = str(admin_user.id)
        sess['_fresh'] = True
    return client


@pytest.fixture
def logged_in_client(client, user):
    """The test client, authenticated as an ordinary (non-admin) user."""
    with client.session_transaction() as sess:
        sess['_user_id'] = str(user.id)
        sess['_fresh'] = True
    return client


class TestSiteProfileCleanupHonoursSettings:
    def test_site_profile_cleanup_honours_the_setting(self, app, db, user, account):
        settings.set('site_profile_retention_days', 1)

        old = SiteProfile(
            user_id=user.id, account_id=account.id,
            target_url='https://example.com/', status=SiteProfile.STATUS_COMPLETE,
            session_id='old-room',
            created_at=datetime.utcnow() - timedelta(days=2),
        )
        recent = SiteProfile(
            user_id=user.id, account_id=account.id,
            target_url='https://example.com/', status=SiteProfile.STATUS_COMPLETE,
            session_id='recent-room',
            created_at=datetime.utcnow() - timedelta(hours=12),
        )
        db.session.add_all([old, recent])
        db.session.commit()

        deleted = run_site_profile_cleanup(app)

        assert deleted == 1
        db.session.expire_all()
        assert SiteProfile.query.filter_by(session_id='old-room').first() is None
        assert SiteProfile.query.filter_by(session_id='recent-room').first() is not None


class TestLogPullRawExpiryHonoursSettings:
    def test_log_pull_raw_expiry_honours_the_setting(self, app, db, user, account,
                                                      monkeypatch):
        settings.set('log_pull_raw_retention_days', 9)

        class _FakeSource:
            def count(self, window):
                return 0

        class _FakeStore:
            def size_bytes(self):
                return 0

        class _FakeRunner:
            """Stands in for PullRunner so the test never touches the
            network or disk — only the raw_expires_at write, set before any
            of that happens, is under test here."""

            def __init__(self, db_, pull, client, instance_path, emit=None):
                self.source = _FakeSource()
                self.store = _FakeStore()

            def run(self):
                return {'rows_written': 0}

        monkeypatch.setattr('app.logpull.runner.PullRunner', _FakeRunner)

        pull = LogPull(
            user_id=user.id, account_id=account.id,
            app_id='app-1.example.com', app_name='app-1.example.com',
            mode=MODE_SAMPLE, window_days=7,
            range_start=0, range_end=86400,
            sample_window_seconds=300, sample_slot_seconds=7200,
            session_id='raw-expiry-room',
            status=LogPull.STATUS_PENDING, phase=LogPull.PHASE_QUEUED,
            rows_expected=100,
        )
        db.session.add(pull)
        db.session.commit()

        from app.socketio_events import pending_join
        pending_join(pull.session_id).set()

        run_log_pull(app, pull.id, pull.session_id)

        db.session.expire_all()
        refreshed = db.session.get(LogPull, pull.id)
        expected = datetime.utcnow() + timedelta(days=9)
        assert abs((refreshed.raw_expires_at - expected).total_seconds()) < 60


class TestStoragePageHonoursSettings:
    def test_storage_page_shows_administered_retention(self, client, db, logged_in_admin):
        settings.set('log_pull_result_retention_days', 45)
        resp = client.get('/admin/storage')
        assert '45' in resp.get_data(as_text=True)


class TestComparisonRawExpiryHonoursSettings:
    def test_comparison_window_raw_expiry_honours_the_setting(self, app, db, user, account):
        """`arm()` -> `_child()` in app.traffic_comparison, not a function in
        app.background_tasks — the retention constant it used to read lives
        there, but the reader is this module."""
        from app.logpull.compare import plan_comparison
        from app.traffic_comparison import DEFAULT_DURATION, arm, preflight

        # The registry default is 14; pick something unmistakably different.
        settings.set('comparison_raw_retention_days', 21)

        class _FakeSource:
            def count(self, window):
                return 1000

        change_at = 1_791_300_000
        now = datetime.utcfromtimestamp(change_at + 10 * 3600)

        plan = plan_comparison(change_at, DEFAULT_DURATION, guard=180,
                               control_days=1, now=int(now.timestamp()),
                               allow_future=True)
        counts = preflight(_FakeSource(), plan, app.instance_path,
                           now=int(now.timestamp()))['windows']

        comparison = arm(
            user.id, account, app_id='app-1.example.com',
            app_name='app-1.example.com', change_at=change_at,
            duration=DEFAULT_DURATION, guard=180, control_days=1,
            counts=counts, now=int(now.timestamp()),
        )

        unpinned = [pull for pull in comparison.windows if not pull.pinned]
        assert unpinned
        expected = datetime.utcnow() + timedelta(days=21)
        for pull in unpinned:
            assert abs((pull.raw_expires_at - expected).total_seconds()) < 60


class TestMailSettingsApplyHook:
    """`REGISTRY['mail_*'].apply_mode` is 'reinit': Flask-Mail snapshots its
    config into `app.extensions['mail']` at `init_app` time, so saving a
    mail_* setting has to rebuild that extension, not just write app.config."""

    def test_saving_mail_settings_rebuilds_the_mail_state(self, app, db):
        settings.set('mail_server', 'smtp.example.net')
        assert app.extensions['mail'].server == 'smtp.example.net'
        assert app.config['MAIL_SERVER'] == 'smtp.example.net'

    def test_saving_mail_port_is_reflected_in_mail_state(self, app, db):
        settings.set('mail_port', 2525)
        assert app.extensions['mail'].port == 2525

    def test_mail_password_is_stored_encrypted(self, app, db):
        settings.set('mail_password', 'hunter2')
        row = SystemSettings.query.filter_by(key='mail_password').first()
        assert 'hunter2' not in row.value
        # ...but still resolves correctly through the accessor and into the
        # rebuilt mail state, so the encryption is round-trip-safe.
        assert settings.get('mail_password') == 'hunter2'
        assert app.extensions['mail'].password == 'hunter2'

    def test_saving_an_unrelated_setting_does_not_reinit_mail(self, app, db, monkeypatch):
        calls = []
        monkeypatch.setattr('app.mail.init_app', lambda a: calls.append(a))
        settings.set('app_name', 'Lab Portal')
        assert calls == []


class TestTestEmailRoute:
    """Review Focus 3: a test email against an unreachable relay must flash
    the failure and re-render the page, not 500."""

    def test_test_email_reports_failure_without_a_500(self, client, db, logged_in_admin,
                                                        monkeypatch):
        monkeypatch.setattr('app.mail.send', raises_oserror)
        resp = client.post('/admin/settings/test-email', follow_redirects=True)
        assert resp.status_code == 200
        assert 'Could not send' in resp.get_data(as_text=True)

    def test_test_email_failure_still_writes_an_audit_entry(self, client, db, logged_in_admin,
                                                              admin_user, monkeypatch):
        monkeypatch.setattr('app.mail.send', raises_oserror)
        client.post('/admin/settings/test-email')
        entry = AuditLog.query.filter_by(action='settings_test_email').first()
        assert entry is not None
        assert admin_user.email in entry.details

    def test_test_email_success_flashes_and_sends_to_current_user(
            self, client, db, logged_in_admin, admin_user, monkeypatch):
        sent = []
        monkeypatch.setattr('app.mail.send', lambda msg: sent.append(msg))
        resp = client.post('/admin/settings/test-email', follow_redirects=True)
        assert resp.status_code == 200
        assert 'Test email sent' in resp.get_data(as_text=True)
        assert len(sent) == 1
        assert sent[0].recipients == [admin_user.email]

    def test_test_email_requires_admin(self, client, db, logged_in_client, monkeypatch):
        sent = []
        monkeypatch.setattr('app.mail.send', lambda msg: sent.append(msg))
        resp = client.post('/admin/settings/test-email')
        assert resp.status_code == 302
        assert sent == []

    def test_test_email_rejects_get(self, client, db, logged_in_admin):
        assert client.get('/admin/settings/test-email').status_code == 405

    def test_test_email_requires_login(self, client, db):
        resp = client.post('/admin/settings/test-email')
        assert resp.status_code == 302
