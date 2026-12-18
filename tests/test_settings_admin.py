"""Tests for the admin-configurable settings feature (Tasks 6-10).

`tests/conftest.py` provides only `app` and `db`; `client` comes from
pytest-flask (keyed off `app`). Every other fixture here is local, and is
written to be reusable by the later tasks appended to this file: `user`,
`account`, `logged_in_admin`.

This file currently covers Task 6 (the retention sweeps and the storage page
read their windows from `app.settings` instead of the module constants in
`app.background_tasks`), Task 7 (the `mail_*` settings' save-time apply
hook, and the "send test email" action), and Task 8 (the `public_base_url`
validator and the `app_name` branding setting).
"""
from datetime import datetime, timedelta

import pytest
from werkzeug.datastructures import MultiDict

from app import settings
from app.background_tasks import run_log_pull, run_site_profile_cleanup
from app.forms import SystemSettingsForm
from app.logpull.windows import MODE_SAMPLE
from app.models import AuditLog, LogPull, SiteProfile, SystemSettings, User, WaasAccount
from app.settings_registry import REGISTRY, validate_public_base_url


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

    def test_test_email_times_out_without_hanging_or_a_500(self, client, db, logged_in_admin,
                                                             monkeypatch):
        """Review Focus 3, round 2: 'unreachable' also means a relay that
        completes the TCP handshake and then never replies, not just one
        that refuses the connection outright. No real socket is opened —
        `mail.send` is stubbed to block on `gevent.sleep`, which is exactly
        the kind of call `gevent.Timeout` is able to interrupt, and the
        route's timeout is shrunk so the test doesn't actually wait out a
        real stall."""
        import gevent

        import app.routes.admin as admin_mod
        monkeypatch.setattr(admin_mod, 'TEST_EMAIL_TIMEOUT_SECONDS', 0.05)

        def _hang(msg):
            gevent.sleep(5)

        monkeypatch.setattr('app.mail.send', _hang)
        resp = client.post('/admin/settings/test-email', follow_redirects=True)
        assert resp.status_code == 200
        assert 'Could not send' in resp.get_data(as_text=True)
        assert 'did not respond in time' in resp.get_data(as_text=True)


class TestMailConfigAppliesAtStartup:
    """Important 1 fix: `sync_to_config` skips the six `mail_*` keys (none
    carries a `config_key`), so without a dedicated startup call, a value
    stored by an *earlier* process is correctly returned by `settings.get`
    but never reaches a *new* process's `app.extensions['mail']` until
    someone calls `settings.set` on a mail_* key again. Under gunicorn's
    `preload_app`, that earlier process is the one-and-only `create_app()`
    call in the arbiter — every forked worker inherits its Mail state
    read-only, so this is not a cosmetic gap, it is "every scheduled report
    for the life of the process uses the wrong relay."

    This needs the real (non-`SKIP_DB_INIT`) startup path, not the `app`
    fixture, which always runs under `SKIP_DB_INIT=1`. Building the app
    directly here, with the scheduler kept off by using the `testing` config
    (its own `SQLALCHEMY_DATABASE_URI` is swapped to a real tmp file so the
    stored row survives between the two `create_app()` calls, the same way
    the `app` fixture does it for the normal path)."""

    def test_a_previously_stored_mail_server_is_applied_on_a_fresh_start(self, tmp_path, monkeypatch):
        from config import TestingConfig
        from app import create_app
        from app import db as _db
        from app.models import SystemSettings

        db_path = tmp_path / 'startup-mail.db'
        monkeypatch.setattr(TestingConfig, 'SQLALCHEMY_DATABASE_URI', f'sqlite:///{db_path}')
        # The real startup path this is testing only runs when this is unset;
        # tests/conftest.py sets it for every other test in the suite.
        monkeypatch.delenv('SKIP_DB_INIT', raising=False)

        # A prior process's save, with no app currently running and no
        # settings.set() call in this test — the row is just sitting in the
        # database, as it would be across a restart.
        bootstrap = create_app('testing')
        with bootstrap.app_context():
            SystemSettings.set_setting('mail_server', 'smtp.stored.example.net',
                                        value_type='string')
            _db.session.remove()

        app = create_app('testing')
        try:
            assert app.extensions['mail'].server == 'smtp.stored.example.net'
            with app.app_context():
                assert app.config['MAIL_SERVER'] == 'smtp.stored.example.net'
        finally:
            with app.app_context():
                _db.session.remove()
                _db.drop_all()


def navbar_brand_markup(html):
    """The <a class="navbar-brand ..."> ... </a> element, so a test can
    assert against the one place a visitor sees on every authenticated page
    without also being satisfied by, say, the footer."""
    at = html.index('navbar-brand')
    start = html.rindex('<a', 0, at)
    end = html.index('</a>', at) + len('</a>')
    return html[start:end]


class TestPublicBaseUrlValidator:
    """`validate_public_base_url` is not called by `settings.set`/`get` --
    it is here for Task 9's form to call before storing a value. A wrong
    value is a silent security downgrade (see "Hostnames" in CLAUDE.md), so
    the bar is an absolute https:// URL naming only a host (an optional
    trailing slash aside), with no whitespace and no userinfo -- both ways a
    stored string can read correctly on the settings page while a browser
    goes somewhere else."""

    @pytest.mark.parametrize('bad', [
        'http://portal.waaslab.com',             # not https
        'portal.waaslab.com',                    # not absolute
        'https://portal.waaslab.com/x',           # has a real path
        '',
        'https://',
        'https://v2.ssportal.waaslab.com@evil.example',  # userinfo
        'https://user:pass@evil.example',         # userinfo, with a password
        'https://ho st',                          # whitespace in the host
        '  https://portal.example',                # leading whitespace
        'https://portal.example  ',                # trailing whitespace
        123,                                       # not a string at all
    ])
    def test_public_base_url_rejects(self, bad):
        with pytest.raises(ValueError):
            validate_public_base_url(bad)

    @pytest.mark.parametrize('good', [
        'https://v2.ssportal.waaslab.com',
        'https://v2.ssportal.waaslab.com/',  # bare trailing slash is not a "path"
        'https://portal.example:8443',
    ])
    def test_public_base_url_accepts(self, good):
        validate_public_base_url(good)

    def test_public_base_url_accepts_the_current_default(self):
        validate_public_base_url('https://v2.ssportal.waaslab.com')

    def test_the_setting_actually_carries_this_validator(self):
        """Nothing else pins `validate_public_base_url` onto the registry
        entry -- a dropped `validator=` kwarg breaks no other test until
        Task 9's form tries to call it."""
        from app.settings_registry import REGISTRY
        assert REGISTRY['public_base_url'].validator is validate_public_base_url


class TestAppNameRendersFromSettings:
    def test_app_name_renders_in_the_navbar(self, app, db, logged_in_client):
        """The navbar brand is the most visible element on every
        authenticated page; asserting against it specifically (rather than
        "appears somewhere in the page") is what catches a navbar left
        hardcoded while the footer gets fixed."""
        settings.set('app_name', 'Lab Portal')
        resp = logged_in_client.get('/', follow_redirects=True)
        html = resp.get_data(as_text=True)
        assert 'Lab Portal' in navbar_brand_markup(html)

    def test_app_name_renders_in_the_footer(self, app, db, logged_in_client):
        settings.set('app_name', 'Lab Portal')
        resp = logged_in_client.get('/', follow_redirects=True)
        assert 'Lab Portal' in resp.get_data(as_text=True)

    def test_app_name_renders_in_scheduled_report_email(self, app, db):
        """Proves the `inject_version` context processor's `app_name` key
        reaches a template rendered via `render_template()` inside only
        `with app.app_context():` -- the call shape `send_report_email`
        uses from a scheduler job. This does *not* prove the render happens
        with no request context at all: pytest-flask's `app` fixture pushes
        and holds a request context for the duration of every test
        (`flask.has_request_context()` is already `True` before this test's
        body runs), so this test cannot distinguish "ran with a request
        context" from "ran without one." What it does confirm -- per Flask
        3.1's `Flask.update_template_context` source, which always applies
        key-`None` context processors regardless of `request` -- is that the
        processor isn't accidentally scoped to something request-specific
        that would silently drop it in the real no-request-context case."""
        from flask import render_template

        settings.set('app_name', 'Lab Portal')
        with app.app_context():
            html = render_template(
                'email/waf_summary.html',
                report=type('R', (), {'name': 'n', 'account': None})(),
                summary={'generated_at': 'now'},
                report_label='WAF Summary',
            )
        assert 'Lab Portal' in html


def _default_form_data(**overrides):
    """Every registered key at its registry default, so a test only has to
    spell out the field(s) it actually cares about. Built from
    `Setting.default`, not `settings.all_effective()` -- the latter redacts
    `mail_password`, which would make every test have to know about the
    sentinel just to build a baseline submission."""
    data = {key: setting.default for key, setting in REGISTRY.items()}
    data.update(overrides)
    return data


class TestSystemSettingsFormBounds:
    """Task 9: fields generated from REGISTRY, bounds enforced via
    NumberRange, and the two cross-field rules `validate()` adds on top."""

    def test_rejects_warning_not_less_than_lifetime(self, app):
        form = SystemSettingsForm(data=_default_form_data(
            session_lifetime_minutes=30, session_warning_minutes=30,
        ))
        assert form.validate() is False
        assert form.session_warning_minutes.errors

    def test_rejects_raw_retention_not_less_than_result_retention(self, app):
        form = SystemSettingsForm(data=_default_form_data(
            log_pull_raw_retention_days=30, log_pull_result_retention_days=30,
        ))
        assert form.validate() is False
        assert form.log_pull_raw_retention_days.errors

    def test_rejects_out_of_range_values(self, app):
        form = SystemSettingsForm(data=_default_form_data(
            session_lifetime_minutes=99999, waas_api_timeout=500,
        ))
        assert form.validate() is False
        assert form.session_lifetime_minutes.errors
        assert form.waas_api_timeout.errors

    def test_rejects_password_minimum_below_eight(self, app):
        form = SystemSettingsForm(data=_default_form_data(password_min_length=4))
        assert form.validate() is False
        assert form.password_min_length.errors

    def test_accepts_a_fully_valid_submission(self, app):
        """A sanity check that the defaults themselves pass -- so a failure
        in any test above is the bound under test, not a bad baseline."""
        form = SystemSettingsForm(data=_default_form_data())
        assert form.validate() is True

    def test_rejects_bad_public_base_url(self, app):
        form = SystemSettingsForm(data=_default_form_data(
            public_base_url='http://portal.waaslab.com',
        ))
        assert form.validate() is False
        assert form.public_base_url.errors

    def test_validators_are_not_rebuilt_or_accumulated_per_instance(self, app):
        """Review round 1, Important 2: the class is built once at import
        time, so every instance's field shares the *same* `validators` list
        object with the class-level `UnboundField` -- exactly the shape
        Task 5 hit, where appending to that shared list in `__init__` (e.g.
        `field.validators.append(...)`) silently grew it by one on every
        instantiation, for the life of the process. There is no such append
        in this form today, so this just pins that absence: instantiate
        three times and confirm the count never moves. A regression that
        reintroduced a per-instance `.append()` would fail this on the
        second instantiation already."""
        first = SystemSettingsForm()
        before = len(first.session_lifetime_minutes.validators)

        SystemSettingsForm()
        second = SystemSettingsForm()
        after = len(second.session_lifetime_minutes.validators)

        assert after == before
        assert first.session_lifetime_minutes.validators is second.session_lifetime_minutes.validators


@pytest.mark.parametrize('key', ['app_name', 'public_base_url', 'mail_server', 'mail_default_sender'])
class TestSystemSettingsFormRequiredStrings:
    """Review round 1, Important 1: a blank submission on any of these four
    silently blanks a value something else depends on -- the navbar's
    `app_name` (wired in 94fa87c) or the SMTP relay a password reset
    depends on -- with no validation error to show for it. `DataRequired()`
    is attached to every string-typed setting except the two the registry
    marks `allow_empty=True` (`mail_username`, legitimately blank for a
    relay that doesn't authenticate, and `mail_password`, where blank means
    "leave it alone", covered separately below)."""

    def test_rejects_a_blank_submission(self, app, key):
        form = SystemSettingsForm(data=_default_form_data(**{key: ''}))
        assert form.validate() is False
        assert getattr(form, key).errors


class TestSystemSettingsFormAllowEmptyStrings:
    """The other side of Important 1: the two settings the registry marks
    `allow_empty=True` must stay optional -- `mail_username` because a
    relay that doesn't authenticate legitimately has none, `mail_password`
    because blank means "leave it alone" (Review Focus 5), not "clear it"."""

    def test_blank_mail_username_is_accepted(self, app):
        form = SystemSettingsForm(data=_default_form_data(mail_username=''))
        assert form.validate() is True

    def test_blank_mail_password_is_accepted(self, app):
        form = SystemSettingsForm(data=_default_form_data(mail_password=''))
        assert form.validate() is True


class TestSystemSettingsFormChangedValues:
    """Task 9: `changed_values()` diffs the submission against the current
    effective value, with `mail_password`'s "empty means unchanged" rule on
    top (Review Focus 5)."""

    def test_empty_mail_password_means_unchanged(self, app, db):
        settings.set('mail_password', 'hunter2')
        form = SystemSettingsForm(data=_default_form_data(mail_password=''))
        assert 'mail_password' not in form.changed_values()

    def test_resubmitting_the_redacted_placeholder_means_unchanged(self, app, db, monkeypatch):
        """Review Focus 5's other half: the form never renders the real
        password back, only the `REDACTED` sentinel -- a submission that
        echoes it verbatim must not be stored as the new password.

        Review round 1, Minor 3: a plain `settings.set` + compare-against-
        `all_effective()` version of this test can't actually catch the
        `submitted == REDACTED` guard going missing, because
        `all_effective()` *always* redacts `mail_password` to that same
        sentinel -- so the generic diff (submitted != current) already
        reads "unchanged" on its own, independent of the guard. This
        patches `all_effective()` to return the *real* stored password
        instead of the redacted one, so the generic diff alone would flag
        a change, and only the explicit guard can still suppress it."""
        from app.models import REDACTED

        real_current = _default_form_data(mail_password='hunter2')
        monkeypatch.setattr(settings, 'all_effective', lambda: real_current)

        form = SystemSettingsForm(data=_default_form_data(mail_password=REDACTED))
        assert 'mail_password' not in form.changed_values()

    def test_changed_values_returns_only_what_changed(self, app, db):
        form = SystemSettingsForm(data=_default_form_data(app_name='Lab Portal'))
        assert form.changed_values() == {'app_name': 'Lab Portal'}

    def test_changed_values_is_empty_for_an_all_defaults_submission(self, app, db):
        form = SystemSettingsForm(data=_default_form_data())
        assert form.changed_values() == {}


def _formdata_for(data):
    """Build a `MultiDict` the way a real browser `POST` would, from a
    plain dict of typed values.

    Every non-bool field becomes its stringified value. A bool field is
    included only when it is `True`: an HTML checkbox omits its name from
    the submitted body entirely when left unticked, and that is exactly
    what `BooleanField` expects -- absence from formdata processes as
    `False` regardless of the field's declared default, not "keep the
    default"."""
    formdata = MultiDict()
    for key, setting in REGISTRY.items():
        value = data[key]
        if setting.value_type == 'bool':
            if value:
                formdata.add(key, 'y')
            continue
        formdata.add(key, str(value))
    return formdata


class TestSystemSettingsFormFormdataSubmission:
    """Review round 1, Minor 4: every test above submits via `data=`, which
    populates each field's `.data` directly and bypasses WTForms' own
    string -> type coercion -- so nothing in the suite exercised the real
    POST path a live `request.form` MultiDict takes. These three do,
    via `formdata=` instead of `data=`."""

    def test_formdata_submission_coerces_string_to_int(self, app, db):
        formdata = _formdata_for(_default_form_data())
        formdata['session_lifetime_minutes'] = '480'
        form = SystemSettingsForm(formdata=formdata)
        assert form.validate() is True
        assert form.session_lifetime_minutes.data == 480
        assert isinstance(form.session_lifetime_minutes.data, int)

    def test_unchecked_checkbox_reads_as_false_even_though_the_default_is_true(self, app, db):
        """`mail_use_tls` defaults to `True`; an HTML checkbox left
        unticked sends nothing at all under its name, and that must read
        as `False` on submit, not silently keep the default -- the one
        case most likely to regress, since it is also the one place a
        `data=`-built test can't tell the difference (there, "absent" and
        "False" look identical)."""
        data = _default_form_data()
        assert data['mail_use_tls'] is True  # sanity: the default really is True
        formdata = _formdata_for(data)
        assert 'mail_use_tls' in formdata  # _formdata_for "checked" it, matching the True default
        del formdata['mail_use_tls']  # simulate the checkbox being unticked on submission
        form = SystemSettingsForm(formdata=formdata)
        assert form.validate() is True
        assert form.mail_use_tls.data is False

    def test_all_defaults_formdata_submission_changes_nothing(self, app, db):
        formdata = _formdata_for(_default_form_data())
        form = SystemSettingsForm(formdata=formdata)
        assert form.validate() is True
        assert form.changed_values() == {}


def _post_data(**overrides):
    """A full settings-page submission, every field at its registry default
    except the ones named.

    Built through `_formdata_for` so it is shaped exactly like a browser's
    POST body — string values, unticked checkboxes absent entirely — rather
    than the typed dict `data=` tests above use."""
    return _formdata_for(_default_form_data(**overrides))


class TestSettingsPageAccess:
    """Task 10: the page itself. `@login_required` + `@admin_required`, the
    same pair every other route in `app.routes.admin` carries."""

    def test_settings_page_requires_admin(self, client, db, logged_in_client):
        assert client.get('/admin/settings').status_code in (302, 403)

    def test_settings_page_requires_login(self, client, db):
        assert client.get('/admin/settings').status_code == 302

    def test_post_requires_admin_and_persists_nothing(self, client, db, logged_in_client):
        resp = client.post('/admin/settings', data=_post_data(app_name='Hijacked'))
        assert resp.status_code == 302
        assert settings.get('app_name') == REGISTRY['app_name'].default


class TestSettingsPageRenders:
    def test_renders_every_registered_key_as_a_field(self, app, db, logged_in_admin):
        """The whole point of driving the template from `REGISTRY`: a
        setting cannot be registered, given a form field by
        `SystemSettingsForm`, and then silently left off the page."""
        html = logged_in_admin.get('/admin/settings').get_data(as_text=True)
        for key in REGISTRY:
            assert f'name="{key}"' in html, f'{key} is missing from the settings page'

    def test_renders_every_group_heading(self, app, db, logged_in_admin):
        from app.settings_registry import GROUPS

        html = logged_in_admin.get('/admin/settings').get_data(as_text=True)
        for _key, label in GROUPS:
            assert label in html

    def test_shows_the_registry_default_and_an_apply_mode_badge(self, app, db, logged_in_admin):
        settings.set('session_lifetime_minutes', 120)
        html = logged_in_admin.get('/admin/settings').get_data(as_text=True)
        # The stored value is in the field...
        assert 'value="120"' in html
        # ...and the default it would fall back to is still shown.
        assert '<code>480</code>' in html
        assert 'Takes effect on save' in html

    def test_keeps_the_send_test_email_action(self, app, db, logged_in_admin):
        """The Task 7 stub this page replaced hosted the test-email button,
        and its route is still live and tested."""
        html = logged_in_admin.get('/admin/settings').get_data(as_text=True)
        assert '/admin/settings/test-email' in html
        assert 'Send test email' in html

    def test_does_not_render_the_stored_mail_password(self, app, db, logged_in_admin):
        settings.set('mail_password', 'hunter2-not-in-html')
        html = logged_in_admin.get('/admin/settings').get_data(as_text=True)
        assert 'hunter2-not-in-html' not in html

    def test_page_renders_with_an_orphan_row_present(self, app, db, logged_in_admin):
        """Review Focus 4, at the page level: a row left behind by a release
        that retired its setting is not in `REGISTRY`, so nothing on this
        page should go looking for it."""
        SystemSettings.set_setting('retired_setting', 'x', value_type='string')
        assert logged_in_admin.get('/admin/settings').status_code == 200

    def test_navigation_links_to_the_settings_page(self, app, db, logged_in_admin):
        """Both entries added in `base.html`: the Admin dropdown and the
        command palette."""
        html = logged_in_admin.get('/admin/', follow_redirects=True).get_data(as_text=True)
        assert html.count('/admin/settings') >= 2


class TestSettingsPageSave:
    def test_post_persists_a_changed_value(self, app, db, logged_in_admin):
        logged_in_admin.post('/admin/settings',
                             data=_post_data(session_lifetime_minutes=120))
        assert settings.get('session_lifetime_minutes') == 120

    def test_post_leaves_unchanged_keys_unstored(self, app, db, logged_in_admin):
        """Only what changed is written: a submission that moves one field
        must not materialise twenty-one rows pinning every other setting to
        today's default."""
        logged_in_admin.post('/admin/settings',
                             data=_post_data(session_lifetime_minutes=120))
        stored = {row.key for row in SystemSettings.query.all()}
        assert stored == {'session_lifetime_minutes'}

    def test_post_writes_one_audit_entry_per_changed_key(self, app, db, logged_in_admin):
        logged_in_admin.post('/admin/settings', data=_post_data(
            session_lifetime_minutes=120, app_name='Lab Portal',
        ))
        entries = AuditLog.query.filter_by(action='settings_update').all()
        assert len(entries) == 2
        assert {e.resource_type for e in entries} == {'setting'}
        joined = ' '.join(e.details for e in entries)
        assert 'session_lifetime_minutes' in joined
        assert '480' in joined and '120' in joined
        assert 'app_name' in joined and 'Lab Portal' in joined

    def test_post_with_no_changes_writes_no_audit_entries(self, app, db, logged_in_admin):
        logged_in_admin.post('/admin/settings', data=_post_data())
        assert AuditLog.query.filter_by(action='settings_update').count() == 0

    def test_audit_entry_redacts_encrypted_values(self, app, db, logged_in_admin):
        secret = 'sup3rsecret-smtp-password'
        logged_in_admin.post('/admin/settings', data=_post_data(mail_password=secret))

        assert settings.get('mail_password') == secret
        entry = AuditLog.query.filter_by(action='settings_update').one()
        assert 'mail_password' in entry.details
        for row in AuditLog.query.all():
            assert secret not in (row.details or '')

    def test_saving_a_mail_setting_reinitialises_flask_mail(self, app, db, logged_in_admin):
        """`apply_mode='reinit'` runs through `settings.set`'s group hook, so
        the page's own badge ("takes effect on save") is true for mail too."""
        logged_in_admin.post('/admin/settings',
                             data=_post_data(mail_server='smtp.saved.example.net'))
        assert app.extensions['mail'].server == 'smtp.saved.example.net'

    def test_successful_post_redirects(self, app, db, logged_in_admin):
        resp = logged_in_admin.post('/admin/settings',
                                    data=_post_data(app_name='Lab Portal'))
        assert resp.status_code == 302

    def test_invalid_submission_rerenders_without_persisting(self, app, db, logged_in_admin):
        """An invalid submission must not reach `changed_values()` at all:
        it has no guard of its own, and an unparseable field reads as
        `None` there, which `settings.set` would store happily."""
        resp = logged_in_admin.post('/admin/settings', data=_post_data(
            session_lifetime_minutes=30, session_warning_minutes=30,
            app_name='Should Not Persist',
        ))
        assert resp.status_code == 200
        assert settings.get('app_name') == REGISTRY['app_name'].default
        assert settings.get('session_lifetime_minutes') == 480
        assert SystemSettings.query.count() == 0
        assert AuditLog.query.filter_by(action='settings_update').count() == 0

    def test_unparseable_integer_persists_nothing(self, app, db, logged_in_admin):
        """The same guard from the other direction: a non-numeric integer
        field is exactly the case where `changed_values()` would hand
        `settings.set` a `None`."""
        resp = logged_in_admin.post('/admin/settings',
                                    data=_post_data(session_lifetime_minutes='not-a-number'))
        assert resp.status_code == 200
        assert settings.get('session_lifetime_minutes') == 480
        assert SystemSettings.query.count() == 0


class TestSettingsReset:
    """The per-setting reset control, and the `settings.unset` accessor
    behind it."""

    def test_reset_reverts_to_the_registry_default(self, app, db, logged_in_admin):
        settings.set('session_lifetime_minutes', 120)
        assert settings.get('session_lifetime_minutes') == 120

        logged_in_admin.post('/admin/settings/reset',
                             data={'key': 'session_lifetime_minutes'})

        assert settings.get('session_lifetime_minutes') == 480

    def test_reset_deletes_the_row_rather_than_storing_the_default(self, app, db,
                                                                    logged_in_admin):
        """A stored default stops tracking the registry: a later release
        that changed the default would leave this deployment pinned to the
        old one."""
        settings.set('session_lifetime_minutes', 120)
        logged_in_admin.post('/admin/settings/reset',
                             data={'key': 'session_lifetime_minutes'})
        assert SystemSettings.query.filter_by(key='session_lifetime_minutes').first() is None

    def test_reset_writes_an_audit_entry(self, app, db, logged_in_admin):
        settings.set('app_name', 'Lab Portal')
        logged_in_admin.post('/admin/settings/reset', data={'key': 'app_name'})

        entry = AuditLog.query.filter_by(action='settings_reset').one()
        assert entry.resource_type == 'setting'
        assert 'app_name' in entry.details
        assert 'Lab Portal' in entry.details

    def test_reset_runs_the_group_apply_hook(self, app, db, logged_in_admin):
        """`unset` mirrors `set`: reverting a mail setting has to rebuild
        `app.extensions['mail']` too, or the revert is invisible to
        Flask-Mail until the next restart."""
        settings.set('mail_server', 'smtp.example.net')
        assert app.extensions['mail'].server == 'smtp.example.net'

        logged_in_admin.post('/admin/settings/reset', data={'key': 'mail_server'})

        assert app.extensions['mail'].server == REGISTRY['mail_server'].default

    def test_reset_of_an_unstored_setting_is_a_no_op(self, app, db, logged_in_admin):
        resp = logged_in_admin.post('/admin/settings/reset', data={'key': 'app_name'},
                                    follow_redirects=True)
        assert resp.status_code == 200
        assert AuditLog.query.filter_by(action='settings_reset').count() == 0
        assert settings.get('app_name') == REGISTRY['app_name'].default

    def test_reset_refuses_an_encrypted_setting(self, app, db, logged_in_admin):
        """"Default" for `mail_password` is whatever `MAIL_PASSWORD` held in
        the environment, so a reset would silently restore an old password
        rather than clear anything (Task 2's review ruled that out). The
        button is not rendered and the route refuses the key."""
        settings.set('mail_password', 'hunter2')
        logged_in_admin.post('/admin/settings/reset', data={'key': 'mail_password'})

        assert settings.get('mail_password') == 'hunter2'
        assert AuditLog.query.filter_by(action='settings_reset').count() == 0

    def test_no_reset_button_is_rendered_for_an_encrypted_setting(self, app, db,
                                                                   logged_in_admin):
        html = logged_in_admin.get('/admin/settings').get_data(as_text=True)
        assert 'value="app_name"' in html
        assert 'value="mail_password"' not in html

    def test_reset_refuses_an_unknown_key(self, app, db, logged_in_admin):
        SystemSettings.set_setting('retired_setting', 'x', value_type='string')
        logged_in_admin.post('/admin/settings/reset', data={'key': 'retired_setting'})

        assert SystemSettings.query.filter_by(key='retired_setting').first() is not None
        assert AuditLog.query.filter_by(action='settings_reset').count() == 0

    def test_reset_rejects_get(self, app, db, logged_in_admin):
        assert logged_in_admin.get('/admin/settings/reset').status_code == 405

    def test_reset_requires_admin(self, app, db, logged_in_client):
        settings.set('app_name', 'Lab Portal')
        resp = logged_in_client.post('/admin/settings/reset', data={'key': 'app_name'})
        assert resp.status_code == 302
        assert settings.get('app_name') == 'Lab Portal'


class TestSettingsUnsetAccessor:
    """`settings.unset` directly — the route tests above cover it through
    HTTP, these pin the accessor's own contract."""

    def test_unset_reports_whether_a_row_was_removed(self, app, db):
        assert settings.unset('app_name') is False
        settings.set('app_name', 'Lab Portal')
        assert settings.unset('app_name') is True
        assert settings.get('app_name') == REGISTRY['app_name'].default

    def test_unset_raises_on_an_unknown_key(self, app, db):
        with pytest.raises(KeyError):
            settings.unset('no_such_setting')


def _csrf_token_from(html, action):
    """The `csrf_token` value of the standalone form whose action is
    `action`, scraped the way a browser would use it."""
    import re

    at = html.index(f'action="{action}"')
    end = html.index('</form>', at)
    match = re.search(r'name="csrf_token" value="([^"]+)"', html[at:end])
    assert match, f'no csrf_token in the form posting to {action}'
    return match.group(1)


class TestSettingsCsrf:
    """Review round 1, Important 1: `POST /admin/settings` is a real
    `FlaskForm`, so WTForms checks its token. The two POSTs this feature
    added that are *not* forms get nothing for free — this app installs no
    global `CSRFProtect`, so their hidden `csrf_token` input is decorative
    unless the route checks it. A forged reset rewrites app-wide
    configuration.

    `WTF_CSRF_ENABLED` is `False` under `TestingConfig`, which is why the
    rest of the suite can post without a token at all; these tests turn it
    back on for the one request they make, which is also what proves the
    route honours the flag rather than ignoring it."""

    def test_reset_rejects_a_post_without_a_csrf_token(self, app, db, logged_in_admin):
        settings.set('app_name', 'Lab Portal')
        app.config['WTF_CSRF_ENABLED'] = True

        resp = logged_in_admin.post('/admin/settings/reset', data={'key': 'app_name'})

        assert resp.status_code == 302
        assert settings.get('app_name') == 'Lab Portal'
        assert AuditLog.query.filter_by(action='settings_reset').count() == 0

    def test_reset_rejects_a_forged_csrf_token(self, app, db, logged_in_admin):
        settings.set('app_name', 'Lab Portal')
        app.config['WTF_CSRF_ENABLED'] = True

        logged_in_admin.post('/admin/settings/reset',
                             data={'key': 'app_name', 'csrf_token': 'not-a-real-token'})

        assert settings.get('app_name') == 'Lab Portal'

    def test_reset_accepts_the_token_the_page_renders(self, app, db, logged_in_admin):
        """The other half: the check must not break the real button. The
        token comes from the page's own reset form, as a browser's would."""
        settings.set('app_name', 'Lab Portal')
        app.config['WTF_CSRF_ENABLED'] = True

        html = logged_in_admin.get('/admin/settings').get_data(as_text=True)
        token = _csrf_token_from(html, '/admin/settings/reset')
        logged_in_admin.post('/admin/settings/reset',
                             data={'key': 'app_name', 'csrf_token': token})

        assert settings.get('app_name') == REGISTRY['app_name'].default

    def test_test_email_rejects_a_post_without_a_csrf_token(self, app, db, logged_in_admin,
                                                              monkeypatch):
        sent = []
        monkeypatch.setattr('app.mail.send', lambda msg: sent.append(msg))
        app.config['WTF_CSRF_ENABLED'] = True

        resp = logged_in_admin.post('/admin/settings/test-email')

        assert resp.status_code == 302
        assert sent == []

    def test_test_email_accepts_the_token_the_page_renders(self, app, db, logged_in_admin,
                                                             monkeypatch):
        sent = []
        monkeypatch.setattr('app.mail.send', lambda msg: sent.append(msg))
        app.config['WTF_CSRF_ENABLED'] = True

        html = logged_in_admin.get('/admin/settings').get_data(as_text=True)
        token = _csrf_token_from(html, '/admin/settings/test-email')
        logged_in_admin.post('/admin/settings/test-email', data={'csrf_token': token})

        assert len(sent) == 1


class TestSettingsNestedFormWiring:
    """Review round 1, Important 2: the `form="settings-reset"` attribute on
    each Reset button *is* the nested-form mechanism. Delete it and the
    button becomes a submit button of the settings form, so clicking Reset
    would silently save the page instead of resetting the setting — a wrong
    action that looks like success. Nothing else in the suite notices,
    because every test posts to the routes directly."""

    def test_every_reset_button_belongs_to_the_reset_form(self, app, db, logged_in_admin):
        import re

        html = logged_in_admin.get('/admin/settings').get_data(as_text=True)
        buttons = re.findall(r'<button[^>]*name="key"[^>]*>', html)
        # One per resettable setting: every registry key except the
        # encrypted one, which has no reset at all.
        assert len(buttons) == len([s for s in REGISTRY.values()
                                     if s.value_type != 'encrypted'])
        for button in buttons:
            assert 'form="settings-reset"' in button

    def test_the_reset_form_posts_to_the_reset_route(self, app, db, logged_in_admin):
        import re

        html = logged_in_admin.get('/admin/settings').get_data(as_text=True)
        match = re.search(r'<form id="settings-reset"[^>]*>', html)
        assert match, 'the standalone reset form is missing'
        assert 'action="/admin/settings/reset"' in match.group(0)
        assert 'method="post"' in match.group(0)

    def test_the_reset_form_is_not_inside_the_settings_form(self, app, db, logged_in_admin):
        """HTML forms cannot nest: a browser drops the inner one, and the
        buttons would fall back to the outer form — the same silent-save
        failure. Both standalone forms must start after the settings form
        has closed."""
        html = logged_in_admin.get('/admin/settings').get_data(as_text=True)
        settings_form_end = html.index('</form>')
        assert html.index('id="settings-reset"') > settings_form_end
        assert html.index('id="settings-test-email"') > settings_form_end

    def test_the_reset_confirm_warns_about_unsaved_changes(self, app, db, logged_in_admin):
        html = logged_in_admin.get('/admin/settings').get_data(as_text=True)
        assert 'unsaved changes on this page will be lost' in html.lower()
        # ...and names the setting it is about to reset.
        assert 'Reset \\"Minimum password length\\"' in html


class TestEncryptedDefaultIsNeverRendered:
    """Review round 1, Important 3: `mail_password`'s registry default *is*
    `Config.MAIL_PASSWORD`, so rendering a `Default:` line for it would
    print the SMTP password on an admin page. The suppression was untested
    and the test environment masks it — `MAIL_PASSWORD` is unset under
    `TestingConfig`, so the default renders as `(empty)` and a regression
    looks identical to correct behaviour. This substitutes a real one."""

    def test_an_encrypted_settings_default_is_not_rendered(self, app, db, logged_in_admin,
                                                             monkeypatch):
        import dataclasses

        sentinel = 'env-smtp-password-must-not-render'
        monkeypatch.setitem(
            REGISTRY, 'mail_password',
            dataclasses.replace(REGISTRY['mail_password'], default=sentinel),
        )

        html = logged_in_admin.get('/admin/settings').get_data(as_text=True)

        assert sentinel not in html
        # Sanity: a non-encrypted default still renders, so this test fails
        # for the right reason rather than because nothing rendered at all.
        assert '<code>480</code>' in html


def _drop_the_settings_table(app, db):
    """Reproduce a settings-table read failure the way the reviewer did.

    Dropping the table is the cheapest faithful stand-in for the real
    triggers — the table missing on a fresh deploy, SQLite `database is
    locked` under a long log pull, a full disk — because all of them surface
    the same way: `SystemSettings.query` raises an `SQLAlchemyError` out of
    `app.settings.get`.

    The cache is cleared afterwards so the reads that follow actually hit the
    (now missing) table instead of being answered from `app.extensions`.
    """
    from sqlalchemy import text

    db.session.execute(text('DROP TABLE system_settings'))
    db.session.commit()
    settings.clear_cache(app)


class TestTemplateSettingsDegradeRatherThanFail:
    """Final review, Important 1: `inject_version` reads three settings on
    every render, and until this fix it did so unguarded — unlike its
    neighbour `sync_administered_settings`, which catches `SQLAlchemyError`
    on purpose so a bad read degrades instead of failing.

    A context processor is the worst place to let that raise: it takes down
    every page, and then the 500 handler's own render re-enters it and
    raises again, so the visitor gets a bare WSGI failure instead of an
    error page. `inject_version` touched no database at all before this
    branch, so this was a regression the branch introduced."""

    def test_the_three_template_settings_fall_back_to_their_defaults(self, app, db):
        from flask import render_template_string

        # Stored values first: the assertion below is that the page falls
        # back to the *registry* defaults, not that it serves a stale cache.
        settings.set('app_name', 'Lab Portal')
        settings.set('session_lifetime_minutes', 123)
        settings.set('session_warning_minutes', 7)
        _drop_the_settings_table(app, db)

        with app.test_request_context('/'):
            rendered = render_template_string(
                '{{ app_name }}|{{ session_lifetime_minutes }}|{{ session_warning_minutes }}')

        assert rendered == '|'.join(str(REGISTRY[key].default) for key in (
            'app_name', 'session_lifetime_minutes', 'session_warning_minutes'))

    def test_a_page_still_renders(self, app, db, client):
        settings.set('app_name', 'Lab Portal')
        _drop_the_settings_table(app, db)

        resp = client.get('/auth/login')

        assert resp.status_code == 200
        html = resp.get_data(as_text=True)
        assert REGISTRY['app_name'].default in html
        assert 'Lab Portal' not in html

    def test_the_error_page_itself_still_renders(self, app, db, client):
        """The second half of the failure, and the one that leaves nothing
        for the user to read: `handle_500` renders `errors/500.html`, which
        extends `base.html` and so goes back through the same context
        processor. If that raises, the exception escapes error handling
        entirely and gunicorn returns a bare WSGI failure."""
        @app.route('/_raises_for_the_test')
        def _raises_for_the_test():
            raise RuntimeError('boom')

        # TESTING re-raises instead of invoking the 500 handler; this test is
        # about the handler, so let it run as it does in production.
        app.config['PROPAGATE_EXCEPTIONS'] = False
        _drop_the_settings_table(app, db)

        resp = client.get('/_raises_for_the_test')

        assert resp.status_code == 500
        assert 'Server Error' in resp.get_data(as_text=True)


class TestSettingsFormLevelErrorsAreVisible:
    """Final review, Important 2: the page rendered only per-registry-key
    `field.errors`, so an error belonging to no registry field — the CSRF
    token's above all — had nowhere to go. An admin whose token had expired
    got "Nothing was saved" with no error anywhere on the page and no way to
    tell what to do about it.

    This branch makes that the normal case rather than an edge one: it ships
    a 480-minute session precisely so people can leave tabs open, while
    `WTF_CSRF_TIME_LIMIT` is unset and flask-wtf's default expires the token
    after an hour."""

    message = ('The security token for this page is no longer valid, usually '
               'because the page was left open for more than an hour. Nothing '
               'was saved. Reload this page and make your changes again.')

    def _post_with_a_bad_token(self, app, logged_in_admin, token):
        app.config['WTF_CSRF_ENABLED'] = True
        data = {'app_name': 'Lab Portal'}
        if token is not None:
            data['csrf_token'] = token
        resp = logged_in_admin.post('/admin/settings', data=data)
        assert resp.status_code == 200
        return resp.get_data(as_text=True)

    @pytest.mark.parametrize('token', [None, 'expired-or-forged-token'])
    def test_an_invalid_csrf_token_produces_a_visible_actionable_error(
            self, app, db, logged_in_admin, token):
        html = self._post_with_a_bad_token(app, logged_in_admin, token)

        assert self.message in html
        # Nothing was saved, so the page must not imply otherwise.
        assert settings.get('app_name') == REGISTRY['app_name'].default

    def test_the_error_is_rendered_where_the_admin_is_looking(self, app, db,
                                                                logged_in_admin):
        """Once at the top of the form and once beside Save: the page is
        several screens long, and the admin is at the bottom of it when the
        save they just clicked comes back."""
        html = self._post_with_a_bad_token(app, logged_in_admin, None)

        first_card = html.index('<div class="card mb-4">')
        submit = html.index('name="submit"')
        assert html.index(self.message) < first_card
        assert first_card < html.rindex(self.message) < submit

    def test_a_valid_submission_renders_no_form_level_error(self, app, db,
                                                              logged_in_admin):
        """The other half: the banner must not appear on a page that has no
        form-level error to report."""
        html = logged_in_admin.get('/admin/settings').get_data(as_text=True)

        assert self.message not in html
