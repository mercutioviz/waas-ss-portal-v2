"""Route tests for PoC mode — enable, disable, and the security page card.

The WaaS API is stubbed; these assert on what the portal records and writes,
not on the upstream. See docs/superpowers/specs/2026-12-18-poc-mode-design.md.
"""

import pytest

from app.models import AccountShare, AuditLog, ConfigSnapshot, User, WaasAccount
from app.waas_client import WaasApiError


GEOIP = {'name': 'GeoIP Policy Matched(342)', 'action': 'Protect and Log',
         'deny_response': 'Send Response'}
XSS = {'name': 'XSS(102)', 'action': 'Protect and Log', 'deny_response': 'Send Response'}
SQLI = {'name': 'SQLi(101)', 'action': 'Protect with no Log'}
QUIET = {'name': 'Quiet(103)', 'action': 'Allow and Log'}

DEFAULT_TABLE = [GEOIP, XSS, SQLI, QUIET]


class StubClient:
    """Stands in for WaasClient on the applications blueprint."""

    def __init__(self, policies=None, fail_on=None, read_error=None):
        self.policies = DEFAULT_TABLE if policies is None else policies
        self.fail_on = fail_on
        self.read_error = read_error
        self.patched = []

    def get_violation_response_policies(self, app_id):
        self.policy_reads = getattr(self, 'policy_reads', 0) + 1
        if self.read_error:
            raise self.read_error
        return self.policies

    def update_violation_response_policy(self, app_id, policy_name, data):
        if policy_name == self.fail_on:
            raise WaasApiError(f'boom on {policy_name}')
        self.patched.append((policy_name, data))

    # Used only by the security page, which loads more than PoC mode.
    def get_application(self, app_id):
        return {'name': app_id, 'endpoints': {'domains': []}}

    def get_security_config(self, app_id):
        return {'protection_mode': 'Active'}

    def generate_curl_command(self, *a, **kw):
        return 'curl ...'

    def get_logs(self, *a, **kw):
        raise WaasApiError('no logs in tests')


@pytest.fixture
def user(app, db):
    u = User(username='poc-tester', email='poc@example.com', role='user', is_active=True)
    u.set_password('x')
    db.session.add(u)
    db.session.commit()
    return u


@pytest.fixture
def viewer(app, db):
    u = User(username='poc-viewer', email='poc-viewer@example.com', role='viewer', is_active=True)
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


def _login_as(client, u):
    with client.session_transaction() as sess:
        sess['_user_id'] = str(u.id)
        sess['_fresh'] = True
    return client


@pytest.fixture
def logged_in_client(client, user):
    return _login_as(client, user)


def _stub(monkeypatch, stub):
    monkeypatch.setattr('app.routes.applications.WaasClient.from_account', lambda acc: stub)
    return stub


def _enable_url(account, app_id='app-1.example.com'):
    return f'/applications/{account.id}/{app_id}/poc-mode/enable'


def _disable_url(account, app_id='app-1.example.com'):
    return f'/applications/{account.id}/{app_id}/poc-mode/disable'


def _snapshots():
    return ConfigSnapshot.query.filter_by(resource_type='poc_mode_enable').all()


class TestEnable:
    def test_snapshots_prior_state_before_writing(self, logged_in_client, account, monkeypatch):
        stub = _stub(monkeypatch, StubClient())
        logged_in_client.post(_enable_url(account), follow_redirects=True)

        snaps = _snapshots()
        assert len(snaps) == 1
        recorded = snaps[0].payload_before_dict['policies']
        assert [p['name'] for p in recorded] == ['XSS(102)', 'SQLi(101)']
        # Original actions, not the flipped ones — this is what restore replays.
        assert [p['action'] for p in recorded] == ['Protect and Log', 'Protect with no Log']

    def test_flips_only_the_blocking_non_geoip_policies(self, logged_in_client, account, monkeypatch):
        stub = _stub(monkeypatch, StubClient())
        logged_in_client.post(_enable_url(account), follow_redirects=True)

        assert stub.patched == [
            ('XSS(102)', {'action': 'Allow and Log'}),
            ('SQLi(101)', {'action': 'Allow and Log'}),
        ]

    def test_records_the_snapshot_even_when_a_patch_fails(self, logged_in_client, account, monkeypatch):
        _stub(monkeypatch, StubClient(fail_on='SQLi(101)'))
        logged_in_client.post(_enable_url(account), follow_redirects=True)

        snaps = _snapshots()
        assert len(snaps) == 1
        # Both policies recorded, so turning PoC mode off restores the whole set.
        assert [p['name'] for p in snaps[0].payload_before_dict['policies']] == ['XSS(102)', 'SQLi(101)']

    def test_changes_nothing_when_no_policy_is_blocking(self, logged_in_client, account, monkeypatch):
        stub = _stub(monkeypatch, StubClient(policies=[GEOIP, QUIET]))
        resp = logged_in_client.post(_enable_url(account), follow_redirects=True)

        assert resp.status_code == 200
        assert stub.patched == []
        assert _snapshots() == []

    def test_proceeds_and_warns_when_geoip_is_absent(self, logged_in_client, account, monkeypatch):
        stub = _stub(monkeypatch, StubClient(policies=[XSS, SQLI]))
        resp = logged_in_client.post(_enable_url(account), follow_redirects=True)

        assert len(stub.patched) == 2
        assert len(_snapshots()) == 1
        assert b'No GeoIP policy was found on this application, so nothing is enforcing' in resp.data

    def test_warns_when_geoip_is_present_but_not_enforcing(self, logged_in_client, account, monkeypatch):
        geo_off = {'name': 'GeoIP Policy Matched(342)', 'action': 'Allow and Log'}
        _stub(monkeypatch, StubClient(policies=[geo_off, XSS]))
        resp = logged_in_client.post(_enable_url(account), follow_redirects=True)

        assert b'The GeoIP policy is not set to block, so nothing is enforcing' in resp.data
        assert len(_snapshots()) == 1

    def test_does_not_warn_when_geoip_is_enforcing(self, logged_in_client, account, monkeypatch):
        _stub(monkeypatch, StubClient())
        resp = logged_in_client.post(_enable_url(account), follow_redirects=True)

        assert b'nothing is enforcing' not in resp.data

    def test_refuses_when_poc_mode_is_already_on(self, logged_in_client, account, user, monkeypatch):
        ConfigSnapshot.record(
            user_id=user.id, account_id=account.id, app_id='app-1.example.com',
            resource_type='poc_mode_enable',
            payload_before={'policies': [XSS]},
        )
        stub = _stub(monkeypatch, StubClient())
        resp = logged_in_client.post(_enable_url(account), follow_redirects=True)

        assert resp.status_code == 200
        assert stub.patched == []
        assert len(_snapshots()) == 1

    def test_writes_an_audit_entry(self, logged_in_client, account, monkeypatch):
        _stub(monkeypatch, StubClient())
        logged_in_client.post(_enable_url(account), follow_redirects=True)

        assert AuditLog.query.filter_by(action='poc_mode_enable').first() is not None

    def test_rejects_get(self, logged_in_client, account, monkeypatch):
        _stub(monkeypatch, StubClient())
        assert logged_in_client.get(_enable_url(account)).status_code == 405


class TestDisable:
    def test_restores_and_marks_the_snapshot_reverted(self, logged_in_client, account, monkeypatch):
        stub = _stub(monkeypatch, StubClient())
        logged_in_client.post(_enable_url(account), follow_redirects=True)
        stub.patched.clear()

        logged_in_client.post(_disable_url(account), follow_redirects=True)

        assert stub.patched == [
            ('XSS(102)', {'action': 'Protect and Log', 'deny_response': 'Send Response'}),
            ('SQLi(101)', {'action': 'Protect with no Log'}),
        ]
        assert _snapshots()[0].is_reverted is True

    def test_flashes_when_poc_mode_is_not_on(self, logged_in_client, account, monkeypatch):
        stub = _stub(monkeypatch, StubClient())
        resp = logged_in_client.post(_disable_url(account), follow_redirects=True)

        assert resp.status_code == 200
        assert stub.patched == []

    def test_rejects_get(self, logged_in_client, account, monkeypatch):
        _stub(monkeypatch, StubClient())
        assert logged_in_client.get(_disable_url(account)).status_code == 405


class TestPermissions:
    def test_viewer_cannot_enable(self, client, viewer, account, monkeypatch):
        stub = _stub(monkeypatch, StubClient())
        _login_as(client, viewer)
        resp = client.post(_enable_url(account), follow_redirects=True)

        assert resp.status_code == 200
        assert stub.patched == []
        assert _snapshots() == []

    def test_viewer_cannot_disable(self, client, viewer, account, user, monkeypatch):
        ConfigSnapshot.record(
            user_id=user.id, account_id=account.id, app_id='app-1.example.com',
            resource_type='poc_mode_enable', payload_before={'policies': [XSS]},
        )
        stub = _stub(monkeypatch, StubClient())
        _login_as(client, viewer)
        resp = client.post(_disable_url(account), follow_redirects=True)

        assert resp.status_code == 200
        assert stub.patched == []
        assert _snapshots()[0].is_reverted is False

    def test_anonymous_is_redirected_to_login(self, client, account):
        resp = client.post(_enable_url(account))
        assert resp.status_code == 302
        assert '/auth/login' in resp.headers['Location']


class TestSecurityPageCard:
    """The card is now a shell the browser fills from poc_mode_status; the
    on/off/warning behaviour is asserted against that endpoint in
    TestLazyCardEndpoint."""

    def _url(self, account, app_id='app-1.example.com'):
        return f'/applications/{account.id}/{app_id}/security'

    def test_renders_the_card_shell_pointing_at_the_status_endpoint(
            self, logged_in_client, account, monkeypatch):
        _stub(monkeypatch, StubClient())
        resp = logged_in_client.get(self._url(account))

        assert resp.status_code == 200
        assert b'pocModeCard' in resp.data
        assert f'/applications/{account.id}/app-1.example.com/poc-mode/status'.encode() in resp.data

    def test_a_read_only_sharee_gets_the_card_but_no_toggle_forms(
            self, client, db, viewer, user, account, monkeypatch):
        db.session.add(AccountShare(account_id=account.id, user_id=viewer.id,
                                    permission='read', granted_by=user.id))
        db.session.commit()
        _stub(monkeypatch, StubClient())
        _login_as(client, viewer)
        resp = client.get(self._url(account))

        assert resp.status_code == 200
        assert b'pocModeCard' in resp.data
        assert _enable_url(account).encode() not in resp.data
        assert _disable_url(account).encode() not in resp.data

    def test_a_read_only_sharee_status_says_it_cannot_write(
            self, client, db, viewer, user, account, monkeypatch):
        db.session.add(AccountShare(account_id=account.id, user_id=viewer.id,
                                    permission='read', granted_by=user.id))
        db.session.commit()
        _stub(monkeypatch, StubClient())
        _login_as(client, viewer)

        data = client.get(
            f'/applications/{account.id}/app-1.example.com/poc-mode/status').get_json()
        assert data['available'] is True
        assert data['can_write'] is False


class TestStateAfterDisable:
    """The bug this class exists for: revert_snapshot mints a NEW snapshot
    carrying the original resource_type with reverted_at NULL. If PoC mode's
    "am I on?" predicate counts that row, turning PoC mode off leaves the page
    claiming it is still on — and the Off button then re-flips every policy to
    Allow and Log while flashing that it restored them."""

    def test_poc_mode_reads_as_off_after_disable(self, logged_in_client, account, monkeypatch):
        from app.poc_mode import active_snapshot

        _stub(monkeypatch, StubClient())
        logged_in_client.post(_enable_url(account), follow_redirects=True)
        logged_in_client.post(_disable_url(account), follow_redirects=True)

        assert active_snapshot(account.id, 'app-1.example.com') is None

    def test_status_reports_off_again_after_disable(self, logged_in_client, account, monkeypatch):
        _stub(monkeypatch, StubClient())
        logged_in_client.post(_enable_url(account), follow_redirects=True)
        logged_in_client.post(_disable_url(account), follow_redirects=True)

        data = logged_in_client.get(
            f'/applications/{account.id}/app-1.example.com/poc-mode/status').get_json()
        assert data['on'] is False
        assert data['to_change'] == 2

    def test_disable_twice_does_not_re_flip_the_policies(self, logged_in_client, account, monkeypatch):
        stub = _stub(monkeypatch, StubClient())
        logged_in_client.post(_enable_url(account), follow_redirects=True)
        logged_in_client.post(_disable_url(account), follow_redirects=True)
        stub.patched.clear()

        logged_in_client.post(_disable_url(account), follow_redirects=True)
        assert stub.patched == []

    def test_enable_works_again_after_a_full_cycle(self, logged_in_client, account, monkeypatch):
        stub = _stub(monkeypatch, StubClient())
        logged_in_client.post(_enable_url(account), follow_redirects=True)
        logged_in_client.post(_disable_url(account), follow_redirects=True)
        stub.patched.clear()

        logged_in_client.post(_enable_url(account), follow_redirects=True)
        assert stub.patched == [
            ('XSS(102)', {'action': 'Allow and Log'}),
            ('SQLi(101)', {'action': 'Allow and Log'}),
        ]


class TestLazyCardEndpoint:
    """The card's policy read costs ~2s against a real app, so the security
    page must not block on it."""

    def _url(self, account, app_id='app-1.example.com'):
        return f'/applications/{account.id}/{app_id}/poc-mode/status'

    def test_security_page_does_not_read_policies(self, logged_in_client, account, monkeypatch):
        stub = _stub(monkeypatch, StubClient())
        stub.policy_reads = 0
        logged_in_client.get(f'/applications/{account.id}/app-1.example.com/security')
        assert stub.policy_reads == 0

    def test_status_endpoint_reports_off_with_a_count(self, logged_in_client, account, monkeypatch):
        _stub(monkeypatch, StubClient())
        resp = logged_in_client.get(self._url(account))

        assert resp.status_code == 200
        data = resp.get_json()
        assert data['on'] is False
        assert data['to_change'] == 2
        assert data['geoip_status'] == 'enforcing'

    def test_status_endpoint_reports_on(self, logged_in_client, account, monkeypatch):
        _stub(monkeypatch, StubClient())
        logged_in_client.post(_enable_url(account), follow_redirects=True)

        data = logged_in_client.get(self._url(account)).get_json()
        assert data['on'] is True
        assert data['recorded'] == 2
        assert data['enabled_by']

    def test_status_endpoint_reports_a_read_failure(self, logged_in_client, account, monkeypatch):
        _stub(monkeypatch, StubClient(read_error=WaasApiError('policies unavailable')))
        resp = logged_in_client.get(self._url(account))

        assert resp.status_code == 200
        assert resp.get_json()['available'] is False
