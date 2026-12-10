"""Route and background-task tests for the Traffic Analysis Advisor.

The pure scoring is covered in `test_traffic_advisor.py`; these pin the
plumbing — ownership, the single-scan guard, the durable report, and the two
ways the scan can quietly produce a wrong answer: an empty application list
read as "no candidates", and a bandwidth payload belonging to another account.
"""
import json

import pytest

from app import db as _db
from app.models import TrafficAdvisorScan, User, WaasAccount
from app.waas_client import WaasApiError


@pytest.fixture
def user(app, db):
    u = User(username='advisor', email='advisor@example.com', role='user',
             is_active=True)
    u.set_password('x')
    db.session.add(u)
    db.session.commit()
    return u


@pytest.fixture
def other_user(app, db):
    u = User(username='stranger', email='stranger@example.com', role='user',
             is_active=True)
    u.set_password('x')
    db.session.add(u)
    db.session.commit()
    return u


@pytest.fixture
def account(app, db, user):
    acc = WaasAccount(user_id=user.id, account_name='Advisor Co', is_active=True)
    acc.api_key = 'v4-key'
    db.session.add(acc)
    db.session.commit()
    return acc


@pytest.fixture
def logged_in(client, user):
    with client.session_transaction() as sess:
        sess['_user_id'] = str(user.id)
        sess['_fresh'] = True
    return client


def make_scan(db, user, account, **kwargs):
    scan = TrafficAdvisorScan(
        user_id=user.id, account_id=account.id,
        session_id=kwargs.pop('session_id', 'sess-1'),
        status=kwargs.pop('status', TrafficAdvisorScan.STATUS_COMPLETE),
        **kwargs)
    db.session.add(scan)
    db.session.commit()
    return scan


class TestIndex:

    def test_requires_login(self, client):
        assert client.get('/traffic/advisor/').status_code in (302, 401)

    def test_lists_the_users_scans(self, app, db, logged_in, user, account):
        make_scan(db, user, account)
        response = logged_in.get('/traffic/advisor/?account_id=all')
        assert response.status_code == 200
        assert b'Advisor Co' in response.data

    def test_states_the_scan_is_read_only(self, app, db, logged_in, account):
        """The page must say so before the button is pressed."""
        response = logged_in.get('/traffic/advisor/')
        assert b'Read-only' in response.data


class TestOwnership:

    def test_another_users_scan_is_not_reachable(self, app, db, client,
                                                 other_user, user, account):
        scan = make_scan(db, user, account)
        with client.session_transaction() as sess:
            sess['_user_id'] = str(other_user.id)
            sess['_fresh'] = True
        assert client.get(f'/traffic/advisor/{scan.id}/report').status_code == 404

    def test_scan_cannot_be_started_for_a_foreign_account(self, app, db, client,
                                                          other_user, account):
        with client.session_transaction() as sess:
            sess['_user_id'] = str(other_user.id)
            sess['_fresh'] = True
        response = client.post('/traffic/advisor/scan',
                               data={'account_id': account.id},
                               follow_redirects=True)
        assert response.status_code == 200
        assert TrafficAdvisorScan.query.count() == 0


class TestStartScan:

    def test_a_running_scan_is_reused(self, app, db, logged_in, user, account):
        """Hundreds of API calls — never start a second on the same account."""
        running = make_scan(db, user, account,
                            status=TrafficAdvisorScan.STATUS_SCANNING)
        response = logged_in.post('/traffic/advisor/scan',
                                  data={'account_id': account.id})
        assert response.status_code == 302
        assert f'/traffic/advisor/{running.id}/watch' in response.location
        assert TrafficAdvisorScan.query.count() == 1

    def test_deactivated_account_is_refused(self, app, db, logged_in, account):
        account.is_active = False
        db.session.commit()
        logged_in.post('/traffic/advisor/scan', data={'account_id': account.id},
                       follow_redirects=True)
        assert TrafficAdvisorScan.query.count() == 0


class TestReport:

    def test_report_is_a_database_read(self, app, db, logged_in, user, account,
                                       monkeypatch):
        """Reopening must never re-run the API calls."""
        def explode(*a, **k):
            raise AssertionError('the report hit the API')
        monkeypatch.setattr('app.waas_client.WaasClient.from_account', explode)

        scan = make_scan(db, user, account)
        scan.result = {
            'account_name': 'Advisor Co', 'window_days': 30,
            'headline': ['one line'],
            'summary': {'bytes_available': False, 'apps_total': 1,
                        'apps_counted': 1, 'apps_unassessed': 0,
                        'total_requests': 10, 'total_bytes': 0,
                        'top_by_bytes': [], 'top_by_requests': [],
                        'pareto_requests': {'count': 1, 'of': 1},
                        'pareto_bytes': None},
            'apps': [], 'tiers': [], 'families': [], 'candidates': [],
            'family_pulls_saved': 0, 'limitations': ['a stated limit'],
        }
        db.session.commit()

        response = logged_in.get(f'/traffic/advisor/{scan.id}/report')
        assert response.status_code == 200
        assert b'one line' in response.data
        assert b'a stated limit' in response.data

    def test_a_full_report_renders(self, app, db, logged_in, user, account):
        """Exercise every section the template has — families, tiers, both
        rankings — against a real document rather than a stub."""
        from app.traffic_advisor import report as report_builder

        apps = {
            f'IR - site{i}.com': {
                'requests': 1_300_000 + i, 'crawler': 1_100_000,
                'googlebot': 2_000, 'googleother': 400, 'not_found': 30_000,
                'static_raw': 100_000, 'json': 1_000, 'media': 0,
                'metered_bytes': 150_000_000_000 + i, 'bad_share': 0.01,
            } for i in range(4)
        }
        apps['heavy'] = {'requests': 86_706, 'crawler': 0, 'googlebot': 0,
                         'googleother': 0, 'not_found': 0, 'static_raw': 0,
                         'json': 0, 'media': 0,
                         'metered_bytes': 229_894_000_000}
        apps['broken'] = {'requests': None, 'error': 'count failed'}

        scan = make_scan(db, user, account)
        scan.result = report_builder.build(apps, {
            'account_name': 'Advisor Co', 'window_days': 30,
            'bytes_available': True})
        db.session.commit()

        response = logged_in.get(f'/traffic/advisor/{scan.id}/report')
        assert response.status_code == 200
        body = response.data.decode()
        assert 'Families' in body
        assert 'representative' in body
        assert 'heavy-responses' in body
        assert 'count failed' in body
        assert 'Top by metered traffic' in body

    def test_an_incomplete_scan_redirects_to_watch(self, app, db, logged_in,
                                                   user, account):
        scan = make_scan(db, user, account,
                         status=TrafficAdvisorScan.STATUS_SCANNING)
        response = logged_in.get(f'/traffic/advisor/{scan.id}/report')
        assert response.status_code == 302
        assert 'watch' in response.location

    def test_status_endpoint_reports_durable_progress(self, app, db, logged_in,
                                                      user, account):
        scan = make_scan(db, user, account,
                         status=TrafficAdvisorScan.STATUS_SCANNING,
                         counts_done=40, counts_total=380, apps_total=95)
        payload = logged_in.get(f'/traffic/advisor/{scan.id}/status').get_json()
        assert payload['counts_done'] == 40
        assert payload['counts_total'] == 380
        assert 'redirect_url' not in payload


class TestBandwidthScoping:
    """`_advisor_bandwidth` must never attribute another account's bytes."""

    def test_no_v2_credentials_is_a_reason_not_an_empty_success(self, app, db,
                                                                account):
        from app.background_tasks import _advisor_bandwidth
        measured, reason = _advisor_bandwidth(account, ['app1'])
        assert measured == {}
        assert 'v2 credentials' in reason

    def test_a_mismatched_payload_is_refused(self, app, db, user, monkeypatch):
        """The failure the scope guard exists for: valid-looking, wrong account."""
        from app import background_tasks

        acc = WaasAccount(user_id=user.id, account_name='V2 Co', is_active=True)
        acc.api_key = 'k'
        acc.waas_email = 'a@example.com'
        acc.waas_password = 'pw'
        db.session.add(acc)
        db.session.commit()

        monkeypatch.setattr(background_tasks.WaasClient, 'from_account',
                            classmethod(lambda cls, a: object()))
        monkeypatch.setattr(
            'app.traffic_hints.fetch_bandwidth_report',
            lambda client, account: ({'someone-elses-app': {'metered_bytes': 5}},
                                     'Other Account'))

        measured, reason = background_tasks._advisor_bandwidth(acc, ['our-app'])
        assert measured == {}
        assert 'different account' in reason
        assert 'Other Account' in reason

    def test_a_matching_payload_is_accepted(self, app, db, user, monkeypatch):
        from app import background_tasks

        acc = WaasAccount(user_id=user.id, account_name='V2 Co', is_active=True)
        acc.api_key = 'k'
        acc.waas_email = 'a@example.com'
        acc.waas_password = 'pw'
        db.session.add(acc)
        db.session.commit()

        monkeypatch.setattr(background_tasks.WaasClient, 'from_account',
                            classmethod(lambda cls, a: object()))
        monkeypatch.setattr(
            'app.traffic_hints.fetch_bandwidth_report',
            lambda client, account: ({'our-app': {'metered_bytes': 5}}, 'Ours'))

        measured, reason = background_tasks._advisor_bandwidth(acc, ['our-app'])
        assert measured == {'our-app': {'metered_bytes': 5}}
        assert reason is None


class TestCountHelper:

    def test_a_failure_returns_a_reason_rather_than_zero(self, app):
        from app.background_tasks import _advisor_count

        class Failing:
            def get_logs(self, *a, **k):
                raise WaasApiError('upstream exploded')

        value, error = _advisor_count(Failing(), 'app', (0, 1), {}, tries=1)
        assert value is None
        assert 'upstream exploded' in error

    def test_a_success_returns_the_count(self, app):
        from app.background_tasks import _advisor_count

        class Working:
            def get_logs(self, *a, **k):
                return {'count': 1234}

        assert _advisor_count(Working(), 'app', (0, 1), {}) == (1234, None)

    def test_a_missing_count_field_is_zero_not_none(self, app):
        """The API omits `count` on an empty result; that is a measured zero."""
        from app.background_tasks import _advisor_count

        class Empty:
            def get_logs(self, *a, **k):
                return {}

        assert _advisor_count(Empty(), 'app', (0, 1), {}) == (0, None)


class TestScanTask:
    """The background task itself, with the API and the pool stubbed out.

    Both tests here exist because of one live failure: progress was written
    to the ORM from inside a greenlet, the expired instance tried to reload,
    there was no app context, and the poisoned session then stopped the error
    handler writing a terminal status — so the row sat in 'scanning' forever.
    """

    @pytest.fixture
    def account(self, app, db, user):
        acc = WaasAccount(user_id=user.id, account_name='Task Co', is_active=True)
        acc.api_key = 'k'
        db.session.add(acc)
        db.session.commit()
        return acc

    def _stub(self, monkeypatch, counts=None, lister=None):
        """Run tasks inline; no gevent, no network."""
        from app import background_tasks as bt

        monkeypatch.setattr(bt, 'ClientLease', lambda clients: _InlineLease())
        monkeypatch.setattr(bt.WaasClient, 'from_account',
                            classmethod(lambda cls, a: _StubClient(lister)))
        monkeypatch.setattr(bt, '_advisor_bandwidth',
                            lambda account, names: ({}, 'no v2 credentials'))
        monkeypatch.setattr('app.overview_dashboard.run_in_pool',
                            lambda tasks, budget, pool_size=4:
                            [t() for t in tasks] and len(tasks))
        if counts is not None:
            monkeypatch.setattr(bt, '_advisor_count', counts)
        monkeypatch.setattr('app.socketio_events.pending_join',
                            lambda sid: _Signal())
        monkeypatch.setattr('app.socketio_events.clear_join_signal',
                            lambda sid: None)

    def test_a_scan_produces_a_durable_report(self, app, db, user, account,
                                              monkeypatch):
        from app.background_tasks import run_traffic_advisor_scan

        self._stub(monkeypatch,
                   counts=lambda client, name, window, fields, tries=2: (500_000, None))
        scan = make_scan(db, user, account, status=TrafficAdvisorScan.STATUS_PENDING,
                         session_id='task-ok')
        run_traffic_advisor_scan(app, scan.id, scan.session_id)

        db.session.refresh(scan)
        assert scan.status == TrafficAdvisorScan.STATUS_COMPLETE
        assert scan.apps_total == 2
        assert scan.counts_done == scan.counts_total
        assert scan.result['summary']['apps_counted'] == 2

    def test_an_empty_application_list_fails_loudly(self, app, db, user, account,
                                                    monkeypatch):
        """"We listed nothing" must never render as "no candidates found"."""
        from app.background_tasks import run_traffic_advisor_scan

        self._stub(monkeypatch, lister={'results': []})
        scan = make_scan(db, user, account, status=TrafficAdvisorScan.STATUS_PENDING,
                         session_id='task-empty')
        run_traffic_advisor_scan(app, scan.id, scan.session_id)

        db.session.refresh(scan)
        assert scan.status == TrafficAdvisorScan.STATUS_ERROR
        assert 'empty' in scan.error_message

    def test_a_mid_scan_explosion_still_reaches_a_terminal_status(
            self, app, db, user, account, monkeypatch):
        from app.background_tasks import run_traffic_advisor_scan

        def boom(*a, **k):
            raise RuntimeError('something flushed badly')

        self._stub(monkeypatch, counts=boom)
        scan = make_scan(db, user, account, status=TrafficAdvisorScan.STATUS_PENDING,
                         session_id='task-boom')
        run_traffic_advisor_scan(app, scan.id, scan.session_id)

        db.session.refresh(scan)
        assert scan.status == TrafficAdvisorScan.STATUS_ERROR
        assert scan.completed_at is not None


class _Signal:
    def wait(self, timeout=None):
        return True


class _InlineLease:
    def borrow(self):
        from contextlib import contextmanager

        @contextmanager
        def _lease():
            yield _StubClient()
        return _lease()


class _StubClient:
    def __init__(self, lister=None):
        self._lister = lister
        self._account = None

    def list_applications(self, params=None):
        if self._lister is not None:
            return self._lister
        return {'results': [{'name': 'app-one'}, {'name': 'app-two'}]}
