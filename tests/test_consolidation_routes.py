"""Consolidation Advisor blueprint and scan orchestration.

Background greenlets are stubbed out for the route tests. The orchestration
tests exercise `ClientLease` directly, because the invariant it exists for —
one `WaasClient` per concurrent greenlet — is otherwise invisible until it
corrupts a live scan.
"""
import json

import pytest

from app.models import ConsolidationScan, User, WaasAccount


@pytest.fixture
def user(app, db):
    u = User(username='consol-tester', email='ct@example.com', role='user', is_active=True)
    u.set_password('x')
    db.session.add(u)
    db.session.commit()
    return u


@pytest.fixture
def account(app, db, user):
    acc = WaasAccount(user_id=user.id, account_name='Acme WaaS', is_active=True)
    acc.waas_email = 'ops@acme.example.com'
    acc.waas_password = 'secret'
    db.session.add(acc)
    db.session.commit()
    return acc


@pytest.fixture
def api_key_account(app, db, user):
    """Account authenticated by API key, so `from_account` makes no network
    call (the v2 path would attempt a real login)."""
    acc = WaasAccount(user_id=user.id, account_name='Keyed', is_active=True)
    acc.api_key = 'v4-only-key'
    db.session.add(acc)
    db.session.commit()
    return acc


@pytest.fixture
def other_user(app, db):
    u = User(username='stranger', email='s@example.com', role='user', is_active=True)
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


@pytest.fixture
def spawn_stub(monkeypatch):
    calls = []

    def _fake_spawn(fn, *args, **kwargs):
        calls.append((fn.__name__, args, kwargs))

    monkeypatch.setattr(
        'app.routes.consolidation.socketio.start_background_task', _fake_spawn)
    return calls


def make_scan(db, user, account, status=ConsolidationScan.STATUS_COMPLETE,
              session_id='sess-1', result=None):
    scan = ConsolidationScan(user_id=user.id, account_id=account.id,
                             status=status, session_id=session_id)
    if result is not None:
        scan.result = result
    db.session.add(scan)
    db.session.commit()
    return scan


MINIMAL_RESULT = {
    'account_tier': 'legacy',
    'mixed_tiers': False,
    'headline': {'apps_total': 2, 'apps_assessable': 2, 'apps_unassessed': 0,
                 'clusters': 1, 'clusters_infeasible': 0, 'apps_saved_now': 1,
                 'apps_saved_after_upgrade': 0, 'apps_saved_total': 1},
    'sections': [{
        'key': 'mergeable_now', 'title': 'Mergeable on the current license',
        'blurb': 'b', 'apps_saved': 1,
        'clusters': [{
            'names': ['app-a', 'app-b'], 'size': 2, 'apps_saved': 1,
            'over_envelope': False, 'merge_key': 'region eastus2',
            'demand': {'apps': 2, 'domains': 2, 'backends': 1,
                       'rules_needed': 0, 'origin_servers': 1, 'log_servers': 0},
            'tiers': [{'tier': 'legacy', 'label': 'Legacy', 'fits': True, 'detail': 'fits'}],
            'upgrade': None, 'reconciliations': [], 'unknowns': [],
            'evidence': [{'a': 'app-a', 'b': 'app-b', 'factors': [
                {'factor': 'backend', 'label': 'Back-end servers',
                 'kind': 'attractor', 'detail': 'Identical back end'}]}],
        }],
    }],
    'unassessed': [], 'unclustered': [],
    'limitations': ['Only API-readable factors were considered.'],
}


class TestIndex:
    def test_renders_with_no_scans(self, logged_in_client, account):
        resp = logged_in_client.get('/consolidation/')
        assert resp.status_code == 200
        assert b'Consolidation Advisor' in resp.data

    def test_lists_existing_scans(self, logged_in_client, db, user, account):
        make_scan(db, user, account)
        resp = logged_in_client.get('/consolidation/')
        assert resp.status_code == 200
        assert b'Acme WaaS' in resp.data

    def test_requires_login(self, client):
        resp = client.get('/consolidation/', follow_redirects=False)
        assert resp.status_code == 302
        assert '/auth/login' in resp.headers['Location']


class TestShowAllAccounts:
    """Regression: "Show all accounts" could not show all accounts.

    The button linked to the bare index, and the bare index falls back to
    the portal-wide account scope held in the session — so the filter was
    reapplied and the page came back identical. The scope is persistent and
    set from the navbar, so in practice it was always populated and the
    button was dead on every visit. `account_id=all` is the opt-out.
    """

    @pytest.fixture
    def two_accounts(self, db, user, account, api_key_account):
        return account, api_key_account

    def scoped_client(self, logged_in_client, account):
        with logged_in_client.session_transaction() as sess:
            sess['current_account_id'] = account.id
        return logged_in_client

    def history(self, resp):
        """Just the scan-history table.

        The account picker above it lists every account unconditionally, so
        a body-wide assertion cannot tell a filtered history from an
        unfiltered one.
        """
        assert resp.status_code == 200
        return resp.data.split(b'<tbody>')[-1]

    def test_scope_narrows_the_list_by_default(self, logged_in_client, db, user,
                                               two_accounts):
        first, second = two_accounts
        make_scan(db, user, first, session_id='s1')
        make_scan(db, user, second, session_id='s2')

        rows = self.history(
            self.scoped_client(logged_in_client, first).get('/consolidation/'))
        assert b'Acme WaaS' in rows
        assert b'Keyed' not in rows

    def test_all_shows_every_account(self, logged_in_client, db, user, two_accounts):
        first, second = two_accounts
        make_scan(db, user, first, session_id='s1')
        make_scan(db, user, second, session_id='s2')

        client = self.scoped_client(logged_in_client, first)
        rows = self.history(client.get('/consolidation/?account_id=all'))
        assert b'Acme WaaS' in rows
        assert b'Keyed' in rows

    def test_all_does_not_clear_the_portal_wide_scope(self, logged_in_client, db,
                                                      user, two_accounts):
        # Asking this one page for everything must not change what every
        # other page in the portal is scoped to.
        first, _second = two_accounts
        client = self.scoped_client(logged_in_client, first)
        client.get('/consolidation/?account_id=all')
        with client.session_transaction() as sess:
            assert sess['current_account_id'] == first.id

    def test_the_button_target_is_reachable(self, logged_in_client, db, user,
                                            two_accounts):
        # The bug was a dead link, so pin the href the template emits rather
        # than only the route that serves it.
        first, _second = two_accounts
        resp = self.scoped_client(logged_in_client, first).get('/consolidation/')
        assert b'/consolidation/?account_id=all' in resp.data

    def test_a_foreign_account_id_never_enters_the_session_scope(
            self, logged_in_client, db, user, other_user, account):
        foreign = WaasAccount(user_id=other_user.id, account_name='NotYours',
                              is_active=True)
        foreign.api_key = 'k'
        db.session.add(foreign)
        db.session.commit()

        logged_in_client.get(f'/consolidation/?account_id={foreign.id}')
        with logged_in_client.session_transaction() as sess:
            assert sess.get('current_account_id') != foreign.id

    def test_an_owned_account_id_sets_the_scope(self, logged_in_client, account):
        logged_in_client.get(f'/consolidation/?account_id={account.id}')
        with logged_in_client.session_transaction() as sess:
            assert sess['current_account_id'] == account.id


class TestStartScan:
    def test_creates_row_and_spawns_greenlet(self, logged_in_client, account,
                                             spawn_stub, db):
        resp = logged_in_client.post('/consolidation/scan',
                                     data={'account_id': account.id})
        assert resp.status_code == 302
        scan = ConsolidationScan.query.one()
        assert scan.account_id == account.id
        assert scan.status == ConsolidationScan.STATUS_PENDING
        assert spawn_stub[0][0] == 'run_consolidation_scan'

    def test_reuses_a_running_scan_rather_than_doubling_the_api_load(
            self, logged_in_client, account, spawn_stub, db, user):
        running = make_scan(db, user, account,
                            status=ConsolidationScan.STATUS_SCANNING,
                            session_id='already-running')
        resp = logged_in_client.post('/consolidation/scan',
                                     data={'account_id': account.id})
        assert resp.status_code == 302
        assert f'/consolidation/{running.id}/watch' in resp.headers['Location']
        assert ConsolidationScan.query.count() == 1
        assert spawn_stub == []

    def test_rejects_a_foreign_account(self, logged_in_client, account, spawn_stub):
        resp = logged_in_client.post('/consolidation/scan',
                                     data={'account_id': account.id + 9999})
        assert resp.status_code == 302
        assert ConsolidationScan.query.count() == 0
        assert spawn_stub == []

    def test_rejects_an_inactive_account(self, logged_in_client, account,
                                         spawn_stub, db):
        account.is_active = False
        db.session.commit()
        resp = logged_in_client.post('/consolidation/scan',
                                     data={'account_id': account.id})
        assert resp.status_code == 302
        assert ConsolidationScan.query.count() == 0


class TestOwnership:
    def test_another_users_scan_is_not_readable(self, client, db, other_user,
                                                user, account):
        scan = make_scan(db, user, account, result=MINIMAL_RESULT)
        with client.session_transaction() as sess:
            sess['_user_id'] = str(other_user.id)
            sess['_fresh'] = True
        assert client.get(f'/consolidation/{scan.id}/report').status_code == 404
        assert client.get(f'/consolidation/{scan.id}/status').status_code == 404

    def test_another_users_scan_is_not_deletable(self, client, db, other_user,
                                                 user, account):
        scan = make_scan(db, user, account)
        with client.session_transaction() as sess:
            sess['_user_id'] = str(other_user.id)
            sess['_fresh'] = True
        resp = client.post(f'/consolidation/{scan.id}/delete')
        assert resp.status_code == 404
        assert ConsolidationScan.query.count() == 1


class TestWatchAndStatus:
    def test_watch_renders_while_scanning(self, logged_in_client, db, user, account):
        scan = make_scan(db, user, account, status=ConsolidationScan.STATUS_SCANNING)
        resp = logged_in_client.get(f'/consolidation/{scan.id}/watch')
        assert resp.status_code == 200
        assert b'sess-1' in resp.data

    def test_watch_redirects_once_complete(self, logged_in_client, db, user, account):
        scan = make_scan(db, user, account, result=MINIMAL_RESULT)
        resp = logged_in_client.get(f'/consolidation/{scan.id}/watch')
        assert resp.status_code == 302
        assert f'/consolidation/{scan.id}/report' in resp.headers['Location']

    def test_status_reports_progress(self, logged_in_client, db, user, account):
        scan = make_scan(db, user, account, status=ConsolidationScan.STATUS_SCANNING)
        scan.apps_scanned, scan.apps_total = 3, 10
        db.session.commit()
        payload = json.loads(logged_in_client.get(
            f'/consolidation/{scan.id}/status').data)
        assert payload['apps_scanned'] == 3
        assert payload['apps_total'] == 10

    def test_status_carries_the_redirect_when_complete(self, logged_in_client,
                                                       db, user, account):
        scan = make_scan(db, user, account, result=MINIMAL_RESULT)
        payload = json.loads(logged_in_client.get(
            f'/consolidation/{scan.id}/status').data)
        assert payload['redirect_url'].endswith(f'/consolidation/{scan.id}/report')


class TestReportPage:
    def test_renders_a_stored_result(self, logged_in_client, db, user, account):
        scan = make_scan(db, user, account, result=MINIMAL_RESULT)
        resp = logged_in_client.get(f'/consolidation/{scan.id}/report')
        assert resp.status_code == 200
        assert b'app-a' in resp.data
        assert b'Mergeable on the current license' in resp.data

    def test_shows_the_limitations(self, logged_in_client, db, user, account):
        scan = make_scan(db, user, account, result=MINIMAL_RESULT)
        resp = logged_in_client.get(f'/consolidation/{scan.id}/report')
        assert b'Only API-readable factors were considered.' in resp.data

    def test_incomplete_scan_bounces_to_watch(self, logged_in_client, db, user, account):
        scan = make_scan(db, user, account, status=ConsolidationScan.STATUS_SCANNING)
        resp = logged_in_client.get(f'/consolidation/{scan.id}/report')
        assert resp.status_code == 302
        assert 'watch' in resp.headers['Location']

    def test_complete_but_empty_result_says_so(self, logged_in_client, db, user, account):
        # Should be impossible, but rendering an empty page would read as
        # "no candidates found", which is a different claim entirely.
        scan = make_scan(db, user, account)
        resp = logged_in_client.get(f'/consolidation/{scan.id}/report',
                                    follow_redirects=True)
        assert b'stored no result' in resp.data


class TestEndToEndShape:
    """The template must render what `_report_to_dict` actually produces.

    Every other report-page test feeds a hand-written dict, which can drift
    from the serializer without anything failing. This runs the real
    pipeline — facts, clustering, report, serialization — and renders the
    stored result, so a key renamed in `background_tasks._report_to_dict`
    breaks a test instead of breaking the page.
    """

    def _real_result(self):
        from app.background_tasks import _report_to_dict
        from app.consolidation import clustering, report as report_builder
        from tests.consolidation_helpers import make_facts, server, syslog

        facts = [
            # Two apps on one back end: mergeable now, even on Legacy.
            make_facts('shop-a', servers=(server('origin-1'),)),
            make_facts('shop-b', servers=(server('origin-2'),)),
            # Divergent back ends: needs routing rules, so an upgrade.
            make_facts('blog-a', region='westus', servers=(server('origin-3'),)),
            make_facts('blog-b', region='westus', servers=(server('origin-4'),)),
            # Isolated by its SIEM target.
            make_facts('siem-only', log_servers=(syslog('siem.example.com'),)),
            # Could not be read at all.
            make_facts('broken', unassessed=('export: HTTP 500',)),
        ]
        clusters = clustering.build_clusters([f for f in facts if f.is_assessable])
        return _report_to_dict(report_builder.build_report(facts, clusters=clusters))

    def test_real_serialized_report_renders(self, logged_in_client, db, user, account):
        scan = make_scan(db, user, account, result=self._real_result())
        resp = logged_in_client.get(f'/consolidation/{scan.id}/report')
        assert resp.status_code == 200
        body = resp.data.decode()
        assert 'shop-a' in body
        assert 'broken' in body                  # unassessed section
        assert 'Not assessed' in body
        assert 'Limitations of this report' in body

    def test_serialized_sections_match_the_template_contract(self):
        result = self._real_result()
        assert set(result) >= {'account_tier', 'mixed_tiers', 'headline',
                               'sections', 'unassessed', 'unclustered',
                               'limitations'}
        for section in result['sections']:
            assert set(section) == {'key', 'title', 'blurb', 'apps_saved', 'clusters'}
            for cluster in section['clusters']:
                assert set(cluster) == {
                    'names', 'size', 'apps_saved', 'over_envelope', 'merge_key',
                    'demand', 'tiers', 'upgrade', 'reconciliations', 'unknowns',
                    'evidence'}
                assert set(cluster['demand']) == {
                    'apps', 'domains', 'backends', 'rules_needed',
                    'origin_servers', 'log_servers'}

    def test_serialized_result_is_json_round_trippable(self):
        # It is stored through json.dumps on the model; a stray dataclass or
        # datetime would only fail at scan time, on a real account.
        result = self._real_result()
        assert json.loads(json.dumps(result)) == result

    def test_unassessed_app_is_absent_from_every_serialized_cluster(self):
        result = self._real_result()
        for section in result['sections']:
            for cluster in section['clusters']:
                assert 'broken' not in cluster['names']
        assert [u['name'] for u in result['unassessed']] == ['broken']


class TestDelete:
    def test_removes_a_finished_scan(self, logged_in_client, db, user, account):
        scan = make_scan(db, user, account)
        resp = logged_in_client.post(f'/consolidation/{scan.id}/delete')
        assert resp.status_code == 302
        assert ConsolidationScan.query.count() == 0

    def test_refuses_while_running(self, logged_in_client, db, user, account):
        scan = make_scan(db, user, account, status=ConsolidationScan.STATUS_SCANNING)
        logged_in_client.post(f'/consolidation/{scan.id}/delete')
        assert ConsolidationScan.query.count() == 1


class TestV2ListRejectsErrorDocuments:
    """Regression: a 30-application account scanned as zero and the report
    said "no consolidation candidates were found".

    The v2 `/applications/` endpoint answers an account with no v2
    credentials with **HTTP 200** and a body of `{"errors": [...]}` rather
    than a 4xx. `_make_request` sees a success and returns the error
    document; `extract_app_list` finds no `results` key and yields `[]`. The
    caller then reports an empty account as a finished, clean scan.

    An empty success is the most dangerous failure this feature can have,
    because it is indistinguishable from good news.
    """

    def _client(self):
        from app.waas_client import WaasClient
        return WaasClient.__new__(WaasClient)   # no __init__: no app context needed

    def test_error_document_raises_instead_of_looking_empty(self, app):
        from app.waas_client import WaasApiError

        client = self._client()
        client._make_request = lambda *a, **k: {
            'errors': [{'code': 'auth', 'detail': 'not permitted'}]}

        with app.app_context():
            with pytest.raises(WaasApiError) as excinfo:
                client.list_applications_v2()
        assert 'not permitted' in str(excinfo.value) or 'errors' in str(excinfo.value)

    def test_any_body_without_results_is_a_failure(self, app):
        from app.waas_client import WaasApiError

        client = self._client()
        client._make_request = lambda *a, **k: {'detail': 'something else'}

        with app.app_context():
            with pytest.raises(WaasApiError):
                client.list_applications_v2()

    def test_a_genuine_empty_page_is_still_a_success(self, app):
        # count 0 with a results key is a real answer: this account has no
        # applications. It must not be conflated with the error document.
        client = self._client()
        client._make_request = lambda *a, **k: {
            'count': 0, 'next': None, 'previous': None, 'results': []}

        with app.app_context():
            assert client.list_applications_v2()['results'] == []

    def test_a_normal_page_passes_through(self, app):
        client = self._client()
        payload = {'count': 1, 'next': None, 'previous': None,
                   'results': [{'id': 1, 'name': 'app-a'}]}
        client._make_request = lambda *a, **k: payload

        with app.app_context():
            assert client.list_applications_v2() is payload


class TestTruncationIsSurfaced:
    """A second page we never fetched must not pass as the whole account."""

    class _Scan:
        id = 1
        error_message = None

    def test_next_page_sets_a_warning(self):
        from app.background_tasks import _warn_if_truncated

        scan = self._Scan()
        _warn_if_truncated({'count': 120, 'next': 'https://…/?page=2',
                            'results': [{}] * 50}, scan)
        assert scan.error_message and 'first page' in scan.error_message

    def test_short_results_against_count_sets_a_warning(self):
        from app.background_tasks import _warn_if_truncated

        scan = self._Scan()
        _warn_if_truncated({'count': 120, 'next': None, 'results': [{}] * 50}, scan)
        assert scan.error_message is not None

    def test_a_complete_page_is_silent(self):
        from app.background_tasks import _warn_if_truncated

        scan = self._Scan()
        _warn_if_truncated({'count': 17, 'next': None, 'results': [{}] * 17}, scan)
        assert scan.error_message is None


class TestClientLease:
    """One WaasClient per concurrent greenlet — never two at once.

    `_make_request` mutates `session.headers` and `api_key` and only then
    performs network I/O, which yields under gevent. Two greenlets sharing a
    client can therefore interleave between the header write and the send.
    The failure is intermittent and auth-shaped, so it is asserted directly
    rather than left to be discovered on a live account.
    """

    def test_never_hands_the_same_client_to_two_greenlets(self):
        import gevent

        from app.background_tasks import ClientLease

        clients = [f'client-{i}' for i in range(4)]
        lease = ClientLease(clients)
        in_use = set()
        overlaps = []

        def worker():
            with lease.borrow() as client:
                if client in in_use:
                    overlaps.append(client)
                in_use.add(client)
                gevent.sleep(0)  # force a yield while holding the lease
                in_use.discard(client)

        gevent.joinall([gevent.spawn(worker) for _ in range(40)], timeout=10)
        assert overlaps == []

    def test_returns_the_client_even_when_the_body_raises(self):
        from app.background_tasks import ClientLease

        lease = ClientLease(['only-one'])
        with pytest.raises(ValueError):
            with lease.borrow():
                raise ValueError('boom')
        # If the lease leaked, this would block forever.
        with lease.borrow() as client:
            assert client == 'only-one'

    def test_rejects_an_empty_pool(self):
        from app.background_tasks import ClientLease
        with pytest.raises(ValueError):
            ClientLease([])

    def test_more_greenlets_than_clients_still_all_complete(self):
        import gevent

        from app.background_tasks import ClientLease

        lease = ClientLease(['a', 'b'])
        done = []

        def worker(n):
            with lease.borrow():
                gevent.sleep(0)
                done.append(n)

        gevent.joinall([gevent.spawn(worker, i) for i in range(12)], timeout=10)
        assert sorted(done) == list(range(12))


class TestScanOrchestration:
    """The fan-out's handling of partial and failed reads."""

    def test_security_read_that_returns_nothing_is_an_error_not_a_default(self):
        # get_security_config() swallows per-section failures and returns
        # whatever it could read, so {} means every section failed. Treating
        # that as "four sections, all None" would let a wholly unreadable app
        # into a cluster.
        from app.background_tasks import ClientLease, _collect_one_app

        class StubClient:
            def get_application(self, name):
                return {'endpoints': {'domains': ['a.example.com'],
                                      'deployment': {'primary': 'eastus2'}}}

            def get_security_config(self, name):
                return {}

            def get_log_servers(self, name):
                return []

            def list_certificates(self, name):
                return []

            def get_traffic_rules(self, name):
                return []

        collected = {}
        _collect_one_app(ClientLease([StubClient()]), {'name': 'app-a'},
                         {}, collected, lambda _n: None)
        facts = collected['app-a']
        assert not facts.is_assessable
        assert any('security' in reason for reason in facts.unassessed_reasons)

    def test_one_failing_call_does_not_abort_the_others(self):
        from app.background_tasks import ClientLease, _collect_one_app
        from app.waas_client import WaasApiError

        class StubClient:
            def get_application(self, name):
                return {'endpoints': {'domains': ['a.example.com'],
                                      'deployment': {'primary': 'eastus2'}}}

            def get_security_config(self, name):
                return {'protection_mode': 'Active'}

            def get_log_servers(self, name):
                return []

            def list_certificates(self, name):
                raise WaasApiError('HTTP 403')

            def get_traffic_rules(self, name):
                return [{'name': 'r1'}]

        collected = {}
        _collect_one_app(ClientLease([StubClient()]), {'name': 'app-a'},
                         {}, collected, lambda _n: None)
        facts = collected['app-a']
        assert facts.is_assessable          # certificates is only degrading
        assert facts.degraded_reasons
        assert facts.traffic_rules_count == 1

    def test_fanout_clients_are_detached_from_the_account(
            self, app, db, user, api_key_account):
        """Regression: every call in the fan-out failed with "Working outside
        of application context".

        `_make_request` reaches `current_app` *indirectly* — `_ensure_auth`
        reads `self._account.api_key`, a property that decrypts via
        `current_app.config['SECRET_KEY']`. Greenlets do not inherit the app
        context, so a client that still holds its account cannot make a
        single call out there. Grepping `current_app` in waas_client.py does
        not reveal this, which is exactly why it needs a test.
        """
        from app.waas_client import WaasClient

        with app.app_context():
            client = WaasClient.from_account(api_key_account)
            assert client._account is not None
            resolved = client.session.headers.get('Authorization')

            client._account = None  # what run_consolidation_scan does

        # Outside any app context, as a greenlet is: _ensure_auth must be a
        # no-op and the header resolved earlier must survive.
        client._ensure_auth()
        assert client.session.headers.get('Authorization') == resolved

    def test_an_account_bound_client_cannot_authenticate_in_a_greenlet(
            self, app, db, user, api_key_account):
        """The other half of the above: prove the hazard is real, so the
        detachment above is not cargo-culted."""
        import gevent

        from app.waas_client import WaasClient

        with app.app_context():
            client = WaasClient.from_account(api_key_account)

        failures = []

        def worker():
            try:
                client._ensure_auth()
            except Exception as e:  # noqa: BLE001 — that is the point
                failures.append(type(e).__name__)

        gevent.joinall([gevent.spawn(worker)], timeout=5)
        assert failures, 'expected _ensure_auth to fail without an app context'

    def test_site_profile_is_matched_on_the_apps_domains(self):
        from app.background_tasks import _profile_for_app

        profiles = {'a.example.com': {'completed_at': None, 'profile': {}}}
        export = {'endpoints': {'domains': ['https://a.example.com/']}}
        assert _profile_for_app(export, profiles) is profiles['a.example.com']

    def test_no_matching_profile_yields_none(self):
        from app.background_tasks import _profile_for_app

        export = {'endpoints': {'domains': ['other.example.com']}}
        assert _profile_for_app(export, {'a.example.com': {}}) is None
