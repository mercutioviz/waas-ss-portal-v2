"""Tests for v2 account scoping.

The behaviour under test exists because a v2 login lands on the user's
*default* account, which is not necessarily the account the portal row's v4
API key reaches. Choosing wrong is silent: the v2 API answers for the wrong
account with `200` and `count: 0` rather than with an error, so a 95-app
account reads as empty.

Three layers, tested separately:

  - `app/v2_scope.py`      — pure choice, no network
  - `WaasClient`           — the `account_id` login field and token scope
  - `app/routes/accounts`  — the choice is recorded and stale tokens dropped
"""
import base64
import json

import pytest

from app import v2_scope
from app.models import User, WaasAccount
from app.waas_client import WaasApiError, WaasClient


def v2_token(acc_id, signature='sig'):
    """A token shaped like the real thing: base64 claims, then a signature."""
    claims = base64.urlsafe_b64encode(
        json.dumps({'acc_id': acc_id, 'user_id': 1, 'expiration': 99}).encode()
    ).decode().rstrip('=')
    return f'{claims}.{signature}'


ACCOUNTS = [
    {'id': 10911848, 'name': 'CCC (default account)'},
    {'id': 10796345, 'name': 'API Healthcare'},
    {'id': 10968467, 'name': 'Cumulus Media'},
]


# --------------------------------------------------------------------------
# app/v2_scope.py — the choice
# --------------------------------------------------------------------------

class TestChooseAccount:

    def test_no_accounts_chooses_nothing(self):
        chosen, reason = v2_scope.choose_account([])
        assert chosen is None
        assert reason == v2_scope.NO_ACCOUNTS

    def test_single_account_with_nothing_to_check_against(self):
        def explode(_):                     # must not be called
            raise AssertionError('probed with nothing to compare against')

        chosen, reason = v2_scope.choose_account(
            [ACCOUNTS[0]], expected_names=None, names_for=explode)
        assert chosen == ACCOUNTS[0]
        assert reason == v2_scope.BY_ONLY

    def test_single_account_is_still_checked_when_it_can_be(self):
        chosen, reason = v2_scope.choose_account(
            [ACCOUNTS[0]], expected_names={'app'}, names_for=lambda i: {'app'})
        assert chosen == ACCOUNTS[0]
        assert reason == v2_scope.BY_OVERLAP

    def test_the_only_account_can_still_be_the_wrong_one(self):
        """Live case: a row's 9 apps against a shared login's unrelated 17.

        One account on the login is not evidence that it is *this* row's
        account, and there is nothing to switch to — so the answer is "no
        usable v2 account here", which `scope_matches` then keeps enforcing.
        """
        chosen, reason = v2_scope.choose_account(
            [ACCOUNTS[0]],
            expected_names={f'demo-app-{i}' for i in range(9)},
            names_for=lambda i: {f'other-app-{j}' for j in range(17)})
        assert chosen is None
        assert reason == v2_scope.NO_MATCH

    def test_describe_distinguishes_the_single_account_no_match(self):
        text = v2_scope.describe(None, v2_scope.NO_MATCH,
                                 expected_count=9, candidate_count=1)
        assert 'only account' in text
        assert 'unchanged' in text

    def test_picks_the_account_whose_apps_overlap(self):
        """The point of the whole module: evidence, not position."""
        holdings = {
            10911848: set(),                       # the default — empty
            10796345: {'unrelated.example'},
            10968467: {'CORP - CumulusMedia.com', 'IR - SweetDeals.com'},
        }
        chosen, reason = v2_scope.choose_account(
            ACCOUNTS, current_account_idx=0,
            expected_names={'CORP - CumulusMedia.com', 'DEN - xtracker'},
            names_for=holdings.get)
        assert chosen['id'] == 10968467
        assert reason == v2_scope.BY_OVERLAP

    def test_a_single_shared_name_is_enough(self):
        chosen, _ = v2_scope.choose_account(
            ACCOUNTS, expected_names={'only-one-match'},
            names_for=lambda i: {'only-one-match'} if i == 10796345 else {'other'})
        assert chosen['id'] == 10796345

    def test_default_account_is_probed_first(self):
        order = []

        def record(account_id):
            order.append(account_id)
            return {'shared'}

        v2_scope.choose_account(ACCOUNTS, current_account_idx=2,
                                expected_names={'shared'}, names_for=record)
        assert order[0] == 10968467

    def test_out_of_range_index_falls_back_to_first(self):
        chosen, _ = v2_scope.choose_account(ACCOUNTS, current_account_idx=99)
        assert chosen['id'] == 10911848

    def test_no_api_key_uses_the_logins_default(self):
        """With nothing to cross-check, the login's own default beats index 0."""
        chosen, reason = v2_scope.choose_account(
            ACCOUNTS, current_account_idx=2, expected_names=None, names_for=None)
        assert chosen['id'] == 10968467
        assert reason == v2_scope.BY_DEFAULT

    def test_no_overlap_anywhere_chooses_nothing(self):
        """Never fall back to a default we have positive evidence against."""
        chosen, reason = v2_scope.choose_account(
            ACCOUNTS, expected_names={'absent'}, names_for=lambda i: {'something-else'})
        assert chosen is None
        assert reason == v2_scope.NO_MATCH

    def test_a_failing_probe_does_not_abort_the_others(self):
        def flaky(account_id):
            if account_id == 10911848:
                raise RuntimeError('500 from the API')
            return {'wanted'}

        chosen, reason = v2_scope.choose_account(
            ACCOUNTS, expected_names={'wanted'}, names_for=flaky)
        assert chosen['id'] == 10796345
        assert reason == v2_scope.BY_OVERLAP

    def test_empty_probe_result_is_not_a_match(self):
        chosen, reason = v2_scope.choose_account(
            ACCOUNTS, expected_names={'wanted'}, names_for=lambda i: set())
        assert chosen is None
        assert reason == v2_scope.NO_MATCH

    def test_probe_count_is_capped(self):
        probed = []
        many = [{'id': i, 'name': f'acct {i}'} for i in range(50)]
        v2_scope.choose_account(many, expected_names={'x'},
                                names_for=lambda i: probed.append(i) or set(),
                                max_probes=3)
        assert len(probed) == 3

    def test_describe_names_the_no_match_case(self):
        text = v2_scope.describe(None, v2_scope.NO_MATCH,
                                 expected_count=95, candidate_count=5)
        assert '95' in text and '5' in text
        assert 'unchanged' in text


# --------------------------------------------------------------------------
# WaasClient — the login field and token scope
# --------------------------------------------------------------------------

class TestTokenScope:

    def test_reads_the_account_out_of_a_token(self):
        assert WaasClient.v2_token_account_id(v2_token(10968467)) == '10968467'

    @pytest.mark.parametrize('bad', [None, '', 'not-a-token', 'a.b.c', '!!!.sig'])
    def test_unreadable_token_is_unknown_not_a_match(self, bad):
        assert WaasClient.v2_token_account_id(bad) is None


class TestV2LoginAccountId:
    """`account_id` is undocumented and the exact spelling matters."""

    def _capture(self, monkeypatch):
        sent = {}

        class Response:
            status_code, reason, ok = 200, 'OK', True

            def json(self):
                return {'key': v2_token(42), 'expiry': 123}

        def fake_post(url, data=None, headers=None, timeout=None):
            sent['url'] = url
            sent['data'] = data
            return Response()

        monkeypatch.setattr('app.waas_client.requests.post', fake_post)
        return sent

    def test_account_id_is_sent_when_given(self, app, monkeypatch):
        sent = self._capture(monkeypatch)
        with app.app_context():
            WaasClient.v2_login('a@example.com', 'pw', account_id=10968467)
        assert sent['data']['account_id'] == '10968467'

    def test_account_id_is_omitted_when_not_given(self, app, monkeypatch):
        sent = self._capture(monkeypatch)
        with app.app_context():
            WaasClient.v2_login('a@example.com', 'pw')
        assert 'account_id' not in sent['data']


class TestResolveV2Token:
    """A cached token must not outlive a change of account."""

    @pytest.fixture
    def account(self, app, db):
        user = User(username='scoper', email='scope@example.com',
                    role='user', is_active=True)
        user.set_password('x')
        db.session.add(user)
        db.session.commit()
        acc = WaasAccount(user_id=user.id, account_name='Scoped', is_active=True)
        acc.waas_email = 'a@example.com'
        acc.waas_password = 'pw'
        db.session.add(acc)
        db.session.commit()
        return acc

    def _no_network(self, monkeypatch, token='fresh'):
        calls = []

        def fake_login(email, password, base_url_v2=None, account_id=None):
            calls.append(account_id)
            return (token if isinstance(token, str) else token(account_id)), 1 << 40

        monkeypatch.setattr(WaasClient, 'v2_login', staticmethod(fake_login))
        return calls

    def test_valid_token_for_the_right_account_is_reused(self, app, db, account, monkeypatch):
        account.waas_account_id = '10968467'
        account.v2_auth_token = v2_token(10968467)
        account.v2_token_expiry = 1 << 40
        db.session.commit()
        calls = self._no_network(monkeypatch)

        assert WaasClient._resolve_v2_token(account) == v2_token(10968467)
        assert calls == []

    def test_token_scoped_to_another_account_is_replaced(self, app, db, account, monkeypatch):
        """The case the fix exists for: waas_account_id moved, token did not."""
        account.waas_account_id = '10968467'
        account.v2_auth_token = v2_token(10911848)     # the old, wrong account
        account.v2_token_expiry = 1 << 40
        db.session.commit()
        calls = self._no_network(monkeypatch, token=lambda i: v2_token(int(i)))

        token = WaasClient._resolve_v2_token(account)
        assert calls == ['10968467']
        assert WaasClient.v2_token_account_id(token) == '10968467'

    def test_login_is_scoped_to_the_recorded_account(self, app, db, account, monkeypatch):
        account.waas_account_id = '10968467'
        db.session.commit()
        calls = self._no_network(monkeypatch)

        WaasClient._resolve_v2_token(account)
        assert calls == ['10968467']

    def test_without_a_recorded_account_the_default_is_requested(self, app, db, account, monkeypatch):
        calls = self._no_network(monkeypatch)
        WaasClient._resolve_v2_token(account)
        assert calls == [None]

    def test_unreadable_cached_token_is_left_alone(self, app, db, account, monkeypatch):
        """Unknown scope is not a mismatch — don't re-login on every call."""
        account.waas_account_id = '10968467'
        account.v2_auth_token = 'opaque-token'
        account.v2_token_expiry = 1 << 40
        db.session.commit()
        calls = self._no_network(monkeypatch)

        assert WaasClient._resolve_v2_token(account) == 'opaque-token'
        assert calls == []


# --------------------------------------------------------------------------
# The verify route
# --------------------------------------------------------------------------

class TestVerifyRecordsScope:

    @pytest.fixture
    def account(self, app, db):
        user = User(username='verifier', email='verify@example.com',
                    role='user', is_active=True)
        user.set_password('x')
        db.session.add(user)
        db.session.commit()
        acc = WaasAccount(user_id=user.id, account_name='Multi', is_active=True)
        acc.api_key = 'v4-key'
        acc.waas_email = 'a@example.com'
        acc.waas_password = 'pw'
        acc.waas_account_id = '10911848'               # the wrong one, as recorded
        acc.v2_auth_token = v2_token(10911848)
        acc.v2_token_expiry = 1 << 40
        db.session.add(acc)
        db.session.commit()
        return acc

    @pytest.fixture
    def logged_in(self, client, account):
        with client.session_transaction() as sess:
            sess['_user_id'] = str(account.user_id)
            sess['_fresh'] = True
        return client

    def _patch(self, monkeypatch, holdings):
        monkeypatch.setattr(WaasClient, 'from_account',
                            classmethod(lambda cls, acc: cls(api_key='v4-key')))
        monkeypatch.setattr(WaasClient, 'verify_account',
                            lambda self: {'accounts': ACCOUNTS, 'current_account_idx': 0})
        monkeypatch.setattr(WaasClient, 'list_applications',
                            lambda self, params=None: {
                                'results': [{'name': 'CORP - CumulusMedia.com'}]})
        monkeypatch.setattr(WaasClient, 'v2_login',
                            staticmethod(lambda e, p, base_url_v2=None, account_id=None:
                                         (v2_token(int(account_id)), 1 << 40)))
        monkeypatch.setattr(
            WaasClient, 'list_applications_v2',
            lambda self: {'results': [
                {'name': n} for n in
                holdings.get(WaasClient.v2_token_account_id(self.api_key), [])]})

    def test_records_the_matching_account_not_the_first(self, app, db, account,
                                                        logged_in, monkeypatch):
        self._patch(monkeypatch, {
            '10911848': [],
            '10796345': ['unrelated'],
            '10968467': ['CORP - CumulusMedia.com'],
        })
        response = logged_in.post(f'/accounts/{account.id}/verify',
                                  follow_redirects=True)
        assert response.status_code == 200
        db.session.refresh(account)
        assert account.waas_account_id == '10968467'

    def test_the_stale_token_is_dropped(self, app, db, account, logged_in, monkeypatch):
        self._patch(monkeypatch, {'10968467': ['CORP - CumulusMedia.com']})
        logged_in.post(f'/accounts/{account.id}/verify', follow_redirects=True)
        db.session.refresh(account)
        assert account.v2_auth_token is None
        assert account.v2_token_expiry is None

    def test_no_match_leaves_the_recorded_account_alone(self, app, db, account,
                                                        logged_in, monkeypatch):
        self._patch(monkeypatch, {})          # nothing holds the app
        response = logged_in.post(f'/accounts/{account.id}/verify',
                                  follow_redirects=True)
        assert response.status_code == 200
        db.session.refresh(account)
        assert account.waas_account_id == '10911848'
        assert account.v2_auth_token == v2_token(10911848)
