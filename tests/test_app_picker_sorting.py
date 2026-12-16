"""Every application picker lists its options sorted by name.

The upstream list endpoints return applications in no useful order, which on
an account with ~400 of them makes a native `<select>` unusable: there is no
position to scroll to and the browser's type-ahead only matches from the
first character. Sorting happens server-side at each of the four sites so it
holds with JavaScript off too.

The fixture deliberately includes an application with an empty name — a
missing `name` must sort as '' rather than raise halfway through a render.
"""
import pytest

from app.models import User, WaasAccount

UNSORTED = [
    {'name': 'zeta.example.com'},
    {'name': 'Alpha.example.com'},
    {'name': 'mid.example.com'},
    {'name': ''},
]
ORDER = ['Alpha.example.com', 'mid.example.com', 'zeta.example.com']


class FakeClient:
    """Stands in for WaasClient for the one call these routes make."""

    def list_applications(self, params=None):
        return {'results': [dict(a) for a in UNSORTED]}


def positions(html, names):
    return [html.index(n) for n in names]


@pytest.fixture
def user(app, db):
    u = User(username='picker-tester', email='picker@example.com', role='user',
             is_active=True)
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
def logged_in_client(client, user):
    with client.session_transaction() as sess:
        sess['_user_id'] = str(user.id)
        sess['_fresh'] = True
    return client


def test_traffic_new_lists_apps_sorted(logged_in_client, account, monkeypatch):
    monkeypatch.setattr('app.routes.traffic.get_client_for_account',
                        lambda account_id: (FakeClient(), account, True))
    resp = logged_in_client.get(f'/traffic/new?account_id={account.id}')
    assert resp.status_code == 200
    found = positions(resp.get_data(as_text=True), ORDER)
    assert found == sorted(found)


def test_traffic_compare_new_lists_apps_sorted(logged_in_client, account, monkeypatch):
    monkeypatch.setattr('app.routes.traffic_compare.get_client_for_account',
                        lambda account_id: (FakeClient(), account, True))
    resp = logged_in_client.get(f'/traffic/compare/new?account_id={account.id}')
    assert resp.status_code == 200
    found = positions(resp.get_data(as_text=True), ORDER)
    assert found == sorted(found)


def test_certificate_upload_lists_apps_sorted(logged_in_client, account, monkeypatch):
    monkeypatch.setattr('app.routes.certificates.WaasClient.from_account',
                        staticmethod(lambda acct: FakeClient()))
    resp = logged_in_client.get(f'/certificates/{account.id}/upload')
    assert resp.status_code == 200
    found = positions(resp.get_data(as_text=True), ORDER)
    assert found == sorted(found)


def test_api_list_applications_returns_sorted_names(logged_in_client, account,
                                                    monkeypatch):
    monkeypatch.setattr('app.routes.applications.get_client_for_account',
                        lambda account_id: (FakeClient(), account, True))
    resp = logged_in_client.get(f'/applications/api/list?account_id={account.id}')
    assert resp.status_code == 200
    names = [a['name'] for a in resp.get_json()['applications']]
    assert names == ['', 'Alpha.example.com', 'mid.example.com', 'zeta.example.com']
