"""Every application picker lists its options sorted by name.

The upstream list endpoints return applications in no useful order, which on
an account with ~400 of them makes a native `<select>` unusable: there is no
position to scroll to and the browser's type-ahead only matches from the
first character. Sorting happens server-side at each of the four sites so it
holds with JavaScript off too.

The fixture deliberately includes an application with an empty name — a
missing `name` must sort as '' rather than raise halfway through a render.
"""
import json

import pytest

from app.models import ConfigTemplate, Feature, User, WaasAccount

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


# --- the markup contract with filter-select.js ---------------------------
#
# The widget enhances `select[data-filter-select]` and nothing else, so the
# attribute is the whole hook-up. Asserted on rendered pages because a select
# that loses it degrades silently: the page still works, it just goes back to
# being a 400-option scroll.


@pytest.fixture
def config_template(app, db, user):
    t = ConfigTemplate(user_id=user.id, name='Baseline Hardening',
                       config_data=json.dumps({'protection_mode': 'block'}))
    db.session.add(t)
    db.session.commit()
    return t


@pytest.fixture
def feature(app, db, user):
    f = Feature(user_id=user.id, name='Block Bad Bots', category='security',
                config_data=json.dumps({'bot': True}))
    db.session.add(f)
    db.session.commit()
    return f


def select_markup(html, select_id):
    """The opening <select> tag carrying the given id."""
    at = html.index(f'id="{select_id}"')
    return html[html.rindex('<select', 0, at):html.index('>', at) + 1]


def test_traffic_new_app_select_is_filterable(logged_in_client, account, monkeypatch):
    monkeypatch.setattr('app.routes.traffic.get_client_for_account',
                        lambda account_id: (FakeClient(), account, True))
    html = logged_in_client.get(
        f'/traffic/new?account_id={account.id}').get_data(as_text=True)
    assert 'data-filter-select' in select_markup(html, 'appSelect')


def test_compare_new_app_select_is_filterable(logged_in_client, account, monkeypatch):
    monkeypatch.setattr('app.routes.traffic_compare.get_client_for_account',
                        lambda account_id: (FakeClient(), account, True))
    html = logged_in_client.get(
        f'/traffic/compare/new?account_id={account.id}').get_data(as_text=True)
    assert 'data-filter-select' in select_markup(html, 'appSelect')


def test_certificate_upload_app_select_is_filterable(logged_in_client, account,
                                                     monkeypatch):
    monkeypatch.setattr('app.routes.certificates.WaasClient.from_account',
                        staticmethod(lambda acct: FakeClient()))
    html = logged_in_client.get(
        f'/certificates/{account.id}/upload').get_data(as_text=True)
    assert 'data-filter-select' in select_markup(html, 'app_name')


def test_template_view_app_selects_are_filterable(logged_in_client, account,
                                                  config_template):
    html = logged_in_client.get(
        f'/templates/{config_template.id}').get_data(as_text=True)
    assert 'data-filter-select' in select_markup(html, 'applyApp')
    assert 'data-filter-select' in select_markup(html, 'compareApp')
    # Both pickers are rebuilt by JS once an account is chosen; without the
    # refresh call they would keep offering the previous account's apps. The
    # page routes both through one syncPicker() helper, so assert each picker
    # reaches it rather than counting the refresh call itself.
    assert 'waasFilterSelect.refresh' in html
    assert 'syncPicker(appSelect)' in html
    assert 'syncPicker(compareAppSelect)' in html


def test_feature_view_app_select_is_filterable(logged_in_client, account, feature):
    html = logged_in_client.get(f'/raw-configs/{feature.id}').get_data(as_text=True)
    assert 'data-filter-select' in select_markup(html, 'applyApp')
    assert 'waasFilterSelect.refresh' in html


def test_pages_load_filter_select_js(logged_in_client):
    html = logged_in_client.get('/', follow_redirects=True).get_data(as_text=True)
    assert 'js/filter-select.js' in html
