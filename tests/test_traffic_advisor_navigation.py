"""The ways a user can reach the Traffic Advisor.

A feature nobody can click is a feature nobody has. The advisor shipped with
no entry point at all, so these pin the four that were added — each of which
is a hardcoded `url_for` in a template that would otherwise rot silently the
next time the blueprint moves.
"""
import pytest

from app.models import User, WaasAccount


@pytest.fixture
def user(app, db):
    u = User(username='nav', email='nav@example.com', role='user', is_active=True)
    u.set_password('x')
    db.session.add(u)
    db.session.commit()
    return u


@pytest.fixture
def account(app, db, user):
    acc = WaasAccount(user_id=user.id, account_name='Nav Co', is_active=True)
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


ADVISOR_URL = '/traffic/advisor/'


class TestNavbar:

    def test_the_observability_menu_links_to_the_advisor(self, logged_in):
        html = logged_in.get('/traffic/').get_data(as_text=True)
        assert f'href="{ADVISOR_URL}"' in html

    def test_it_sits_above_traffic_analysis_not_below(self, logged_in):
        """Menu order is the only thing saying the advisor comes first."""
        html = logged_in.get('/traffic/').get_data(as_text=True)
        menu = html[html.index('Observability'):]
        assert menu.index('Traffic Advisor') < menu.index('Traffic Analysis')

    def test_the_advisor_marks_the_observability_menu_active(self, logged_in):
        """`ep.startswith('traffic.')` does not match `traffic_advisor.index`.

        The parent dropdown needs its own clause or it goes un-highlighted
        on every advisor page.
        """
        html = logged_in.get(ADVISOR_URL).get_data(as_text=True)
        dropdown = html[html.index('Observability') - 400:html.index('Observability')]
        assert 'dropdown-toggle active' in dropdown

    def test_the_command_palette_lists_it(self, logged_in):
        html = logged_in.get('/traffic/').get_data(as_text=True)
        assert 'signpost-split' in html
        assert f'"{ADVISOR_URL}"' in html or f"'{ADVISOR_URL}'" in html


class TestTrafficPageButton:

    def test_the_traffic_index_offers_the_advisor(self, logged_in):
        html = logged_in.get('/traffic/').get_data(as_text=True)
        assert f'href="{ADVISOR_URL}"' in html

    def test_new_analysis_stays_the_only_primary_button(self, logged_in):
        """Two primary buttons would make the user choose before they knew
        the difference, so the advisor is deliberately the outline one."""
        html = logged_in.get('/traffic/').get_data(as_text=True)
        # Anchor on the page heading, not the breadcrumb of the same name,
        # and stop at the blurb that follows the button row.
        start = html.index('<h2 class="mb-0"><i class="bi bi-graph-down-arrow">')
        header = html[start:html.index('<p class="text-muted">', start)]
        assert 'btn btn-outline-primary' in header
        assert header.count('btn btn-primary') == 1
        assert header.index('btn btn-outline-primary') < header.index('btn btn-primary')


class TestAppPickerHint:

    def test_the_application_picker_points_at_the_advisor(
            self, logged_in, account, monkeypatch):
        """The highest-value link: answered where the question is asked.

        This picker lists every application on the account — ~100 on a large
        one — and nothing about it says which is worth hours of pull.
        """
        from app.routes import traffic

        monkeypatch.setattr(
            traffic, 'get_client_for_account',
            lambda account_id: (_StubClient(), account, 'owner'))

        html = logged_in.get(
            f'/traffic/new?account_id={account.id}').get_data(as_text=True)
        assert 'Not sure which?' in html
        assert f'href="{ADVISOR_URL}"' in html


class _StubClient:
    def list_applications(self, params=None):
        return {'results': [{'name': 'app-one'}, {'name': 'app-two'}]}
