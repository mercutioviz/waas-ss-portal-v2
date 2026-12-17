"""Tests for Task 4: the browser's session timers derive from the
administered `session_lifetime_minutes` / `session_warning_minutes` values
rather than carrying their own hardcoded copy.

`app` (and therefore `db`) keeps an app context open for the whole test via
`tests/conftest.py`, so `settings.set`/`settings.get` can be called directly
without an explicit `with app.app_context():`.
"""
from pathlib import Path

import pytest

from app import settings
from app.models import User


@pytest.fixture
def user(app, db):
    u = User(username='session-policy-tester', email='session-policy@example.com',
              role='user', is_active=True)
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


def test_body_carries_the_administered_session_values(logged_in_client, db):
    settings.set('session_lifetime_minutes', 123)
    # '/' always redirects (to the dashboard when authenticated, to login
    # otherwise); follow it to reach the rendered page the body tag is on.
    html = logged_in_client.get('/', follow_redirects=True).get_data(as_text=True)
    assert 'data-session-lifetime-minutes="123"' in html


def test_session_attributes_absent_when_anonymous(client, db):
    html = client.get('/auth/login').get_data(as_text=True)
    assert 'data-session-lifetime-minutes' not in html


def test_app_js_has_no_hardcoded_timeout_literals():
    src = Path('app/static/js/app.js').read_text()
    assert 'WARNING_MS = 28' not in src and 'LOGOUT_MS = 30' not in src
