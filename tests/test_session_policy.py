"""Tests for Task 4: the browser's session timers derive from the
administered `session_lifetime_minutes` / `session_warning_minutes` values
rather than carrying their own hardcoded copy.

`app` (and therefore `db`) keeps an app context open for the whole test via
`tests/conftest.py`, so `settings.set`/`settings.get` can be called directly
without an explicit `with app.app_context():`.
"""
from datetime import datetime, timedelta
from pathlib import Path

import pytest

from app import settings
from app.forms import ChangePasswordForm, UserEditForm
from app.models import User
from app.settings_registry import REGISTRY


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


def test_lockout_threshold_is_administered(client, db, user):
    settings.set('lockout_threshold', 3)   # 3 is the registered minimum; 2 would fall back to the default
    for _ in range(3):
        client.post('/auth/login', data={'username': user.username, 'password': 'wrong'})
    # A fourth attempt is refused as locked, even with the correct password.
    resp = client.post('/auth/login', data={'username': user.username, 'password': 'x'}, follow_redirects=True)
    html = resp.get_data(as_text=True)
    assert 'Account locked due to too many failed attempts' in html


def test_lockout_duration_is_administered(client, db, user):
    settings.set('lockout_duration_minutes', 1)
    user.failed_login_attempts = 5
    user.last_failed_login = datetime.utcnow() - timedelta(minutes=2)
    db.session.commit()
    # The lockout is older than the configured 1-minute duration, so the
    # correct password lets the user in again.
    resp = client.post('/auth/login', data={'username': user.username, 'password': 'x'}, follow_redirects=True)
    html = resp.get_data(as_text=True)
    assert 'Welcome back' in html
    assert 'Account locked' not in html


def test_password_minimum_is_administered(app, db):
    settings.set('password_min_length', 12)
    with app.test_request_context(method='POST', data={
        'current_password': 'whatever',
        'new_password': 'short1234',
        'new_password_confirm': 'short1234',
    }):
        form = ChangePasswordForm()
        assert not form.validate()


def test_password_minimum_cannot_be_set_below_eight():
    assert REGISTRY['password_min_length'].minimum == 8


def test_password_length_validator_does_not_accumulate_across_instances(app, db):
    # Length(min=...) binds at class-definition time, so each password-
    # setting form appends the administered minimum to its field's
    # validators in __init__. wtforms.Field.__init__ does
    # `self.validators = validators or self.validators` with no copy, so
    # the validators list is the *same object* the class-level
    # UnboundField holds and reuses for every instance. Appending to it in
    # place would grow that shared list by one validator per instantiation
    # for the life of the process; this guards against that regression.
    with app.test_request_context(method='POST', data={
        'email': 'accumulate@example.com',
        'role': 'user',
        'new_password': 'short',
    }):
        validator_counts = []
        error_counts = []
        for _ in range(3):
            form = UserEditForm()
            form.validate()
            validator_counts.append(len(form.new_password.validators))
            error_counts.append(len(form.new_password.errors))

        assert validator_counts == [validator_counts[0]] * 3
        assert error_counts == [1, 1, 1]


def test_reset_password_enforces_administered_minimum(client, db, user):
    # The reset-by-email flow does its own `len(password) < N` check
    # instead of going through a WTForms Length validator, so it needs its
    # own coverage: a password that would have passed the old hard-coded
    # `< 8` literal must still be refused once the administered minimum is
    # raised above it, and the stored password must be left untouched.
    from itsdangerous import URLSafeTimedSerializer
    settings.set('password_min_length', 12)
    token = URLSafeTimedSerializer(client.application.secret_key).dumps(user.id, salt='password-reset')
    resp = client.post(f'/auth/reset-password/{token}', data={
        'password': 'short1234',  # 9 characters: under 12, but not under the old literal 8
        'password_confirm': 'short1234',
    }, follow_redirects=True)
    html = resp.get_data(as_text=True)
    assert 'Password must be at least 12 characters' in html
    db.session.refresh(user)
    assert user.check_password('x')
    assert not user.check_password('short1234')
