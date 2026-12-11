"""Tests for keeping the portal's own URLs on the hostname the visitor used.

These pin a live incident. Typing `/traffic/advisor` without its trailing
slash produced a 308 to `https://portal.waaslab.com/traffic/advisor/` — and
`portal.waaslab.com` resolves to this origin directly rather than to the WaaS
edge, so following the redirect dropped the browser out of WAF and bot
mitigation for the rest of the session. The cause was an absolute `Location`
built from a Host header the edge had rewritten.
"""
import pytest

from app.public_url import join_public, relative_location


class TestRelativeLocation:

    def test_the_rewritten_edge_host_is_stripped(self):
        """The exact header from the incident."""
        assert relative_location('https://portal.waaslab.com/traffic/advisor/',
                                 'portal.waaslab.com') == '/traffic/advisor/'

    def test_query_and_fragment_survive(self):
        assert relative_location(
            'https://portal.waaslab.com/auth/login?next=%2Ftraffic%2F#top',
            'portal.waaslab.com') == '/auth/login?next=%2Ftraffic%2F#top'

    def test_an_already_relative_header_is_left_alone(self):
        assert relative_location('/auth/login?next=%2Fx', 'portal.waaslab.com') is None

    def test_a_different_host_is_never_rewritten(self):
        """A genuine cross-host redirect; relativizing it changes where it goes."""
        assert relative_location('https://api.waas.barracudanetworks.com/x',
                                 'portal.waaslab.com') is None

    def test_host_comparison_ignores_case(self):
        assert relative_location('https://Portal.Waaslab.Com/x',
                                 'portal.waaslab.com') == '/x'

    def test_a_port_must_match_too(self):
        assert relative_location('https://portal.waaslab.com:8443/x',
                                 'portal.waaslab.com') is None
        assert relative_location('https://portal.waaslab.com:8443/x',
                                 'portal.waaslab.com:8443') == '/x'

    def test_a_protocol_relative_path_is_not_turned_into_an_open_redirect(self):
        """`https://host//evil.com` must not become `//evil.com`.

        A browser reads a leading `//` as an authority, so naive stripping
        would manufacture the exact redirect this code exists to prevent.
        """
        assert relative_location('https://portal.waaslab.com//evil.com',
                                 'portal.waaslab.com') is None

    def test_an_empty_path_becomes_root(self):
        assert relative_location('https://portal.waaslab.com',
                                 'portal.waaslab.com') == '/'

    @pytest.mark.parametrize('value', [None, ''])
    def test_no_location_is_not_an_error(self, value):
        assert relative_location(value, 'portal.waaslab.com') is None

    def test_a_missing_request_host_rewrites_nothing(self):
        assert relative_location('https://portal.waaslab.com/x', None) is None


class TestJoinPublic:

    def test_builds_a_link_on_the_public_host(self):
        assert join_public('https://v2.ssportal.waaslab.com',
                           '/auth/reset-password/tok') == \
            'https://v2.ssportal.waaslab.com/auth/reset-password/tok'

    def test_a_trailing_slash_on_the_base_does_not_double(self):
        assert join_public('https://v2.ssportal.waaslab.com/',
                           '/x') == 'https://v2.ssportal.waaslab.com/x'

    def test_an_unconfigured_base_returns_none_so_the_caller_can_fall_back(self):
        assert join_public(None, '/x') is None
        assert join_public('', '/x') is None


class TestRedirectsThroughTheApp:
    """End to end: the hook is installed and fires on a real response."""

    def test_the_canonical_slash_redirect_is_relative(self, client):
        """Werkzeug's 308 for a blueprint index without its trailing slash."""
        resp = client.get('/traffic/advisor', headers={'Host': 'portal.waaslab.com'})
        assert resp.status_code == 308
        assert resp.headers['Location'] == '/traffic/advisor/'

    def test_the_host_header_no_longer_reaches_the_browser(self):
        """Whatever Host arrives, the redirect never names a host at all.

        This is the property that makes the fix immune to the edge's rewrite:
        a relative Location is resolved against the host the *browser* used.
        """
        from app import create_app
        app = create_app('testing')
        with app.test_client() as client:
            for host in ('portal.waaslab.com', 'ssportal.waaslab.com',
                         'v2.ssportal.waaslab.com'):
                resp = client.get('/applications', headers={'Host': host})
                assert resp.status_code == 308
                assert '://' not in resp.headers['Location']

    def test_login_redirects_stay_relative(self, client):
        resp = client.get('/traffic/advisor/', headers={'Host': 'portal.waaslab.com'})
        assert resp.status_code == 302
        assert '://' not in resp.headers['Location']


class TestResetLink:

    @pytest.fixture
    def user(self, app, db):
        from app.models import User

        u = User(username='resetter', email='resetter@example.com',
                 role='user', is_active=True)
        u.set_password('x')
        db.session.add(u)
        db.session.commit()
        return u

    def test_the_reset_email_names_the_public_host_not_the_request_host(
            self, app, db, user):
        """The link outlives the request, so it cannot be relative.

        Built from the request it would read `https://portal.waaslab.com/...`
        — the origin-only name, on a cert that does not cover it.
        """
        from app import mail

        app.config['PUBLIC_BASE_URL'] = 'https://v2.ssportal.waaslab.com'
        with app.test_client() as client:
            with mail.record_messages() as outbox:
                client.post('/auth/forgot-password',
                            data={'email': user.email},
                            headers={'Host': 'portal.waaslab.com'})

        assert outbox, 'no reset email was sent'
        body = outbox[0].body
        assert 'https://v2.ssportal.waaslab.com/auth/reset-password/' in body
        assert 'portal.waaslab.com/auth/reset-password' not in body.replace(
            'v2.ssportal.waaslab.com', 'PUBLIC')
