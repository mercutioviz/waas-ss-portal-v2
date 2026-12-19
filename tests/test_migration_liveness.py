"""The one part of a migration assessment that touches the network.

Every test here injects `resolve` and `tls`, so the suite never issues a DNS
query or opens a socket. That is not only for speed: a test that reached a real
host would make the suite's behaviour depend on someone else's DNS, and would
quietly send traffic from whatever machine ran it.
"""
import pytest

from app.migration.liveness import (LIVE, NO_DNS, NO_TLS, PRIVATE_ONLY,
                                    build_liveness, check_hostname,
                                    is_probeable)


def resolver(mapping):
    return lambda host: list(mapping.get(host, []))


def tls_stub(mapping, default_issuer='CN=Public CA'):
    def _tls(host, port=443, timeout=5.0):
        entry = mapping.get(host)
        if entry is None:
            return {'ok': True, 'error': '', 'issuer': default_issuer,
                    'subject': f'CN={host}', 'common_name': host, 'sans': [],
                    'not_after': '', 'version': 'TLSv1.3'}
        return entry
    return _tls


def failed_tls(message):
    return {'ok': False, 'error': message, 'issuer': '', 'subject': '',
            'common_name': '', 'sans': [], 'not_after': '', 'version': ''}


class TestProbeable:
    @pytest.mark.parametrize('name,expected', [
        ('app.example.com', True),
        ('*.example.com', False),   # a pattern, not a name
        ('*evolvenxt.com', False),
        ('172.30.1.9', False),      # an address literal
        ('4.249.73.188', False),
        ('', False),
    ])
    def test_only_real_names_are_probed(self, name, expected):
        """Reporting a wildcard as "does not resolve" would be true and
        useless, and would bury the names that really are dead."""
        assert is_probeable(name) is expected


class TestCheckHostname:
    def test_live_name(self):
        entry = check_hostname('app.example.com',
                               resolve=resolver({'app.example.com': ['93.184.216.34']}),
                               tls=tls_stub({}))
        assert entry['status'] == LIVE
        assert entry['public_addresses'] == ['93.184.216.34']

    def test_name_that_does_not_resolve(self):
        entry = check_hostname('gone.example.com', resolve=resolver({}),
                               tls=tls_stub({}))
        assert entry['status'] == NO_DNS
        assert entry['tls'] is None

    def test_private_only_name_is_not_handshaked(self):
        """No point opening a socket to an address WaaS could never use, and
        no reason to send traffic into a customer's internal network."""
        calls = []

        def _tls(host, port=443, timeout=5.0):
            calls.append(host)
            return failed_tls('should not happen')

        entry = check_hostname('internal.example.com',
                               resolve=resolver({'internal.example.com':
                                                 ['172.30.1.9', '10.0.0.1']}),
                               tls=_tls)
        assert entry['status'] == PRIVATE_ONLY
        assert calls == []

    def test_handshake_failure_is_reported_not_raised(self):
        entry = check_hostname(
            'broken.example.com',
            resolve=resolver({'broken.example.com': ['93.184.216.34']}),
            tls=tls_stub({'broken.example.com': failed_tls('timed out')}))
        assert entry['status'] == NO_TLS
        assert entry['tls']['error'] == 'timed out'

    def test_a_name_with_both_private_and_public_addresses_is_live(self):
        entry = check_hostname(
            'split.example.com',
            resolve=resolver({'split.example.com': ['10.0.0.1', '93.184.216.34']}),
            tls=tls_stub({}))
        assert entry['status'] == LIVE


class TestBuildLiveness:
    SIZING = {'hostnames': ['live.example.com', 'gone.example.com',
                            '*.example.com', '172.30.1.9']}

    def _run(self, tls_result=None, resolve_map=None, tls_map=None):
        return build_liveness(
            self.SIZING, tls_result or {'certificates': []},
            resolve=resolver(resolve_map if resolve_map is not None
                             else {'live.example.com': ['93.184.216.34']}),
            tls=tls_stub(tls_map or {}))

    def test_wildcards_and_addresses_are_skipped_not_failed(self):
        result = self._run()
        assert sorted(result['skipped']) == ['*.example.com', '172.30.1.9']
        assert [e['hostname'] for e in result['checked']] == [
            'live.example.com', 'gone.example.com']

    def test_dead_names_are_called_out_as_free_to_drop(self):
        result = self._run()
        assert result['dead'] == ['gone.example.com']
        assert 'cheapest thing to drop' in ' '.join(result['notes'])

    def test_a_foreign_issuer_means_something_else_terminates_tls(self):
        """The finding this check exists for: the appliance holds one
        certificate and a client is served another, so the appliance is not
        the public entry point."""
        result = self._run(
            tls_result={'certificates': [{'issuer': 'CN=GoDaddy, O=GoDaddy'}]},
            tls_map={'live.example.com': {
                'ok': True, 'error': '', 'issuer': 'CN=Azure Front Door CA',
                'subject': 'CN=live.example.com', 'common_name': '',
                'sans': [], 'not_after': '', 'version': 'TLSv1.3'}})
        assert result['foreign_issuers'] == ['Azure Front Door CA']
        notes = ' '.join(result['notes'])
        assert 'terminating TLS' in notes
        assert 'cutover happens there' in notes

    def test_a_matching_issuer_confirms_the_appliance_is_the_entry_point(self):
        result = self._run(
            tls_result={'certificates': [{'issuer': 'CN=Public CA'}]})
        assert result['foreign_issuers'] == []
        assert 'public entry point' in ' '.join(result['notes'])

    def test_no_claim_is_made_when_the_export_has_no_issuers(self):
        """`None`, not False: "we could not compare" and "they differ" are
        opposite statements."""
        result = self._run(tls_result={'certificates': []})
        live = [e for e in result['checked'] if e['status'] == LIVE][0]
        assert live['issuer_matches_export'] is None
        assert result['foreign_issuers'] == []

    def test_the_hostname_count_is_capped(self):
        names = [f'h{i}.example.com' for i in range(60)]
        result = build_liveness({'hostnames': names}, {'certificates': []},
                                resolve=resolver({}), tls=tls_stub({}),
                                max_hostnames=5)
        assert len(result['checked']) == 5
        assert result['truncated'] is True
        assert result['total_names'] == 60

    def test_the_absence_of_http_is_stated_in_the_report(self):
        """Said out loud because it is the difference between this and a
        scan, and the reader should not have to take it on trust."""
        assert 'no HTTP request was made' in ' '.join(self._run()['notes'])

    def test_the_user_agent_is_recorded(self):
        result = build_liveness(self.SIZING, {'certificates': []},
                                resolve=resolver({}), tls=tls_stub({}),
                                user_agent='WaaS Support Portal Agent')
        assert result['user_agent'] == 'WaaS Support Portal Agent'

    def test_no_hostnames_makes_no_claim(self):
        result = build_liveness({'hostnames': []}, {'certificates': []},
                                resolve=resolver({}), tls=tls_stub({}))
        assert result['checked'] == []
        assert 'No resolvable hostnames' in ' '.join(result['notes'])


class TestPurity:
    def test_liveness_does_not_import_flask(self):
        """The UA is passed in as a value; see app/probe_identity.py."""
        import pathlib
        source = pathlib.Path('app/migration/liveness.py').read_text()
        assert 'import flask' not in source
        assert 'from flask' not in source
