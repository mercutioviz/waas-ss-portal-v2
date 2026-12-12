"""The capability table, and the rules that keep it honest.

This table is curation, not logic, so the tests that matter guard its
*discipline*: every entry cites where its verdict came from, the quiet
verdicts stay quiet, and the types a real export actually contains are all
covered.
"""
import pytest

from app.migration.capability import (CAPABILITIES, CARRIED, LEARNED,
                                      NO_EQUIVALENT, NOT_APPLICABLE, RESHAPED,
                                      QUIET_VERDICTS, UNVERIFIED, VERIFIED,
                                      VERDICT_LABELS, lookup, unmapped_types)

#: Every root type observed in the first real export (16.4MB, 12.3.0.011).
#: Not a sample — the complete set, so a regression in coverage is visible.
REAL_EXPORT_TYPES = (
    'account-lockout-settings', 'action-policies', 'adaptive-profiling',
    'administrator-roles', 'advanced-client-analysis', 'advanced-configuration',
    'advanced-settings', 'appearance', 'application-layer-health-checks',
    'authentication', 'azure-config', 'backup', 'basic-security', 'caching',
    'certificates', 'clickjacking', 'client-profile', 'cloaking',
    'comment-spam', 'compression', 'connection-pooling', 'cookie-security',
    'cookies-and-parameters', 'custom-headers', 'custom-parameter-classes',
    'ddos-policies', 'email-notifications', 'encryption-key',
    'energize-updates', 'exception-heuristics', 'exception-profiling',
    'export-log-filters', 'export-log-settings', 'form-spam',
    'ftp-access-logs', 'ftp-security', 'gdpr-compliance', 'geo-pools',
    'global-acls', 'header-acls', 'http-request-rewrite-rules',
    'http-response-rewrite-rules', 'in-band-health-checks', 'instant-ssl',
    'intercom', 'internal-attack-patterns', 'ip-reputation',
    'json-key-profiles', 'json-profiles', 'json-security-policies',
    'load-balancing', 'location', 'logs-format', 'message-security',
    'network-configuration', 'ng-firewall', 'ocsp-stapling',
    'origin-protection', 'out-of-band-health-checks', 'parameter-profiles',
    'parameter-protection', 'password-policy', 'pattern-mode',
    'protected-data-types', 'protocol-security', 'proxy-server',
    'rate-control-pools', 'referer-spam', 'reports', 'request-limits',
    'response-pages', 'rg-captcha-settings', 'samlsp-service',
    'secure-administration', 'security-policies',
    'self-signed-management-certificate', 'sensitive-parameter-names',
    'servers', 'service-groups', 'services', 'session-identifiers',
    'session-tracking', 'slack-notifications', 'slow-client-attack', 'snmp',
    'ssl-client-authentication', 'ssl-ocsp', 'ssl-policy', 'ssl-security',
    'supply-chain', 'syslog-servers', 'syslog-settings', 'system',
    'tarpit-profile', 'trap-receivers', 'two-factor-auth', 'url-encryption',
    'url-normalization', 'url-policies', 'url-profiles', 'url-protection',
    'vsites', 'waas-account', 'web-interface', 'website-profile',
    'websocket-policies', 'whitelisted-bots',
)


class TestCoverage:
    def test_every_real_export_type_is_mapped(self):
        missing = [t for t in REAL_EXPORT_TYPES if t not in CAPABILITIES]
        assert missing == [], f'unmapped types from the real export: {missing}'

    def test_the_real_export_has_107_types(self):
        """Guards the path-splitting fix: unsplit it would be 441."""
        assert len(REAL_EXPORT_TYPES) == 107

    def test_lookup_returns_none_for_unknown(self):
        """None, not a default verdict — an unmapped type is a hole in this
        table, not a finding about the customer."""
        assert lookup('something-invented') is None

    def test_unmapped_types_reports_them(self):
        types = [{'type': 'services'}, {'type': 'brand-new-thing'},
                 {'type': '(untyped)'}]
        assert unmapped_types(types) == ['brand-new-thing']


class TestDiscipline:
    @pytest.mark.parametrize('cap', CAPABILITIES.values(),
                             ids=lambda c: c.appliance_type)
    def test_every_entry_cites_a_source(self, cap):
        """A verdict without provenance is a guess wearing a lab coat."""
        assert cap.source, f'{cap.appliance_type} has no source'

    @pytest.mark.parametrize('cap', CAPABILITIES.values(),
                             ids=lambda c: c.appliance_type)
    def test_every_entry_has_a_known_verdict(self, cap):
        assert cap.verdict in VERDICT_LABELS

    @pytest.mark.parametrize('cap', CAPABILITIES.values(),
                             ids=lambda c: c.appliance_type)
    def test_entries_with_a_waas_equivalent_are_not_gaps(self, cap):
        if cap.verdict == NO_EQUIVALENT:
            assert not cap.waas or cap.confidence == UNVERIFIED, (
                f'{cap.appliance_type} claims no equivalent but names one')

    def test_key_is_the_appliance_type(self):
        for key, cap in CAPABILITIES.items():
            assert key == cap.appliance_type


class TestTheVerdictsThatMatter:
    """The classifications the report's credibility rests on."""

    def test_authentication_is_a_blocker(self):
        cap = lookup('authentication')
        assert cap.verdict == NO_EQUIVALENT
        assert not cap.native_import
        assert 'ldap_injection' in cap.note, (
            'the note must warn about the misleading grep, since that is how '
            'this gets answered wrongly')

    @pytest.mark.parametrize('name', [
        'samlsp-service', 'saml-services', 'saml-identity-providers',
        'authorization-policies', 'client-certificate-crls',
        'ftp-security', 'ocsp-stapling', 'instant-ssl',
        'websocket-policies', 'supply-chain',
    ])
    def test_confirmed_gaps(self, name):
        assert lookup(name).verdict == NO_EQUIVALENT

    def test_client_certificate_auth_was_downgraded_from_a_gap(self):
        """Corrected after `App | Trusted CA` was finally read.

        `/applications/{appName}/trusted-ca/` takes a CA list with an enable
        flag, which in a reverse proxy exists to validate client
        certificates. The trust anchors carry; only the enforcement detail
        and revocation checking do not. The earlier NO_EQUIVALENT overstated
        the gap by a whole blocker on every export using client certs.
        """
        cap = lookup('ssl-client-authentication')
        assert cap.verdict == RESHAPED
        assert cap.confidence == VERIFIED
        assert 'Trusted CA' in cap.waas
        # Revocation is the part that genuinely does not carry, and the note
        # has to keep saying so or the correction becomes an overcorrection.
        assert 'revocation' in cap.note.lower()
        assert lookup('client-certificate-crls').verdict == NO_EQUIVALENT

    @pytest.mark.parametrize('name', [
        'caching', 'compression', 'load-balancing', 'connection-pooling',
        'internal-attack-patterns', 'custom-parameter-classes',
        # Corrects the development plan, which listed custom attack
        # definitions and trusted hosts among the likely gaps.
        'attack-types', 'attack-patterns', 'trusted-hosts', 'url-acls',
    ])
    def test_features_that_are_not_gaps(self, name):
        """Each of these was assumed to be a gap before the spec was read."""
        assert lookup(name).verdict in (CARRIED, RESHAPED)

    @pytest.mark.parametrize('name', [
        'parameter-profiles', 'url-profiles', 'adaptive-profiling'])
    def test_adaptive_output_is_learned_not_lost(self, name):
        assert lookup(name).verdict == LEARNED

    @pytest.mark.parametrize('name', [
        'network-configuration', 'vsites', 'snmp', 'trap-receivers',
        'administrator-roles', 'backup', 'two-factor-auth', 'password-policy',
        'energize-updates', 'web-interface', 'system',
    ])
    def test_appliance_management_is_never_a_loss(self, name):
        cap = lookup(name)
        assert cap.verdict == NOT_APPLICABLE
        assert cap.verdict in QUIET_VERDICTS

    def test_admin_2fa_is_not_confused_with_the_auth_gap(self):
        """Appliance admin 2FA protects the management UI, not the apps."""
        assert lookup('two-factor-auth').verdict == NOT_APPLICABLE
        assert lookup('authentication').verdict == NO_EQUIVALENT

    def test_services_reshape_rather_than_carry(self):
        """A service is a VIP:port; a WaaS application is a hostname set."""
        assert lookup('services').verdict == RESHAPED

    def test_security_policies_reshape(self):
        cap = lookup('security-policies')
        assert cap.verdict == RESHAPED
        assert 'shared' in cap.note
