"""Sizing, certificates, and the assessment the SA actually reads.

Fixtures mirror the shape of the first real export rather than inventing a
convenient one: services carry no hostname, hostnames live in
`website-profile.allowed-domains`, and certificates arrive as base64-wrapped
PEM.
"""
import base64
import datetime

import pytest

from app.migration.capability import NO_EQUIVALENT
from app.migration.parse import parse_export
from app.migration.report import build_report
from app.migration.sizing import build_sizing
from app.migration.tls import (ACTION_REISSUE, ACTION_REPLACE, ACTION_UPLOAD,
                               build_tls, covers, is_address_literal)

NOW = datetime.datetime(2026, 12, 11, tzinfo=datetime.timezone.utc)


# --- fixtures mirroring the real export ------------------------------------

def make_cert(common_name, sans=(), days=365, self_signed=False):
    """A real certificate, base64-wrapped as the appliance stores it."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    issuer = subject if self_signed else x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, 'Test CA')])
    builder = (x509.CertificateBuilder()
               .subject_name(subject).issuer_name(issuer)
               .public_key(key.public_key())
               .serial_number(x509.random_serial_number())
               # Well before expiry, so a negative `days` still yields a valid
               # (if expired) certificate rather than tripping x509's own check.
               .not_valid_before(NOW + datetime.timedelta(days=days - 400))
               .not_valid_after(NOW + datetime.timedelta(days=days)))
    if sans:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.DNSName(s) for s in sans]),
            critical=False)
    cert = builder.sign(key, hashes.SHA256())
    pem = cert.public_bytes(serialization.Encoding.PEM)
    return base64.b64encode(pem).decode()


def inventory_from(entries):
    import json
    return parse_export(json.dumps({'config': entries}).encode())


def service(name, ip, port, kind='HTTPS', cert='', status='On'):
    return {'type': 'services', 'operation': 'CREATE', 'payload': {
        'name': name, 'ip-address': ip, 'port': port, 'type': kind,
        'certificate': cert, 'group': 'g', 'vsite': 'default', 'status': status}}


def profile(domains):
    return {'type': 'website-profile', 'operation': 'EDIT',
            'payload': {'allowed-domains': list(domains), 'mode': 'Active'}}


def certificate(name, blob, exportable='Yes'):
    return {'type': 'certificates', 'operation': 'CREATE', 'payload': {
        'name': name, 'signed_certificate': blob,
        'allow_private_key_export': exportable, 'cert_type': ''}}


# --- sizing ----------------------------------------------------------------

class TestSizing:
    def test_http_and_https_on_one_vip_collapse(self):
        inv = inventory_from([
            service('web-80', '10.0.0.1', '80', 'HTTP'),
            service('web-443', '10.0.0.1', '443', 'HTTPS'),
        ])
        s = build_sizing(inv)
        assert s['ceiling'] == 2
        assert s['floor'] == 1
        assert s['apps_saved'] == 1
        assert s['merges'][0]['ports'] == ['443', '80']

    def test_distinct_vips_do_not_merge(self):
        inv = inventory_from([
            service('a', '10.0.0.1', '443'), service('b', '10.0.0.2', '443')])
        s = build_sizing(inv)
        assert (s['floor'], s['ceiling']) == (2, 2)
        assert s['merges'] == []
        assert any('either way' in n for n in s['notes'])

    def test_services_without_an_ip_do_not_all_merge(self):
        inv = inventory_from([
            service('a', '', '443'), service('b', '', '443')])
        assert build_sizing(inv)['floor'] == 2

    def test_hostnames_come_from_website_profiles(self):
        inv = inventory_from([
            service('web', '10.0.0.1', '443'),
            profile(['a.example.com', 'b.example.com']),
            profile(['b.example.com', 'c.example.com']),
        ])
        s = build_sizing(inv)
        assert s['hostnames'] == ['a.example.com', 'b.example.com', 'c.example.com']

    def test_wildcards_are_flagged_not_normalised(self):
        inv = inventory_from([service('web', '10.0.0.1', '443'),
                              profile(['*.example.com'])])
        s = build_sizing(inv)
        assert s['wildcards'] == ['*.example.com']
        assert any('wildcard' in n for n in s['notes'])

    def test_inactive_services_are_called_out(self):
        inv = inventory_from([service('off', '10.0.0.1', '443', status='Off')])
        assert any('not On' in n for n in build_sizing(inv)['notes'])

    def test_positional_attribution_is_flagged(self):
        """The export names no parent for a website-profile, so the report
        must say hostnames could not be tied to individual services."""
        inv = inventory_from([service('web', '10.0.0.1', '443'),
                              profile(['a.example.com'])])
        assert build_sizing(inv)['positional_attribution'] is True

    def test_empty_export_says_so_rather_than_claiming_zero(self):
        s = build_sizing(inventory_from([]))
        assert s['ceiling'] == 0
        assert any('No services found' in n for n in s['notes'])


# --- certificates ----------------------------------------------------------

class TestCoversSemantics:
    def test_exact_and_case_insensitive(self):
        assert covers('www.example.com', 'WWW.example.com')

    def test_wildcard_matches_one_label_only(self):
        assert covers('*.example.com', 'www.example.com')
        assert not covers('*.example.com', 'a.b.example.com')
        assert not covers('*.example.com', 'example.com')

    def test_sloppy_wildcard_is_a_dropped_dot_not_a_suffix_match(self):
        """Barracuda writes `*sb.example.com` where TLS writes
        `*.sb.example.com`.

        This started as a suffix match — `*sb.example.com` covering
        `foosb.example.com` — which the real export contradicts. There
        `*sb.evolvenxt.com` sits in one allowed-domains list beside
        `centene.sb.evolvenxt.com` and `centeneazure.sb.evolvenxt.com`, with a
        `*.sb.evolvenxt.com` certificate bound to that very service. The
        missing character is a dropped dot.

        The strict reading is also the safe one: a genuine X.509
        `*sb.example.com` has a wildcard that is not the whole leftmost label,
        which RFC 6125 does not match, so reading it as a suffix would claim
        coverage no client would honour.
        """
        assert covers('*sb.example.com', 'www.sb.example.com')
        assert covers('*sb.example.com', '*.sb.example.com')
        assert not covers('*sb.example.com', 'foosb.example.com')

    def test_blank_inputs(self):
        assert not covers('', 'a.example.com')
        assert not covers('*.example.com', '')


class TestTls:
    def _tls(self, entries):
        inv = inventory_from(entries)
        return build_tls(inv, build_sizing(inv), now=NOW)

    def test_missing_private_key_is_the_headline(self):
        r = self._tls([certificate('c1', make_cert('a.example.com'),
                                   exportable='No')])
        assert r['no_private_key'] == ['c1']
        assert r['certificates'][0]['action'] == ACTION_REISSUE
        assert any('allow_private_key_export' in n for n in r['notes'])

    def test_exportable_key_is_ready_to_upload(self):
        r = self._tls([certificate('c1', make_cert('a.example.com'))])
        assert r['certificates'][0]['action'] == ACTION_UPLOAD
        assert r['no_private_key'] == []

    def test_self_signed_needs_replacing(self):
        r = self._tls([certificate('c1', make_cert('a.example.com',
                                                   self_signed=True))])
        assert r['certificates'][0]['action'] == ACTION_REPLACE
        assert r['self_signed'] == ['c1']

    def test_subject_and_sans_are_read(self):
        r = self._tls([certificate('c1', make_cert(
            'a.example.com', sans=['a.example.com', '*.example.com']))])
        cert = r['certificates'][0]
        assert cert['common_name'] == 'a.example.com'
        assert '*.example.com' in cert['sans']

    def test_expiry_is_reported(self):
        r = self._tls([certificate('c1', make_cert('a.example.com', days=10))])
        cert = r['certificates'][0]
        assert cert['days_remaining'] == 10
        assert cert['expired'] is False
        assert r['expiring_soon'] == ['c1']

    def test_expired_certificate(self):
        r = self._tls([certificate('c1', make_cert('a.example.com', days=-5))])
        assert r['expired'] == ['c1']

    def test_unreadable_blob_does_not_crash(self):
        r = self._tls([certificate('c1', 'not-base64-or-pem!!')])
        assert r['certificates'][0]['readable'] is False
        assert r['certificates'][0]['action'] == 'unknown'

    def test_uncovered_hostnames_are_listed(self):
        r = self._tls([
            service('web', '10.0.0.1', '443'),
            profile(['covered.example.com', 'orphan.example.com']),
            certificate('c1', make_cert('covered.example.com')),
        ])
        assert r['uncovered_hostnames'] == ['orphan.example.com']

    def test_full_coverage_says_so(self):
        r = self._tls([
            service('web', '10.0.0.1', '443'),
            profile(['a.example.com']),
            certificate('c1', make_cert('a.example.com')),
        ])
        assert r['uncovered_hostnames'] == []
        assert any('Every configured hostname' in n for n in r['notes'])

    def test_unrecorded_exportability_is_not_assumed(self):
        r = self._tls([certificate('c1', make_cert('a.example.com'),
                                   exportable='')])
        assert r['certificates'][0]['key_exportable_recorded'] is False
        assert any('unknown rather than assuming' in n for n in r['notes'])

    def test_certificate_is_linked_to_the_services_using_it(self):
        r = self._tls([
            service('web-443', '10.0.0.1', '443', cert='c1'),
            certificate('c1', make_cert('a.example.com')),
        ])
        assert r['certificates'][0]['used_by'] == ['web-443']


# --- the assessment --------------------------------------------------------

def auth_entry():
    return {'type': 'authentication', 'operation': 'EDIT',
            'payload': {'authentication-service': 'internal'}}


def ftp_entry(enabled='No'):
    return {'type': 'ftp-security', 'operation': 'EDIT',
            'payload': {'attack-prevention-status': enabled,
                        'allowed-verb-status': 'Yes'}}


def forget_value_distributions(inventory):
    """An inventory as parsed before field value tallies existed.

    Inventories saved by earlier versions are replayed through `rebuild`
    rather than re-parsed — the uploaded file is never stored — so gating has
    to work from the retained structural payloads alone for those.
    """
    for type_info in inventory['types']:
        for field in type_info['fields']:
            field['values'] = None
    return inventory


class TestEnablement:
    """Present on every service is not the same as in use on any of them.

    The appliance writes one `ftp-security` / `authentication` /
    `ocsp-stapling` object per service whether or not the feature is on. A
    report that counts objects called FTP security a blocker on 80 services of
    a real 12.0 export where `attack-prevention-status` read `No` on all 80.
    """

    def test_a_feature_off_everywhere_is_not_a_blocker(self):
        inv = inventory_from([ftp_entry('No') for _ in range(3)])
        r = build_report(inv, now=NOW)
        blockers = next(s for s in r['sections'] if s['key'] == 'blockers')
        assert [f['label'] for f in blockers['findings']] == []
        assert r['headline']['blockers'] == 0

    def test_a_feature_off_everywhere_is_still_reported_as_checked(self):
        inv = inventory_from([ftp_entry('No') for _ in range(3)])
        r = build_report(inv, now=NOW)
        off = {f['type']: f for f in r['not_enabled']}
        assert off['ftp-security']['total_count'] == 3
        assert off['ftp-security']['label'] == 'FTP service security'

    def test_count_is_the_number_of_objects_that_enable_it(self):
        inv = inventory_from([ftp_entry('No'), ftp_entry('No'),
                              ftp_entry('Yes')])
        r = build_report(inv, now=NOW)
        blockers = next(s for s in r['sections'] if s['key'] == 'blockers')
        finding = blockers['findings'][0]
        assert finding['count'] == 1
        assert finding['total_count'] == 3
        assert finding['enabled_source'] == 'values'

    def test_enablement_resolves_from_structural_payloads_when_tallies_are_absent(self):
        inv = forget_value_distributions(
            inventory_from([ftp_entry('No'), ftp_entry('Yes')]))
        r = build_report(inv, now=NOW)
        blockers = next(s for s in r['sections'] if s['key'] == 'blockers')
        finding = blockers['findings'][0]
        assert finding['count'] == 1
        assert finding['enabled_source'] == 'structural'

    def test_an_unreadable_gate_leaves_the_object_count_alone(self):
        """No tally, no retained payloads — say so rather than guess."""
        inv = forget_value_distributions(inventory_from([
            {'type': 'ocsp-stapling', 'operation': 'EDIT',
             'payload': {'ocsp-stapling': 'No'}} for _ in range(4)]))
        r = build_report(inv, now=NOW)
        blockers = next(s for s in r['sections'] if s['key'] == 'blockers')
        finding = next(f for f in blockers['findings']
                       if f['type'] == 'ocsp-stapling')
        assert finding['count'] == 4
        assert finding['enabled_source'] is None

    def test_an_unrecognised_gate_value_counts_as_enabled(self):
        """Over-reporting a gap is recoverable; hiding one is not."""
        inv = inventory_from([ftp_entry('Monitor')])
        r = build_report(inv, now=NOW)
        blockers = next(s for s in r['sections'] if s['key'] == 'blockers')
        assert blockers['findings'][0]['count'] == 1

    def test_a_missing_gate_field_counts_as_enabled(self):
        inv = inventory_from([auth_entry(), auth_entry()])
        r = build_report(inv, now=NOW)
        blockers = next(s for s in r['sections'] if s['key'] == 'blockers')
        assert blockers['findings'][0]['count'] == 2

    def test_an_ungated_type_keeps_its_object_count(self):
        inv = inventory_from([
            {'type': 'security-policies', 'operation': 'EDIT',
             'payload': {'name': f'policy-{i}'}} for i in range(5)])
        r = build_report(inv, now=NOW)
        decisions = next(s for s in r['sections'] if s['key'] == 'decisions')
        finding = next(f for f in decisions['findings']
                       if f['type'] == 'security-policies')
        assert finding['count'] == 5
        assert finding['enabled_source'] is None

    def test_a_disabled_feature_never_leads_the_headline(self):
        inv = inventory_from([service('web', '10.0.0.1', '443')] +
                             [ftp_entry('No') for _ in range(9)])
        r = build_report(inv, now=NOW)
        assert 'FTP' not in (r['headline']['lead'] or '')

    def test_an_unreadable_gate_is_named_as_a_limitation(self):
        inv = forget_value_distributions(inventory_from([
            {'type': 'ocsp-stapling', 'operation': 'EDIT',
             'payload': {'ocsp-stapling': 'No'}}]))
        r = build_report(inv, now=NOW)
        limit = next(l for l in r['limitations'] if 'switched on' in l)
        assert 'OCSP stapling' in limit
        assert 're-upload' in limit.lower()

    def test_no_such_limitation_when_every_gate_was_read(self):
        inv = inventory_from([ftp_entry('Yes')])
        r = build_report(inv, now=NOW)
        assert not [l for l in r['limitations'] if 'switched on' in l]

    def test_the_lead_does_not_claim_a_feature_is_configured_when_unread(self):
        """`is configured on 98 objects` is the sentence everyone quotes."""
        inv = forget_value_distributions(inventory_from(
            [{'type': 'ocsp-stapling', 'operation': 'EDIT',
              'payload': {'ocsp-stapling': 'No'}} for _ in range(98)]))
        lead = build_report(inv, now=NOW)['headline']['lead']
        assert 'OCSP stapling is present on 98 objects' in lead
        assert 'configured' not in lead

    def test_the_lead_still_says_configured_when_the_gate_was_read(self):
        inv = inventory_from([ftp_entry('Yes'), ftp_entry('Yes')])
        lead = build_report(inv, now=NOW)['headline']['lead']
        assert 'is configured on 2 objects' in lead

    def test_a_disabled_feature_is_not_a_native_import_gap(self):
        inv = inventory_from([ftp_entry('No')])
        r = build_report(inv, now=NOW)
        assert 'FTP service security' not in [
            f['label'] for f in r['native_import_gaps']]


class TestReport:
    def test_authentication_leads_the_headline(self):
        inv = inventory_from([service('web', '10.0.0.1', '443'),
                              auth_entry(), auth_entry()])
        r = build_report(inv, now=NOW)
        assert r['headline']['blockers'] >= 1
        assert 'Authentication' in r['headline']['lead']
        assert '2' in r['headline']['lead']

    def test_blockers_section_carries_the_evidence(self):
        inv = inventory_from([auth_entry()])
        r = build_report(inv, now=NOW)
        blockers = next(s for s in r['sections'] if s['key'] == 'blockers')
        finding = blockers['findings'][0]
        assert finding['verdict'] == NO_EQUIVALENT
        assert finding['count'] == 1
        assert finding['edited'] == 1   # EDIT = someone changed it
        assert finding['source']

    def test_appliance_management_never_becomes_a_finding(self):
        inv = inventory_from([
            {'type': 'snmp', 'operation': 'CREATE', 'payload': {'a': 1}},
            {'type': 'vsites', 'operation': 'CREATE', 'payload': {'name': 'd'}},
        ])
        r = build_report(inv, now=NOW)
        assert r['headline']['blockers'] == 0
        assert r['headline']['decisions'] == 0
        assert {q['type'] for q in r['not_applicable']} == {'snmp', 'vsites'}

    def test_learned_objects_never_become_a_finding(self):
        inv = inventory_from([
            {'type': 'parameter-profiles', 'operation': 'CREATE',
             'payload': {'name': f'adaptive_parameter_{i}'}} for i in range(50)])
        r = build_report(inv, now=NOW)
        assert r['headline']['blockers'] == 0
        assert r['headline']['routine'] == 0
        assert r['learned'][0]['count'] == 50

    def test_unmapped_types_are_the_tools_limitation(self):
        inv = inventory_from([
            {'type': 'brand-new-feature', 'operation': 'CREATE',
             'payload': {'a': 1}}])
        r = build_report(inv, now=NOW)
        limit = next(l for l in r['limitations'] if 'capability table' in l)
        assert 'brand-new-feature' in limit
        assert 'gap in the analyzer' in limit

    def test_no_findings_reads_as_clean_not_broken(self):
        r = build_report(inventory_from([service('web', '10.0.0.1', '443')]),
                         now=NOW)
        assert r['headline']['blockers'] == 0
        assert 'No blockers' in r['headline']['lead']

    def test_native_import_gaps_are_collected(self):
        inv = inventory_from([auth_entry()])
        r = build_report(inv, now=NOW)
        assert 'authentication' in [f['type'] for f in r['native_import_gaps']]

    def test_findings_are_ordered_by_weight(self):
        inv = inventory_from(
            [auth_entry()] +
            [{'type': 'ftp-security', 'operation': 'CREATE',
              'payload': {'n': i}} for i in range(5)])
        r = build_report(inv, now=NOW)
        blockers = next(s for s in r['sections'] if s['key'] == 'blockers')
        assert blockers['findings'][0]['type'] == 'ftp-security'  # 5 objects

    def test_certificate_gap_leads_when_there_are_no_blockers(self):
        inv = inventory_from([
            service('web', '10.0.0.1', '443', cert='c1'),
            certificate('c1', make_cert('a.example.com'), exportable='No'),
        ])
        r = build_report(inv, now=NOW)
        assert r['headline']['blockers'] == 0
        assert 'private key' in r['headline']['lead']

    def test_limitations_always_name_what_was_not_seen(self):
        r = build_report(inventory_from([service('w', '10.0.0.1', '443')]),
                         now=NOW)
        assert any('DNS' in l for l in r['limitations'])


class TestBarracudaWildcardAndAddressForms:
    """All three pinned from a real export, where each produced a wrong
    answer before being handled."""

    @pytest.mark.parametrize('configured,cert_name,expected', [
        # Barracuda writes a wildcard without the dot; the certificate writes
        # it with one. Same family, and reporting it uncovered while the
        # matching certificate sat in the same export was the bug.
        ('*evolvenxt.com', '*.evolvenxt.com', True),
        ('*sb.evolvenxt.com', '*.sb.evolvenxt.com', True),
        ('*.evolvenxt.com', '*.evolvenxt.com', True),
        # A wildcard certificate does not cover a more specific wildcard.
        ('*sb.evolvenxt.com', '*.evolvenxt.com', False),
        ('*.a.b.com', '*.b.com', False),
        # Ordinary hostnames keep one-label TLS semantics.
        ('www.evolvenxt.com', '*.evolvenxt.com', True),
        ('a.b.evolvenxt.com', '*.evolvenxt.com', False),
        ('evolvenxt.com', '*.evolvenxt.com', False),
    ])
    def test_wildcard_forms(self, configured, cert_name, expected):
        assert covers(cert_name, configured) is expected

    @pytest.mark.parametrize('value,expected', [
        ('172.30.1.9', True), ('4.249.73.188', True), ('::1', True),
        ('evolvenxt.com', False), ('*.evolvenxt.com', False), ('', False),
    ])
    def test_address_literals_are_recognised(self, value, expected):
        assert is_address_literal(value) is expected

    def test_addresses_do_not_count_as_uncovered_hostnames(self):
        """A real allowed-domains list mixes names and addresses. An address
        needs a different conversation, not a certificate."""
        inventory = {'structural': {'certificates': []}}
        sizing = {'services': [],
                  'hostnames': ['app.example.com', '172.30.1.9', '4.249.73.188']}
        result = build_tls(inventory, sizing)
        assert result['uncovered_hostnames'] == ['app.example.com']
        assert result['address_literals'] == ['172.30.1.9', '4.249.73.188']

    def test_unused_certificates_are_separated_from_the_work(self):
        """An appliance accumulates superseded certificates; counting them
        makes the migration look bigger than it is."""
        inventory = {'structural': {'certificates': [
            {'payload': {'name': 'bound', 'allow_private_key_export': 'Yes',
                         'signed_certificate': ''}},
            {'payload': {'name': 'orphan', 'allow_private_key_export': 'Yes',
                         'signed_certificate': ''}},
        ]}}
        sizing = {'services': [{'name': 'svc', 'certificate': 'bound'}],
                  'hostnames': []}
        result = build_tls(inventory, sizing)
        assert result['count'] == 2
        assert result['in_use_count'] == 1
        assert result['unused'] == ['orphan']
