"""What three 10.x exports taught the analyser.

Every payload below is the real shape observed in exports from firmware
10.0.1.011, 10.1.0.007 and 10.1.1.015 — the field names, the spellings and the
macro are copied, not invented. The first export this feature ever saw was
12.3, and each of these cases made it report something false rather than
something incomplete, which is the distinction worth testing.
"""
import json

import pytest

from app.migration.fields import field, is_recorded, text, truthy
from app.migration.parse import parse_export
from app.migration.report import build_report
from app.migration.sizing import build_sizing, is_macro, resolve_macro
from app.migration.tls import build_tls


def export(entries, system_ip='10.0.230.30', version='10.1.0.007'):
    return json.dumps({
        'Metadata': {'Firmware Version': version, 'Hostname': 'barracuda',
                     'System IP Address': system_ip, 'Serial Number': '1340449'},
        'config': entries,
    }).encode()


def entry(type_, payload, parent=None, operation='CREATE'):
    e = {'type': type_, 'operation': operation, 'payload': payload}
    if parent:
        e['parent'] = parent
    return e


# Real 10.x service: the VIP is a macro, not an address.
def service(name, port='443', type_='HTTPS', certificate=None):
    payload = {'name': name, 'app-id': name, 'ip-address': 'bwaf::SYSTEM_IP',
               'port': port, 'type': type_, 'status': 'On', 'group': 'default',
               'vsite': 'default', 'mask': '255.255.255.0',
               'address-version': 'IPv4'}
    if certificate:
        payload['certificate'] = certificate
    return entry('services', payload, parent='/restapi/v3')


class TestSystemIpMacro:
    """`bwaf::SYSTEM_IP` is every 10.x service's ip-address."""

    def test_the_macro_is_recognised(self):
        assert is_macro('bwaf::SYSTEM_IP')
        assert is_macro('BWAF::system_ip')
        assert not is_macro('10.0.0.1')
        assert not is_macro('')

    def test_it_resolves_from_the_metadata_system_ip(self):
        assert resolve_macro('bwaf::SYSTEM_IP', '10.0.230.30') == '10.0.230.30'

    def test_an_unknown_macro_is_left_alone_not_invented(self):
        assert resolve_macro('bwaf::SOMETHING_ELSE', '10.0.0.1') == \
            'bwaf::SOMETHING_ELSE'
        assert resolve_macro('bwaf::SYSTEM_IP', '') == 'bwaf::SYSTEM_IP'

    def test_services_resolve_their_vip_from_metadata(self):
        inv = parse_export(export([service('a'), service('b', port='80',
                                           type_='HTTP')]))
        sizing = build_sizing(inv)
        assert [s['ip'] for s in sizing['services']] == ['10.0.230.30'] * 2
        assert all(s['ip_is_macro'] for s in sizing['services'])
        assert not any(s['ip_unresolved_macro'] for s in sizing['services'])
        # They really do share one address, so merging is correct here.
        assert sizing['floor'] == 1
        assert sizing['ceiling'] == 2

    def test_an_unresolvable_macro_never_merges_services(self):
        """Four services reading the same macro collapsed into one
        application, understating the count a customer gets billed for."""
        raw = json.dumps({
            'Metadata': {'Firmware Version': '10.1.0.007'},   # no System IP
            'config': [service('a'), service('b'), service('c'), service('d')],
        }).encode()
        sizing = build_sizing(parse_export(raw))
        assert all(s['ip_unresolved_macro'] for s in sizing['services'])
        assert sizing['floor'] == 4
        assert sizing['ceiling'] == 4


class TestContentRules:
    """Where hostnames and back ends live when 12.3's places are empty."""

    RULE = {'name': 'Parent', 'app-id': 'Parent', 'status': 'On',
            'host-match': 'parentstaging.afcyptest.com', 'url-match': '/*',
            'extended-match': '*', 'extended-match-sequence': '1000',
            'web-firewall-policy': 'default', 'mode': 'Passive'}

    RULE_SERVER = {'name': 'ParentServer', 'identifier': 'Hostname',
                   'hostname': 'nlb-temp-0cc.elb.us-gov-west-1.amazonaws.com',
                   'ip-address': '10.0.220.15', 'port': '8443',
                   'status': 'In Service', 'address-version': 'IPv4'}

    def _inventory(self):
        return parse_export(export([
            service('AWS_SSO', port='9122'),
            # An empty allowed-domains is the 10.x norm, not a corner case.
            entry('website-profile', {'allowed-domains': [], 'mode': 'Passive',
                                      'use-profile': 'Yes'},
                  parent='/restapi/v3/services/AWS_SSO'),
            entry('content-rules', self.RULE,
                  parent='/restapi/v3/services/AWS_SSO'),
            entry('content-rule-servers', self.RULE_SERVER,
                  parent='/restapi/v3/services/AWS_SSO/content-rules/Parent'),
        ]))

    def test_hostnames_come_from_host_match_when_profiles_are_empty(self):
        """Reading only allowed-domains reported zero hostnames for every
        10.x appliance, and licensing then concluded everything fit."""
        sizing = build_sizing(self._inventory())
        assert sizing['hostnames'] == ['parentstaging.afcyptest.com']
        assert sizing['hostname_count'] == 1

    def test_a_wildcard_host_match_is_not_a_hostname(self):
        rule = dict(self.RULE, **{'host-match': '*'})
        inv = parse_export(export([service('a'),
                                   entry('content-rules', rule,
                                         parent='/restapi/v3/services/a')]))
        assert build_sizing(inv)['hostnames'] == []

    def test_content_rule_servers_are_origins(self):
        """One export has these and no `servers` at all, so the report said
        'no back-end servers found' for an appliance that has one."""
        inv = self._inventory()
        result = build_report(inv)
        reach = result['reachability']
        assert reach['origin_count'] == 1
        origin = reach['origins'][0]
        assert origin['via_content_rule'] is True
        # `identifier: Hostname` means the operator configured a name, and a
        # name is a different migration question from an address.
        assert origin['address'] == self.RULE_SERVER['hostname']
        assert origin['kind'] == 'hostname'

    def test_an_ip_identified_rule_server_is_classified_as_an_address(self):
        payload = {'name': 'testserver', 'identifier': 'IP Address',
                   'ip-address': '10.5.1.4', 'hostname': '', 'port': '443',
                   'status': 'In Service'}
        inv = parse_export(export([
            service('a'),
            entry('content-rule-servers', payload,
                  parent='/restapi/v3/services/a')]))
        reach = build_report(inv)['reachability']
        assert reach['origins'][0]['address'] == '10.5.1.4'
        assert reach['blocking'] is True


class TestTenXCertificates:
    """12.3 keeps server certs under `certificates`; 10.x keeps the CA trust
    store there and the server certs somewhere else entirely."""

    SELF_SIGNED = {'name': 'Staging_AFCYP', 'common-name': 'staging.afcyptest.com',
                   'san-certificate': ['DNS:staging.afcyptest.com'],
                   'expiry': 'Apr  8 19:07:19 2030 GMT', 'key-type': 'RSA',
                   'key-size': '2048', 'allow-private-key-export': 'Yes',
                   'country-code': 'US', 'state': 'Texas', 'city': 'Austin'}

    SIGNED_NO_KEY = {'name': 'AFCYP_TEST', 'common-name': 'cac.afcyptest.com',
                     'expiry': 'Apr 30 19:15:03 2021 GMT', 'key-type': 'RSA',
                     'allow-private-key-export': 'No', 'serial': '1281663420',
                     'auto-renew-cert': 'Yes', 'services': 'No Service'}

    TRUSTED_CA = {'name': 'IT-CA', 'category': 'trusted', 'content': 'bm90LWEtcGVt'}

    def _tls(self, entries, services=()):
        inv = parse_export(export(list(services) + entries))
        return build_tls(inv, build_sizing(inv))

    def test_the_trust_store_is_not_counted_as_server_certificates(self):
        """One export carries 25 of these. Reporting '25 certificates, 0
        bound to a service' is both wrong and alarming."""
        result = self._tls([entry('certificates', dict(self.TRUSTED_CA,
                                                       name=f'CA{i}'))
                            for i in range(25)])
        assert result['count'] == 0
        assert result['trusted_ca_count'] == 25
        notes = ' '.join(result['notes'])
        assert 'not server certificates' in notes
        assert 'not migration work' in notes

    def test_server_certificates_are_found_in_the_10x_types(self):
        result = self._tls([
            entry('self-signed-certificate', self.SELF_SIGNED),
            entry('signed-certificate', self.SIGNED_NO_KEY),
        ])
        assert result['count'] == 2
        assert sorted(c['name'] for c in result['certificates']) == \
            ['AFCYP_TEST', 'Staging_AFCYP']

    def test_the_dashed_private_key_field_is_read(self):
        """The whole point of fields.field(): 12.3 writes
        allow_private_key_export, 10.x writes allow-private-key-export, and
        reading one spelling made the other generation report every
        certificate as 'not recorded' — the most consequential field here."""
        result = self._tls([entry('signed-certificate', self.SIGNED_NO_KEY)])
        cert = result['certificates'][0]
        assert cert['key_exportable_recorded'] is True
        assert cert['key_exportable'] is False
        assert result['no_private_key'] == ['AFCYP_TEST']
        assert 'most expensive surprise' in ' '.join(result['notes'])

    def test_declared_metadata_is_read_when_there_is_no_pem_blob(self):
        """10.x describes certificates in fields rather than storing PEM.
        That is the normal case there, not a parse failure."""
        result = self._tls([entry('self-signed-certificate', self.SELF_SIGNED)])
        cert = result['certificates'][0]
        assert cert['common_name'] == 'staging.afcyptest.com'
        assert cert['sans'] == ['staging.afcyptest.com']
        assert cert['expires'] == '2030-04-08'
        assert cert['expired'] is False
        assert cert['self_signed'] is True

    def test_an_expired_declared_certificate_is_still_reported_expired(self):
        result = self._tls([entry('signed-certificate', self.SIGNED_NO_KEY)])
        assert result['certificates'][0]['expired'] is True
        assert result['expired'] == ['AFCYP_TEST']

    def test_a_declared_certificate_is_not_filed_as_unreadable(self):
        result = self._tls([entry('self-signed-certificate', self.SELF_SIGNED)])
        assert result['certificates'][0]['action'] != 'unknown'

    def test_binding_to_a_service_is_case_insensitive(self):
        result = self._tls(
            [entry('self-signed-certificate', self.SELF_SIGNED)],
            services=[service('web', certificate='staging_afcyp')])
        assert result['certificates'][0]['used_by'] == ['web']
        assert result['in_use_count'] == 1


class TestFieldSpellings:
    """The helper that makes all of the above possible."""

    @pytest.mark.parametrize('key', [
        'allow_private_key_export', 'allow-private-key-export',
        'Allow Private Key Export', 'ALLOW-PRIVATE-KEY-EXPORT',
    ])
    def test_every_spelling_reads_the_same(self, key):
        assert truthy({key: 'Yes'}, 'allow_private_key_export') is True
        assert is_recorded({key: 'No'}, 'allow_private_key_export') is True

    def test_an_empty_value_is_not_a_statement(self):
        """"Set to No" and "not stated" are different findings."""
        assert is_recorded({'allow-private-key-export': ''},
                           'allow_private_key_export') is False
        assert is_recorded({'allow-private-key-export': '  '},
                           'allow_private_key_export') is False

    def test_false_and_zero_are_statements(self):
        assert is_recorded({'flag': False}, 'flag') is True
        assert is_recorded({'flag': 0}, 'flag') is True

    def test_text_never_returns_a_container(self):
        assert text({'a': ['x']}, 'a') == ''
        assert text({'a': {'b': 1}}, 'a') == ''
        assert text({'a': 7}, 'a') == '7'

    def test_alternative_names_are_tried_in_order(self):
        assert field({'app-id': 'b'}, 'name', 'app_id') == 'b'
        assert field({'name': 'a', 'app-id': 'b'}, 'name', 'app_id') == 'a'
        assert field({}, 'name', default='fallback') == 'fallback'


class TestEndToEndOnTenX:
    def test_a_10x_export_produces_a_coherent_report(self):
        inv = parse_export(export([
            service('AWS_SSO', port='9122', certificate='Staging_AFCYP'),
            entry('website-profile', {'allowed-domains': []},
                  parent='/restapi/v3/services/AWS_SSO'),
            entry('content-rules', TestContentRules.RULE,
                  parent='/restapi/v3/services/AWS_SSO'),
            entry('content-rule-servers', TestContentRules.RULE_SERVER,
                  parent='/restapi/v3/services/AWS_SSO/content-rules/Parent'),
            entry('self-signed-certificate', TestTenXCertificates.SELF_SIGNED),
            entry('certificates', TestTenXCertificates.TRUSTED_CA),
            entry('saml-services', {'name': 'TEST1'}),
            entry('authorization-policies', {'host': 'staging.afcyptest.com',
                                             'url': '/', 'allowed-groups': []}),
        ]))
        result = build_report(inv)

        assert result['headline']['blockers'] >= 2          # SAML + authz
        assert result['sizing']['hostname_count'] == 1
        assert result['tls']['count'] == 1
        assert result['tls']['trusted_ca_count'] == 1
        assert result['reachability']['origin_count'] == 1
        # Nothing in a 10.x export should be unmapped any more.
        assert result['limitations'] == [] or all(
            'unmapped' not in item.lower() for item in result['limitations'])
