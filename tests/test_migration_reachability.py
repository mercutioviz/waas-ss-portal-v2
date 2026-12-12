"""Can WaaS reach these origins?

Derived entirely from addresses in the export — no DNS query, nothing
contacted. These tests pin that, because the moment this module starts
resolving names it stops being safe to run on a config before an engagement
exists.
"""
import json

import pytest

from app.migration.parse import parse_export
from app.migration.reachability import (HOSTNAME, LOOPBACK, PRIVATE, PUBLIC,
                                        UNKNOWN, build_reachability,
                                        classify_address)
from app.migration.report import build_report
from app.migration.sizing import build_sizing, parent_target


def inventory_from(entries):
    return parse_export(json.dumps({'config': entries}).encode())


def server(name, ip='', hostname='', port='443'):
    return {'type': 'servers', 'operation': 'CREATE', 'payload': {
        'name': name, 'ip-address': ip, 'hostname': hostname,
        'port': port, 'status': 'In Service'}}


def service(name, ip, port='443'):
    return {'type': 'services', 'operation': 'CREATE', 'payload': {
        'name': name, 'ip-address': ip, 'port': port, 'type': 'HTTPS',
        'status': 'On'}}


class TestClassifyAddress:
    @pytest.mark.parametrize('addr', [
        '172.30.3.7',      # the real test unit's back end
        '10.0.0.1', '192.168.1.1', '172.16.5.5',
        '100.64.0.1',      # carrier-grade NAT
        'fd00::1',         # unique local
    ])
    def test_private_ranges(self, addr):
        assert classify_address(addr) == PRIVATE

    @pytest.mark.parametrize('addr', ['8.8.8.8', '93.184.216.34', '2606:4700::1'])
    def test_public_ranges(self, addr):
        assert classify_address(addr) == PUBLIC

    @pytest.mark.parametrize('addr', ['203.0.113.5', '198.51.100.1'])
    def test_documentation_ranges_are_not_routable(self, addr):
        """`is_private` calls these private and `is_global` calls them not
        global; either way a cloud service cannot reach them."""
        assert classify_address(addr) == PRIVATE

    @pytest.mark.parametrize('addr', ['127.0.0.1', '169.254.1.1', '0.0.0.0', '::1'])
    def test_loopback_and_link_local(self, addr):
        assert classify_address(addr) == LOOPBACK

    def test_hostname_is_not_resolved(self):
        """Resolving would mean a DNS query for a customer's internal name."""
        assert classify_address('origin.internal.example.com') == HOSTNAME

    @pytest.mark.parametrize('value', ['', None, '   ', 'not an address'])
    def test_unclassifiable(self, value):
        assert classify_address(value) == UNKNOWN


class TestBuildReachability:
    def _reach(self, entries):
        inv = inventory_from(entries)
        return build_reachability(inv, build_sizing(inv))

    def test_private_origins_are_blocking(self):
        r = self._reach([server('app1', '172.30.3.7'),
                         server('app2', '172.30.3.8')])
        assert r['blocking'] is True
        assert len(r['unreachable']) == 2
        note = ' '.join(r['notes'])
        assert 'cannot route' in note
        assert 'prerequisite' in note

    def test_public_origins_still_warn_about_the_firewall(self):
        r = self._reach([server('app1', '8.8.8.8')])
        assert r['blocking'] is False
        assert any('reject everything else' in n for n in r['notes'])

    def test_named_origins_are_reported_as_unchecked(self):
        r = self._reach([server('app1', hostname='origin.example.com')])
        assert len(r['named']) == 1
        assert any('no DNS query is made' in n for n in r['notes'])

    def test_mixed_estate(self):
        r = self._reach([server('a', '172.30.3.7'), server('b', '8.8.8.8')])
        assert len(r['unreachable']) == 1
        assert len(r['public']) == 1

    def test_private_vips_are_noted_separately(self):
        """A private VIP is normal for an appliance; it is the question of
        what sits in front of it that matters."""
        r = self._reach([service('web', '172.30.1.8'),
                         server('a', '8.8.8.8')])
        assert len(r['private_vips']) == 1
        assert any('public entry point' in n for n in r['notes'])

    def test_no_servers_says_so(self):
        r = self._reach([service('web', '10.0.0.1')])
        assert r['origin_count'] == 0
        assert any('could not be assessed' in n for n in r['notes'])

    def test_ip_is_preferred_over_hostname(self):
        r = self._reach([server('a', ip='172.30.3.7', hostname='x.example.com')])
        assert r['origins'][0]['kind'] == PRIVATE


class TestHeadlineOrdering:
    """The lead is chosen by consequence, not section order."""

    def test_capability_blocker_outranks_unreachable_origin(self):
        inv = inventory_from([
            {'type': 'authentication', 'operation': 'EDIT',
             'payload': {'authentication-service': 'internal'}},
            server('a', '172.30.3.7'),
        ])
        r = build_report(inv)
        assert 'Authentication' in r['headline']['lead']

    def test_unreachable_origin_leads_when_there_are_no_blockers(self):
        inv = inventory_from([service('web', '10.0.0.1'),
                              server('a', '172.30.3.7')])
        r = build_report(inv)
        assert r['headline']['blockers'] == 0
        assert 'private addresses' in r['headline']['lead']
        assert r['headline']['origins_unreachable'] == 1

    def test_reachability_is_not_counted_among_blockers(self):
        """It is a prerequisite, not a capability gap. Inflating the blocker
        count with it would make the two kinds of problem indistinguishable."""
        inv = inventory_from([server('a', '172.30.3.7')])
        r = build_report(inv)
        assert r['headline']['blockers'] == 0
        assert r['reachability']['blocking'] is True


class TestParentAttribution:
    """`parent` is on every config entry in a real export, and it is the only
    thing tying a back end — or a website-profile's hostnames — to a service.
    One export is not enough to pin the syntax, so the matcher works on the
    last path segment and these tests pin that tolerance deliberately."""

    @pytest.mark.parametrize('parent', [
        '/services/WEB-P-01-443',
        'services/WEB-P-01-443',
        '/vsites/default/services/WEB-P-01-443',
        'WEB-P-01-443',
        '/services/WEB-P-01-443/',
        '/services/web-p-01-443',
    ])
    def test_every_plausible_parent_syntax_resolves(self, parent):
        assert parent_target(parent) == 'web-p-01-443'

    @pytest.mark.parametrize('parent', [None, '', '   ', '/', '///'])
    def test_absent_parent_is_empty_not_an_error(self, parent):
        assert parent_target(parent) == ''

    def test_origins_are_grouped_under_their_service(self):
        inventory = {'structural': {'servers': [
            {'parent': '/services/web-443',
             'payload': {'name': 'origin-a', 'ip-address': '172.30.3.5'}},
            {'parent': '/services/other',
             'payload': {'name': 'origin-b', 'ip-address': '172.30.3.6'}},
        ]}}
        sizing = {'services': [{'name': 'web-443', 'ip': '10.0.0.1'}]}
        result = build_reachability(inventory, sizing)
        by_name = {o['name']: o['service'] for o in result['origins']}
        assert by_name['origin-a'] == 'web-443'
        # Names a service not in this export: left blank, never guessed.
        assert by_name['origin-b'] == ''

    def test_a_missing_parent_does_not_lose_the_verdict(self):
        """Grouping is the only thing an unresolvable parent costs."""
        inventory = {'structural': {'servers': [
            {'payload': {'name': 'origin', 'ip-address': '172.30.3.5'}}]}}
        result = build_reachability(inventory, {'services': []})
        assert result['origins'][0]['service'] == ''
        assert result['blocking'] is True
