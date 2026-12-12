"""Tier arithmetic for a migrating appliance.

The limits themselves are `app/consolidation/license.py`'s and are tested
there; what is tested here is the translation from appliance objects into a
`Demand`, and the one finding that reverses everybody's assumption — that
Advanced is tighter than Legacy, so an upgrade can stop an application fitting.
"""
import pytest

from app.consolidation.license import (TIER_ADVANCED, TIER_LEGACY,
                                       TIER_PREMIUM)
from app.migration.licensing import build_licensing
from app.migration.sizing import build_sizing


def inventory(services, servers=(), profiles=()):
    structural = {
        'services': [{'name': s['name'], 'parent': '/restapi/v3',
                      'payload': s} for s in services],
        'servers': [{'name': s['payload']['name'], 'parent': s['parent'],
                     'payload': s['payload']} for s in servers],
        'website-profile': list(profiles),
    }
    return {'structural': structural,
            'envelope': {'entry_keys': ['operation', 'parent', 'payload', 'type']}}


def service(name, ip, port='443'):
    return {'name': name, 'ip-address': ip, 'port': port, 'type': 'HTTPS',
            'status': 'On'}


def server(name, parent_service, ip):
    return {'parent': f'/restapi/v3/services/{parent_service}',
            'payload': {'name': name, 'ip-address': ip, 'port': '443'}}


def profile(parent_service, domains):
    return {'parent': f'/restapi/v3/services/{parent_service}',
            'payload': {'allowed-domains': list(domains)}}


def licensing_for(inv):
    return build_licensing(inv, build_sizing(inv))


class TestTierFit:
    def test_eleven_hostnames_breaks_advanced_but_not_legacy(self):
        """The real finding, from a real appliance: one service carrying 11
        hostnames fits Legacy's 30-domain cap and breaches Advanced's 10."""
        domains = [f'host{i}.example.com' for i in range(11)]
        inv = inventory([service('web', '10.0.0.1')],
                        [server('origin', 'web', '172.30.3.5')],
                        [profile('web', domains)])
        result = licensing_for(inv)
        app = result['applications'][0]

        assert app['domains'] == 11
        assert app['fits'][TIER_LEGACY]['fits'] is True
        assert app['fits'][TIER_ADVANCED]['fits'] is False
        assert app['fits'][TIER_PREMIUM]['fits'] is True
        assert result['usable_tiers'] == [TIER_LEGACY, TIER_PREMIUM]
        assert result['required_tier'] == TIER_LEGACY

    def test_the_non_nested_tier_finding_is_stated_outright(self):
        domains = [f'host{i}.example.com' for i in range(11)]
        inv = inventory([service('web', '10.0.0.1')], [],
                        [profile('web', domains)])
        notes = ' '.join(licensing_for(inv)['notes'])
        assert 'Advanced' in notes and 'does not fit' in notes
        assert 'not nested' in notes

    def test_four_origins_breaks_advanced_on_a_different_limit(self):
        """Advanced allows 3 origin servers where Legacy allows 10."""
        inv = inventory(
            [service('web', '10.0.0.1')],
            [server(f'o{i}', 'web', f'172.30.3.{i}') for i in range(4)],
            [profile('web', ['app.example.com'])])
        app = licensing_for(inv)['applications'][0]
        assert app['origin_servers'] == 4
        assert app['fits'][TIER_ADVANCED]['fits'] is False
        assert any(b['limit'] == 'origin_servers'
                   for b in app['fits'][TIER_ADVANCED]['breaches'])
        assert app['fits'][TIER_LEGACY]['fits'] is True

    def test_a_small_appliance_fits_everything(self):
        inv = inventory([service('web', '10.0.0.1')],
                        [server('origin', 'web', '172.30.3.5')],
                        [profile('web', ['app.example.com'])])
        result = licensing_for(inv)
        assert result['usable_tiers'] == [TIER_LEGACY, TIER_ADVANCED,
                                          TIER_PREMIUM]
        assert 'Every application fits on' in ' '.join(result['notes'])


class TestDemandConstruction:
    def test_services_merging_on_one_vip_are_one_application(self):
        """The licensing unit is the prospective WaaS application, not the
        appliance service — so a merged pair is counted once, with pooled
        hostnames."""
        inv = inventory(
            [service('web-443', '10.0.0.1', '443'),
             service('web-80', '10.0.0.1', '80')],
            [server('o1', 'web-443', '172.30.3.5')],
            [profile('web-443', ['a.example.com']),
             profile('web-80', ['b.example.com'])])
        result = licensing_for(inv)
        assert len(result['applications']) == 1
        app = result['applications'][0]
        assert sorted(app['hostnames']) == ['a.example.com', 'b.example.com']
        assert app['domains'] == 2

    def test_services_sharing_an_origin_need_no_routing_rule(self):
        """One back end is the default pool and costs nothing — which is why
        a shared-origin merge fits Legacy, where routing rules are zero."""
        inv = inventory(
            [service('a', '10.0.0.1', '443'), service('b', '10.0.0.1', '80')],
            [server('o1', 'a', '172.30.3.5'), server('o2', 'b', '172.30.3.5')],
            [])
        app = licensing_for(inv)['applications'][0]
        assert app['backends'] == 1
        assert app['rules_needed'] == 0
        assert app['fits'][TIER_LEGACY]['fits'] is True

    def test_divergent_origins_need_a_rule_and_so_miss_legacy(self):
        inv = inventory(
            [service('a', '10.0.0.1', '443'), service('b', '10.0.0.1', '80')],
            [server('o1', 'a', '172.30.3.5'), server('o2', 'b', '172.30.3.9')],
            [])
        app = licensing_for(inv)['applications'][0]
        assert app['backends'] == 2
        assert app['rules_needed'] == 1
        assert app['fits'][TIER_LEGACY]['fits'] is False
        assert app['fits'][TIER_PREMIUM]['fits'] is True

    def test_an_unattributable_server_is_omitted_not_guessed(self):
        inv = inventory([service('web', '10.0.0.1')],
                        [{'parent': '/restapi/v3/services/nonexistent',
                          'payload': {'name': 'orphan',
                                      'ip-address': '172.30.3.5'}}],
                        [])
        assert licensing_for(inv)['applications'][0]['origin_servers'] == 0

    def test_log_export_servers_are_never_counted(self):
        """Not a fact in the file — counting them manufactures breaches."""
        inv = inventory([service('web', '10.0.0.1')], [], [])
        app = licensing_for(inv)['applications'][0]
        assert all(b['limit'] != 'log_export_servers'
                   for tier in app['fits'].values() for b in tier['breaches'])
        assert 'counted as zero' in ' '.join(licensing_for(inv)['notes'])


class TestEmptyInput:
    def test_no_services_makes_no_claim(self):
        result = build_licensing({'structural': {}}, build_sizing({}))
        assert result['applications'] == []
        assert result['required_tier'] is None
        assert result['usable_tiers'] == []
        assert 'no tier arithmetic' in ' '.join(result['notes'])
