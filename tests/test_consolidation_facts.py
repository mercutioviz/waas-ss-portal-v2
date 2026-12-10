"""Normalising raw API responses into AppFacts.

Fed API-shaped dicts rather than helper-built objects, because this is the
layer that has to survive the real responses: v4 list endpoints that return
bare lists sometimes and `{"results": [...]}` other times, domains that
arrive bare or as URLs, and Event Hub log targets that carry no host or port
at all.

The rule under test throughout: **a failed read is not a default.** An empty
tuple because the API said "none" and an empty tuple because the call 500'd
must not be the same value.
"""
import pytest

from datetime import datetime, timedelta, timezone

from app.consolidation.facts import (APP_WIDE_SECURITY_KEYS,
                                     STACK_STALE_AFTER_DAYS, LogServerRef,
                                     ServerRef, account_tier, build_facts,
                                     parse_log_servers, parse_servers)
from app.consolidation.license import (TIER_ADVANCED, TIER_LEGACY,
                                       TIER_PREMIUM, TIER_UNKNOWN)


def export(domains=('app.example.com',), servers=(), region='eastus2',
           dedicated_ip=False, https=None):
    return {
        'endpoints': {
            'domains': list(domains),
            'deployment': {'primary': region, 'is_dedicated_ip': dedicated_ip},
            'https': https if https is not None else {'enable_tls_1_2': True},
        },
        'servers': list(servers),
    }


class TestDomainNormalisation:
    def test_bare_hostnames_pass_through_lowercased(self):
        facts = build_facts({'name': 'a'}, export=export(domains=('App.Example.COM',)))
        assert facts.domains == ('app.example.com',)

    def test_urls_are_reduced_to_hostnames(self):
        # Comparing 'https://a.example.com/' against 'a.example.com' as
        # strings would split a cluster that should hold together.
        facts = build_facts({'name': 'a'},
                            export=export(domains=('https://a.example.com/path',)))
        assert facts.domains == ('a.example.com',)

    def test_ports_are_stripped(self):
        facts = build_facts({'name': 'a'}, export=export(domains=('a.example.com:8443',)))
        assert facts.domains == ('a.example.com',)

    def test_duplicates_collapse(self):
        facts = build_facts({'name': 'a'}, export=export(
            domains=('a.example.com', 'https://a.example.com', 'A.EXAMPLE.COM')))
        assert facts.domains == ('a.example.com',)

    def test_blank_entries_are_dropped(self):
        facts = build_facts({'name': 'a'}, export=export(domains=('', '  ', 'a.example.com')))
        assert facts.domains == ('a.example.com',)


class TestServerParsing:
    def test_reads_host_port_protocol(self):
        parsed = parse_servers({'servers': [
            {'host': 'Origin.Example.com', 'port': 443, 'protocol': 'https'}]})
        assert parsed == (ServerRef(host='origin.example.com', port=443, protocol='HTTPS'),)

    def test_results_wrapper_is_unwrapped(self):
        parsed = parse_servers({'servers': {'results': [
            {'host': 'origin', 'port': 80, 'protocol': 'HTTP'}]}})
        assert len(parsed) == 1

    def test_servers_are_order_independent(self):
        one = parse_servers({'servers': [{'host': 'a', 'port': 1, 'protocol': 'HTTP'},
                                         {'host': 'b', 'port': 2, 'protocol': 'HTTP'}]})
        two = parse_servers({'servers': [{'host': 'b', 'port': 2, 'protocol': 'HTTP'},
                                         {'host': 'a', 'port': 1, 'protocol': 'HTTP'}]})
        assert one == two

    def test_hostless_entries_are_skipped(self):
        assert parse_servers({'servers': [{'port': 443}]}) == ()


class TestLogServerParsing:
    def test_syslog_identity_is_host_and_port_not_name(self):
        # Two operators naming the same destination differently must still
        # compare equal, or an identical SIEM setup reads as a blocker.
        one = parse_log_servers([{'name': 'primary', 'log_server_type': 'syslog_ng',
                                  'host': 'siem.example.com', 'port': 514,
                                  'syslog_protocol': 'udp'}])
        two = parse_log_servers([{'name': 'secondary', 'log_server_type': 'syslog_ng',
                                  'host': 'siem.example.com', 'port': 514,
                                  'syslog_protocol': 'udp'}])
        assert one == two

    def test_event_hub_has_no_host_and_uses_bus_and_hub(self):
        parsed = parse_log_servers([{'name': 'hub', 'log_server_type': 'azure_event_hub',
                                     'service_bus_name': 'Bus', 'event_hub_name': 'Hub'}])
        assert parsed == (LogServerRef(kind='azure_event_hub', destination='bus/hub'),)

    def test_different_ports_are_different_destinations(self):
        one = parse_log_servers([{'log_server_type': 'syslog_ng', 'host': 'siem', 'port': 514}])
        two = parse_log_servers([{'log_server_type': 'syslog_ng', 'host': 'siem', 'port': 1514}])
        assert one != two

    def test_empty_response_yields_nothing(self):
        assert parse_log_servers([]) == ()
        assert parse_log_servers(None) == ()


class TestFailedReadsAreNotDefaults:
    def test_blocking_failure_marks_unassessable(self):
        facts = build_facts({'name': 'a'}, errors={'log_servers': 'HTTP 500'})
        assert not facts.is_assessable
        assert 'log_servers' in facts.unassessed_reasons[0]

    def test_each_blocking_source_blocks(self):
        for source in ('export', 'security', 'log_servers'):
            facts = build_facts({'name': 'a'}, errors={source: 'boom'})
            assert not facts.is_assessable, source

    def test_degrading_failure_does_not_block(self):
        facts = build_facts({'name': 'a'}, export=export(),
                            errors={'certificates': 'HTTP 403'})
        assert facts.is_assessable
        assert facts.degraded_reasons

    def test_clean_read_with_no_log_servers_is_assessable(self):
        # Genuinely no SIEM export, as opposed to a failed read.
        facts = build_facts({'name': 'a'}, export=export(), log_servers=[])
        assert facts.is_assessable
        assert facts.log_servers == ()


class TestLicensePlanIsAnObject:
    """`license_plan` is a dict on the v2 API, not a string.

    Regression for a live scan that died with "'dict' object has no attribute
    'strip'". Neither Swagger spec documents the field, so the shape below is
    what the API was observed to return on 2026-12-10:

        {"name": "Advanced", "expiry": "...", "expired_state": "Active"}
    """

    def test_the_real_v2_shape_does_not_crash(self):
        facts = build_facts({'name': 'a', 'license_plan': {
            'name': 'Advanced',
            'expiry': '2029-04-11T23:59:59Z',
            'expired_state': 'Active',
        }}, export=export())
        assert facts.tier == TIER_ADVANCED
        assert facts.license_plan_raw == 'Advanced'
        assert facts.license_plan_active is True

    def test_premium_object(self):
        facts = build_facts({'name': 'a', 'license_plan': {'name': 'Premium'}},
                            export=export())
        assert facts.tier == TIER_PREMIUM

    def test_developer_is_read_but_not_modelled(self):
        # Live on real accounts; absent from the legacy-licence comparison,
        # so it has no limits and must not inherit anyone else's.
        facts = build_facts({'name': 'a', 'license_plan': {'name': 'Developer'}},
                            export=export())
        assert facts.license_plan_raw == 'Developer'
        assert facts.tier == TIER_UNKNOWN

    def test_lapsed_plan_is_recorded(self):
        facts = build_facts({'name': 'a', 'license_plan': {
            'name': 'Advanced', 'expired_state': 'Expired'}}, export=export())
        assert facts.license_plan_active is False

    def test_a_bare_string_still_works(self):
        facts = build_facts({'name': 'a', 'license_plan': 'Premium'}, export=export())
        assert facts.tier == TIER_PREMIUM

    @pytest.mark.parametrize('plan', [
        None, '', {}, [], 42, {'other': 'Advanced'}, {'name': None}, {'name': 42},
    ])
    def test_no_shape_crashes_and_none_guesses(self, plan):
        facts = build_facts({'name': 'a', 'license_plan': plan}, export=export())
        assert facts.tier == TIER_UNKNOWN

    def test_a_dict_name_never_leaks_into_the_tier(self):
        facts = build_facts({'name': 'a', 'license_plan': {'name': 'Legacy Advanced'}},
                            export=export())
        assert facts.tier == TIER_ADVANCED


class TestTierAndSecurity:
    def test_license_plan_becomes_a_tier(self):
        facts = build_facts({'name': 'a', 'license_plan': 'Application Protection Advanced'},
                            export=export())
        assert facts.tier == TIER_ADVANCED

    def test_missing_license_plan_is_unknown(self):
        assert build_facts({'name': 'a'}, export=export()).tier == TIER_UNKNOWN

    def test_security_covers_all_four_app_wide_sections(self):
        facts = build_facts({'name': 'a'}, export=export(), security={
            'protection_mode': 'Active',
            'request_limits': {'max_request_length': 32768},
            'clickjacking_protection': {'enable_clickjack_prevention': True},
            'data_theft_protection': {'enabled': False},
        })
        assert [key for key, _ in facts.security] == list(APP_WIDE_SECURITY_KEYS)

    def test_security_is_order_independent(self):
        one = build_facts({'name': 'a'}, export=export(), security={
            'request_limits': {'max_url_length': 1024, 'max_request_length': 32768}})
        two = build_facts({'name': 'a'}, export=export(), security={
            'request_limits': {'max_request_length': 32768, 'max_url_length': 1024}})
        assert one.security == two.security


class TestDeployment:
    def test_region_and_dedicated_ip_are_read(self):
        facts = build_facts({'name': 'a'}, export=export(region='UKSouth', dedicated_ip=True))
        assert facts.region_primary == 'uksouth'
        assert facts.dedicated_ip is True

    def test_missing_https_block_is_none_not_empty(self):
        # "no https block" and "https block with nothing enabled" are
        # different facts; only the first is unknown.
        facts = build_facts({'name': 'a'}, export=export(https={}))
        assert facts.tls is None


class TestStack:
    def test_stack_and_age_travel_together(self):
        observed = datetime.now(timezone.utc) - timedelta(days=5)
        facts = build_facts({'name': 'a'}, export=export(), site_profile={
            'completed_at': observed,
            'profile': {'tech': [{'label': 'WordPress'}, {'label': 'PHP'}]},
        })
        assert facts.stack == ('PHP', 'WordPress')
        assert facts.stack_age_days == 5
        assert facts.stack_is_stale is False

    def test_old_profile_is_stale(self):
        observed = datetime.now(timezone.utc) - timedelta(days=STACK_STALE_AFTER_DAYS + 1)
        facts = build_facts({'name': 'a'}, export=export(), site_profile={
            'completed_at': observed, 'profile': {'tech': [{'label': 'WordPress'}]}})
        assert facts.stack_is_stale is True

    def test_no_profile_means_no_stack_and_no_age(self):
        facts = build_facts({'name': 'a'}, export=export())
        assert facts.stack == ()
        assert facts.stack_age_days is None
        assert facts.has_stack is False

    def test_naive_timestamp_is_treated_as_utc(self):
        # SQLAlchemy hands back naive datetimes; subtracting one from an
        # aware now() would raise.
        facts = build_facts({'name': 'a'}, export=export(), site_profile={
            'completed_at': (datetime.now(timezone.utc) - timedelta(days=2)
                             ).replace(tzinfo=None),
            'profile': {'tech': [{'label': 'nginx'}]}})
        assert facts.stack_age_days == 2


class TestAccountTier:
    def test_single_tier_wins(self):
        apps = [build_facts({'name': n, 'license_plan': 'Legacy'}, export=export())
                for n in 'ab']
        assert account_tier(apps) == TIER_LEGACY

    def test_mixed_tiers_yield_unknown_rather_than_a_winner(self):
        apps = [build_facts({'name': 'a', 'license_plan': 'Legacy'}, export=export()),
                build_facts({'name': 'b', 'license_plan': 'Premium'}, export=export())]
        assert account_tier(apps) == TIER_UNKNOWN

    def test_no_readable_tier_is_unknown(self):
        apps = [build_facts({'name': 'a'}, export=export())]
        assert account_tier(apps) == TIER_UNKNOWN

    def test_unreadable_entries_do_not_veto_a_known_tier(self):
        apps = [build_facts({'name': 'a', 'license_plan': 'Legacy'}, export=export()),
                build_facts({'name': 'b'}, export=export())]
        assert account_tier(apps) == TIER_LEGACY


class TestServerGroupKey:
    def test_same_servers_in_any_order_share_a_group(self):
        a = build_facts({'name': 'a'}, export=export(servers=[
            {'host': 'x', 'port': 80, 'protocol': 'HTTP'},
            {'host': 'y', 'port': 80, 'protocol': 'HTTP'}]))
        b = build_facts({'name': 'b'}, export=export(servers=[
            {'host': 'y', 'port': 80, 'protocol': 'HTTP'},
            {'host': 'x', 'port': 80, 'protocol': 'HTTP'}]))
        assert a.server_group_key == b.server_group_key

    def test_different_servers_are_different_groups(self):
        a = build_facts({'name': 'a'}, export=export(servers=[
            {'host': 'x', 'port': 80, 'protocol': 'HTTP'}]))
        b = build_facts({'name': 'b'}, export=export(servers=[
            {'host': 'y', 'port': 80, 'protocol': 'HTTP'}]))
        assert a.server_group_key != b.server_group_key
