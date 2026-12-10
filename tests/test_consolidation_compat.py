"""Per-factor compatibility verdicts.

The tests that matter most are the ones asserting a factor is *not* a
blocker. Certificates and back-end technology both look like blockers and
both turned out not to be — see `docs/CONSOLIDATION_ADVISOR.md` §3.1. A
regression that quietly promotes either to HARD_BLOCKER would not crash
anything; it would just stop finding candidates, which is invisible.
"""
from datetime import datetime, timedelta, timezone

from app.consolidation.compat import (ATTRACTOR, HARD_BLOCKER, RECONCILABLE,
                                      UNKNOWN, attractor_score, compare,
                                      compatible, hard_blockers, reconcilables,
                                      unknowns)
from app.consolidation.license import TIER_ADVANCED, TIER_LEGACY
from tests.consolidation_helpers import make_facts, server, syslog


def verdict_for(a, b, factor):
    return next(v for v in compare(a, b) if v.factor == factor)


class TestHardBlockers:
    def test_different_regions_block(self):
        a = make_facts('a', region='eastus2')
        b = make_facts('b', region='uksouth')
        assert verdict_for(a, b, 'region').kind == HARD_BLOCKER
        assert not compatible(a, b)

    def test_same_region_attracts(self):
        a = make_facts('a', region='eastus2')
        b = make_facts('b', region='eastus2')
        assert verdict_for(a, b, 'region').kind == ATTRACTOR

    def test_differing_secondary_region_blocks(self):
        a = make_facts('a', region='eastus2', region_secondary='uksouth')
        b = make_facts('b', region='eastus2', region_secondary='westus')
        assert verdict_for(a, b, 'region').kind == HARD_BLOCKER

    def test_dedicated_ip_on_one_side_blocks(self):
        a = make_facts('a', dedicated_ip=True)
        b = make_facts('b', dedicated_ip=False)
        assert verdict_for(a, b, 'dedicated_ip').kind == HARD_BLOCKER
        assert not compatible(a, b)

    def test_both_dedicated_does_not_block(self):
        a = make_facts('a', dedicated_ip=True)
        b = make_facts('b', dedicated_ip=True)
        assert verdict_for(a, b, 'dedicated_ip').kind != HARD_BLOCKER
        assert compatible(a, b)

    def test_different_siem_destinations_block(self):
        a = make_facts('a', log_servers=(syslog('siem-a.example.com'),))
        b = make_facts('b', log_servers=(syslog('siem-b.example.com'),))
        assert verdict_for(a, b, 'log_servers').kind == HARD_BLOCKER
        assert not compatible(a, b)

    def test_one_sided_siem_export_blocks(self):
        # Merging would either start or stop shipping logs for one half of
        # the traffic. Both are a change nobody asked for.
        a = make_facts('a', log_servers=(syslog('siem.example.com'),))
        b = make_facts('b', log_servers=())
        assert verdict_for(a, b, 'log_servers').kind == HARD_BLOCKER

    def test_same_siem_destination_attracts(self):
        target = syslog('siem.example.com')
        a = make_facts('a', log_servers=(target,))
        b = make_facts('b', log_servers=(target,))
        assert verdict_for(a, b, 'log_servers').kind == ATTRACTOR

    def test_differing_license_tiers_block(self):
        a = make_facts('a', tier=TIER_LEGACY)
        b = make_facts('b', tier=TIER_ADVANCED)
        assert verdict_for(a, b, 'tier').kind == HARD_BLOCKER

    def test_unknown_tier_is_unknown_not_a_blocker(self):
        a = make_facts('a', tier='mystery-plan')
        b = make_facts('b', tier=TIER_LEGACY)
        assert verdict_for(a, b, 'tier').kind == UNKNOWN
        assert compatible(a, b)


class TestFactorsThatLookLikeBlockersButAreNot:
    def test_distinct_wildcard_certificates_do_not_block(self):
        # SNI selects a certificate per hostname, so the merged application
        # carries both wildcards.
        a = make_facts('a', certificates=('*.alpha.example.com',))
        b = make_facts('b', certificates=('*.beta.example.com',))
        assert verdict_for(a, b, 'certificates').kind != HARD_BLOCKER
        assert compatible(a, b)

    def test_certificate_detail_reports_the_merged_inventory(self):
        a = make_facts('a', certificates=('*.alpha.example.com',))
        b = make_facts('b', certificates=('*.beta.example.com',))
        assert '2 SNI certificate' in verdict_for(a, b, 'certificates').detail

    def test_different_tech_stacks_are_reconcilable_not_blocking(self):
        # app_profiles scope URL/form/JSON policy per host.
        a = make_facts('a', stack=('WordPress', 'PHP'), stack_observed_at=datetime.now(timezone.utc))
        b = make_facts('b', stack=('Tomcat', 'Java'), stack_observed_at=datetime.now(timezone.utc))
        assert verdict_for(a, b, 'stack').kind == RECONCILABLE
        assert compatible(a, b)

    def test_matching_stacks_attract(self):
        now = datetime.now(timezone.utc)
        a = make_facts('a', stack=('WordPress', 'PHP'), stack_observed_at=now)
        b = make_facts('b', stack=('WordPress', 'PHP'), stack_observed_at=now)
        assert verdict_for(a, b, 'stack').kind == ATTRACTOR

    def test_missing_profile_is_unknown_not_agreement(self):
        a = make_facts('a', stack=('WordPress',), stack_observed_at=datetime.now(timezone.utc))
        b = make_facts('b', stack=())
        assert verdict_for(a, b, 'stack').kind == UNKNOWN


class TestReconcilableFactors:
    def test_different_backends_are_reconcilable(self):
        a = make_facts('a', servers=(server('origin-a'),))
        b = make_facts('b', servers=(server('origin-b'),))
        verdict = verdict_for(a, b, 'backend')
        assert verdict.kind == RECONCILABLE
        assert 'Legacy' in verdict.detail

    def test_identical_backend_attracts_and_says_legacy_works(self):
        a = make_facts('a', servers=(server('origin'),))
        b = make_facts('b', servers=(server('origin'),))
        verdict = verdict_for(a, b, 'backend')
        assert verdict.kind == ATTRACTOR
        assert 'Legacy' in verdict.detail

    def test_differing_tls_is_reconcilable_and_names_the_fields(self):
        a = make_facts('a', tls=(('enable_tls_1_2', True), ('enable_tls_1_3', True)))
        b = make_facts('b', tls=(('enable_tls_1_2', True), ('enable_tls_1_3', False)))
        verdict = verdict_for(a, b, 'tls')
        assert verdict.kind == RECONCILABLE
        assert 'enable_tls_1_3' in verdict.detail

    def test_differing_app_wide_security_is_reconcilable(self):
        a = make_facts('a', security=(('protection_mode', 'Active'),))
        b = make_facts('b', security=(('protection_mode', 'Passive'),))
        verdict = verdict_for(a, b, 'security')
        assert verdict.kind == RECONCILABLE
        assert 'protection_mode' in verdict.detail

    def test_identical_security_attracts(self):
        a = make_facts('a')
        b = make_facts('b')
        assert verdict_for(a, b, 'security').kind == ATTRACTOR


class TestScoring:
    def test_shared_backend_outweighs_everything_else(self):
        shared = compare(make_facts('a', servers=(server('o'),)),
                         make_facts('b', servers=(server('o'),)))
        split = compare(make_facts('a', servers=(server('o-a'),), app_group='grp'),
                        make_facts('b', servers=(server('o-b'),), app_group='grp'))
        assert attractor_score(shared) > attractor_score(split)

    def test_reconcilable_differences_do_not_push_the_score_negative(self):
        verdicts = compare(
            make_facts('a', servers=(server('o-a'),), tls=(('enable_tls_1_3', True),),
                       security=(('protection_mode', 'Active'),)),
            make_facts('b', servers=(server('o-b'),), tls=(('enable_tls_1_3', False),),
                       security=(('protection_mode', 'Passive'),)),
        )
        assert reconcilables(verdicts)
        assert attractor_score(verdicts) >= 0

    def test_shared_app_group_adds_signal(self):
        with_group = compare(make_facts('a', app_group='web'), make_facts('b', app_group='web'))
        without = compare(make_facts('a'), make_facts('b'))
        assert attractor_score(with_group) > attractor_score(without)


class TestUnassessableApps:
    def test_unassessable_app_is_never_compatible(self):
        a = make_facts('a')
        b = make_facts('b', unassessed=('log_servers: HTTP 500',))
        assert not compatible(a, b)

    def test_unassessable_on_either_side_counts(self):
        a = make_facts('a', unassessed=('export: timeout',))
        b = make_facts('b')
        assert not compatible(a, b)


class TestVerdictHelpers:
    def test_helpers_partition_the_verdicts(self):
        a = make_facts('a', servers=(server('o-a'),), region='eastus2')
        b = make_facts('b', servers=(server('o-b'),), region='uksouth')
        verdicts = compare(a, b)
        assert hard_blockers(verdicts)
        assert reconcilables(verdicts)
        assert unknowns(verdicts)
        assert all(v.is_blocker for v in hard_blockers(verdicts))

    def test_stale_profile_still_compares(self):
        old = datetime.now(timezone.utc) - timedelta(days=400)
        a = make_facts('a', stack=('WordPress',), stack_observed_at=old)
        b = make_facts('b', stack=('WordPress',), stack_observed_at=old)
        assert a.stack_is_stale
        assert verdict_for(a, b, 'stack').kind == ATTRACTOR
