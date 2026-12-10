"""License tier arithmetic — the numbers every recommendation rests on.

Boundary-heavy on purpose: an off-by-one in `rules_needed` would either
invent an upgrade requirement for a free merge, or promise a merge the
license forbids.
"""
import pytest

from app.consolidation.license import (GROWTH_TIER, LIMITS, TIER_ADVANCED,
                                       TIER_LEGACY, TIER_PREMIUM,
                                       TIER_ORDER, TIER_UNKNOWN, Demand,
                                       cheapest_tier, demand, evaluate,
                                       evaluate_all, fits_without_upgrade,
                                       normalise_tier, retention_change)
from tests.consolidation_helpers import make_facts, server


class TestNormaliseTier:
    @pytest.mark.parametrize('raw,expected', [
        ('Legacy', TIER_LEGACY),
        ('legacy license', TIER_LEGACY),
        ('Application Protection Advanced', TIER_ADVANCED),
        ('ADVANCED', TIER_ADVANCED),
        ('Application Protection Premium', TIER_PREMIUM),
        ('premium', TIER_PREMIUM),
    ])
    def test_recognised_plans(self, raw, expected):
        assert normalise_tier(raw) == expected

    @pytest.mark.parametrize('raw', ['', None, '   ', 'wafaas-tier-3', 42, 'enterprise'])
    def test_unrecognised_is_unknown_not_a_guess(self, raw):
        assert normalise_tier(raw) == TIER_UNKNOWN

    def test_product_name_wins_over_the_word_legacy(self):
        # A plan labelled "Legacy Advanced" has Advanced's limits, and
        # guessing Legacy would promise 30 domains where only 10 exist.
        assert normalise_tier('Legacy Advanced') == TIER_ADVANCED


class TestRulesNeeded:
    def test_one_shared_backend_needs_no_rules(self):
        # The headline case: this is why Legacy, with zero routing rules,
        # can still consolidate.
        assert Demand(apps=2, domains=2, backends=1, origin_servers=1,
                      log_servers=0).rules_needed == 0

    def test_two_backends_need_one_rule(self):
        assert Demand(apps=2, domains=2, backends=2, origin_servers=2,
                      log_servers=0).rules_needed == 1

    def test_no_backends_does_not_go_negative(self):
        assert Demand(apps=2, domains=2, backends=0, origin_servers=0,
                      log_servers=0).rules_needed == 0

    def test_apps_saved_is_all_but_one(self):
        assert Demand(apps=6, domains=6, backends=1, origin_servers=1,
                      log_servers=0).apps_saved == 5


class TestDemandCountsUnions:
    def test_shared_backend_counts_once(self):
        a = make_facts('a', servers=(server('origin'),))
        b = make_facts('b', servers=(server('origin'),))
        result = demand([a, b])
        assert result.backends == 1
        assert result.origin_servers == 1
        assert result.rules_needed == 0

    def test_distinct_backends_count_separately(self):
        a = make_facts('a', servers=(server('origin-a'),))
        b = make_facts('b', servers=(server('origin-b'),))
        result = demand([a, b])
        assert result.backends == 2
        assert result.origin_servers == 2
        assert result.rules_needed == 1

    def test_domains_are_pooled_across_the_cluster(self):
        a = make_facts('a', domains=('one.example.com', 'two.example.com'))
        b = make_facts('b', domains=('three.example.com',))
        assert demand([a, b]).domains == 3

    def test_same_domain_on_two_apps_counts_once(self):
        a = make_facts('a', domains=('shared.example.com',))
        b = make_facts('b', domains=('shared.example.com',))
        assert demand([a, b]).domains == 1


class TestEvaluateBoundaries:
    def test_domains_at_the_advanced_limit_fit(self):
        at_limit = Demand(apps=2, domains=10, backends=1, origin_servers=1, log_servers=0)
        assert evaluate(at_limit, TIER_ADVANCED).fits is True

    def test_one_domain_over_the_advanced_limit_breaches(self):
        over = Demand(apps=2, domains=11, backends=1, origin_servers=1, log_servers=0)
        result = evaluate(over, TIER_ADVANCED)
        assert result.fits is False
        assert [b.limit_name for b in result.breaches] == ['domains_per_app']
        assert result.breaches[0].needed == 11
        assert result.breaches[0].allowed == 10

    def test_legacy_allows_no_routing_rules(self):
        needs_one = Demand(apps=2, domains=2, backends=2, origin_servers=2, log_servers=0)
        result = evaluate(needs_one, TIER_LEGACY)
        assert result.fits is False
        assert [b.limit_name for b in result.breaches] == ['routing_rules']

    def test_legacy_fits_when_the_backend_is_shared(self):
        shared = Demand(apps=4, domains=4, backends=1, origin_servers=1, log_servers=0)
        assert evaluate(shared, TIER_LEGACY).fits is True

    def test_advanced_is_tighter_than_legacy_on_origin_servers(self):
        # The counter-intuitive row in the table: upgrading Legacy -> Advanced
        # reduces origin-server headroom from 10 to 3.
        five_servers = Demand(apps=2, domains=2, backends=1, origin_servers=5, log_servers=0)
        assert evaluate(five_servers, TIER_LEGACY).fits is True
        assert evaluate(five_servers, TIER_ADVANCED).fits is False

    def test_advanced_allows_only_one_siem_target(self):
        two_targets = Demand(apps=2, domains=2, backends=1, origin_servers=1, log_servers=2)
        assert evaluate(two_targets, TIER_ADVANCED).fits is False
        assert evaluate(two_targets, TIER_PREMIUM).fits is True

    def test_multiple_breaches_are_all_reported(self):
        big = Demand(apps=20, domains=40, backends=20, origin_servers=20, log_servers=5)
        result = evaluate(big, TIER_ADVANCED)
        assert result.fits is False
        assert len(result.breaches) == 4


class TestUnknownTierMakesNoClaim:
    def test_fits_is_none_not_false(self):
        result = evaluate(Demand(apps=2, domains=2, backends=1,
                                 origin_servers=1, log_servers=0), TIER_UNKNOWN)
        assert result.fits is None
        assert result.evaluated is False
        assert result.breaches == ()

    def test_describe_says_not_evaluated(self):
        result = evaluate(Demand(apps=2, domains=2, backends=1,
                                 origin_servers=1, log_servers=0), TIER_UNKNOWN)
        assert 'not evaluated' in result.describe()

    def test_fits_without_upgrade_is_none_for_unknown_tier(self):
        shared = Demand(apps=2, domains=2, backends=1, origin_servers=1, log_servers=0)
        assert fits_without_upgrade(shared, TIER_UNKNOWN) is None
        assert fits_without_upgrade(shared, TIER_LEGACY) is True


class TestCheapestTier:
    def test_shared_backend_is_cheapest_on_legacy(self):
        shared = Demand(apps=3, domains=3, backends=1, origin_servers=1, log_servers=0)
        assert cheapest_tier(shared) == TIER_LEGACY

    def test_two_backends_needs_advanced(self):
        split = Demand(apps=2, domains=2, backends=2, origin_servers=2, log_servers=0)
        assert cheapest_tier(split) == TIER_ADVANCED

    def test_many_backends_needs_premium(self):
        wide = Demand(apps=8, domains=8, backends=7, origin_servers=7, log_servers=0)
        assert cheapest_tier(wide) == TIER_PREMIUM

    def test_beyond_every_tier_returns_none(self):
        huge = Demand(apps=50, domains=50, backends=30, origin_servers=30, log_servers=0)
        assert cheapest_tier(huge) is None


class TestEvaluateAll:
    def test_covers_every_known_tier_and_not_unknown(self):
        result = evaluate_all(Demand(apps=2, domains=2, backends=2,
                                     origin_servers=2, log_servers=0))
        assert set(result) == {TIER_LEGACY, TIER_ADVANCED, TIER_PREMIUM}
        assert result[TIER_LEGACY].fits is False
        assert result[TIER_ADVANCED].fits is True


class TestRetentionChange:
    def test_legacy_to_advanced_loses_retention(self):
        assert retention_change(TIER_LEGACY, TIER_ADVANCED) == -15

    def test_legacy_to_premium_gains_retention(self):
        assert retention_change(TIER_LEGACY, TIER_PREMIUM) == 15

    def test_unknown_tier_yields_no_delta(self):
        assert retention_change(TIER_UNKNOWN, TIER_PREMIUM) is None


class TestGrowthEnvelope:
    """The growth bound must dominate every real tier on every limit.

    No single real tier does: Premium has the most routing rules, Legacy the
    most origin servers. Growing against either alone truncates clusters that
    are feasible on the other — and for Legacy's origin-server headroom, the
    truncated cluster is a *free* merge needing no upgrade.
    """

    def test_envelope_dominates_every_tier_on_every_limit(self):
        envelope = LIMITS[GROWTH_TIER]
        for tier in TIER_ORDER:
            limits = LIMITS[tier]
            assert limits.domains_per_app <= envelope.domains_per_app, tier
            assert limits.routing_rules <= envelope.routing_rules, tier
            assert limits.origin_servers <= envelope.origin_servers, tier
            assert limits.log_export_servers <= envelope.log_export_servers, tier

    def test_no_single_real_tier_would_do(self):
        # Guards the reason the envelope exists. If a future license change
        # made one tier dominant, this fails and the envelope can be dropped.
        dominant = [
            tier for tier in TIER_ORDER
            if all(
                LIMITS[tier].domains_per_app >= LIMITS[other].domains_per_app
                and LIMITS[tier].routing_rules >= LIMITS[other].routing_rules
                and LIMITS[tier].origin_servers >= LIMITS[other].origin_servers
                and LIMITS[tier].log_export_servers >= LIMITS[other].log_export_servers
                for other in TIER_ORDER
            )
        ]
        assert dominant == [], (
            f'{dominant} now dominates every tier; the envelope is redundant.')

    def test_envelope_is_not_offered_as_a_real_tier(self):
        assert GROWTH_TIER not in TIER_ORDER
        assert cheapest_tier(Demand(apps=2, domains=2, backends=1,
                                    origin_servers=9, log_servers=0)) == TIER_LEGACY

    def test_legacy_origin_server_headroom_survives_growth(self):
        # Eight origin servers on one shared back end: a free Legacy merge
        # that growing against Premium (limit 7) would have refused to build.
        wide = Demand(apps=2, domains=2, backends=1, origin_servers=8, log_servers=0)
        assert evaluate(wide, GROWTH_TIER).fits is True
        assert evaluate(wide, TIER_LEGACY).fits is True
        assert evaluate(wide, TIER_PREMIUM).fits is False
