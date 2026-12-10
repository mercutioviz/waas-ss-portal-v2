"""Bucketing and cluster growth.

The invariant worth defending hardest: **a cluster never contains a pair with
a hard blocker.** Bucketing relies on every hard blocker being an equality
test captured by `MergeKey`, which makes a bucket an equivalence class. If a
blocker is ever added to `compat.py` without being added to `MergeKey`, that
stops being true and the whole approach silently degrades — so it is asserted
directly, over every cluster, rather than inferred.
"""
from app.consolidation import compat
from app.consolidation.clustering import (MIN_CLUSTER_SIZE, build_clusters,
                                          bucket, clustered_names, merge_key)
from app.consolidation.license import (TIER_ADVANCED, TIER_LEGACY,
                                       TIER_PREMIUM, evaluate)
from tests.consolidation_helpers import make_facts, server, syslog


class TestBucketing:
    def test_compatible_apps_share_a_bucket(self):
        apps = [make_facts('a'), make_facts('b'), make_facts('c')]
        assert len(bucket(apps)) == 1

    def test_region_splits_buckets(self):
        apps = [make_facts('a', region='eastus2'), make_facts('b', region='uksouth')]
        assert len(bucket(apps)) == 2

    def test_siem_destination_splits_buckets(self):
        apps = [make_facts('a', log_servers=(syslog('siem-a'),)),
                make_facts('b', log_servers=(syslog('siem-b'),))]
        assert len(bucket(apps)) == 2

    def test_unassessable_apps_never_enter_a_bucket(self):
        apps = [make_facts('a'), make_facts('b'),
                make_facts('bad', unassessed=('export: HTTP 500',))]
        members = [f.name for group in bucket(apps).values() for f in group]
        assert 'bad' not in members

    def test_merge_key_describes_itself(self):
        key = merge_key(make_facts('a', log_servers=(syslog('siem.example.com'),)))
        description = key.describe()
        assert 'eastus2' in description
        assert 'siem.example.com' in description


class TestClusterInvariants:
    def _all_pairs_blocker_free(self, clusters):
        for cluster in clusters:
            for _a, _b, verdicts in cluster.pairwise():
                assert not compat.hard_blockers(verdicts)

    def test_no_cluster_contains_a_blocked_pair(self):
        apps = [
            make_facts('a', region='eastus2'),
            make_facts('b', region='eastus2'),
            make_facts('c', region='uksouth'),
            make_facts('d', region='uksouth'),
            make_facts('e', dedicated_ip=True),
            make_facts('f', log_servers=(syslog('siem-x'),)),
        ]
        self._all_pairs_blocker_free(build_clusters(apps))

    def test_merge_key_covers_every_hard_blocker_factor(self):
        # Whitelist of factors allowed to be HARD_BLOCKER. Each must be
        # represented in MergeKey. Adding a blocker to compat.py without
        # updating MergeKey breaks bucketing's equivalence-class property.
        covered = {'region', 'dedicated_ip', 'log_servers', 'tier'}
        pairs = [
            (make_facts('a', region='eastus2'), make_facts('b', region='uksouth')),
            (make_facts('a', dedicated_ip=True), make_facts('b')),
            (make_facts('a', log_servers=(syslog('x'),)), make_facts('b')),
            (make_facts('a', tier=TIER_LEGACY), make_facts('b', tier=TIER_ADVANCED)),
            (make_facts('a', servers=(server('o-a'),), tls=(('enable_tls_1_3', True),),
                        security=(('protection_mode', 'Active'),), stack=('WordPress',)),
             make_facts('b', servers=(server('o-b'),), tls=(('enable_tls_1_3', False),),
                        security=(('protection_mode', 'Passive'),), stack=('Tomcat',))),
        ]
        seen = set()
        for a, b in pairs:
            seen.update(v.factor for v in compat.hard_blockers(compat.compare(a, b)))
        assert seen <= covered, f'unbucketed hard blocker(s): {seen - covered}'

    def test_no_app_appears_in_two_clusters(self):
        apps = [make_facts(name) for name in 'abcdef']
        clusters = build_clusters(apps)
        seen = []
        for cluster in clusters:
            seen.extend(cluster.names)
        assert len(seen) == len(set(seen))

    def test_clusters_are_deterministic(self):
        apps = [make_facts(name) for name in 'abcdef']
        first = [c.names for c in build_clusters(apps)]
        second = [c.names for c in build_clusters(list(reversed(apps)))]
        assert first == second


class TestGrowthRespectsLimits:
    def test_shared_backend_cluster_merges_on_legacy(self):
        # The headline case from §2: one back end, so zero routing rules.
        apps = [make_facts(name, servers=(server('origin'),)) for name in 'abcd']
        clusters = build_clusters(apps)
        assert len(clusters) == 1
        cluster = clusters[0]
        assert cluster.size == 4
        assert cluster.demand.rules_needed == 0
        assert cluster.feasibility[TIER_LEGACY].fits is True

    def test_divergent_backends_need_an_upgrade(self):
        apps = [make_facts(name, servers=(server(f'origin-{name}'),)) for name in 'abc']
        cluster = build_clusters(apps)[0]
        assert cluster.demand.rules_needed == 2
        assert cluster.feasibility[TIER_LEGACY].fits is False
        assert cluster.feasibility[TIER_ADVANCED].fits is True

    def test_growth_stops_at_the_domain_envelope(self):
        # 31 domains exceeds every tier's domains_per_app (max 30), so the
        # envelope must stop the cluster growing past 30.
        apps = [make_facts(f'app{i}', domains=tuple(
            f'host{i}-{j}.example.com' for j in range(10)))
            for i in range(5)]
        for cluster in build_clusters(apps):
            assert cluster.demand.domains <= 30

    def test_legacy_origin_server_headroom_is_not_truncated_by_premium(self):
        # Eight distinct origin servers on one shared back-end group. Premium
        # caps origin servers at 7; Legacy allows 10. Growing against Premium
        # would refuse this free Legacy merge.
        group = tuple(server(f'origin-{i}') for i in range(8))
        apps = [make_facts(name, servers=group) for name in 'ab']
        clusters = build_clusters(apps)
        assert len(clusters) == 1
        cluster = clusters[0]
        assert cluster.size == 2
        assert cluster.demand.origin_servers == 8
        assert cluster.feasibility[TIER_LEGACY].fits is True
        assert cluster.feasibility[TIER_PREMIUM].fits is False

    def test_compatible_but_oversized_pair_is_still_surfaced(self):
        # Identical twins whose pooled 40 domains exceed every tier's limit
        # of 30. Returning nothing would read as "no candidates found"; the
        # useful answer names the limit that stops them.
        apps = [make_facts(n, servers=(server('origin'),),
                           domains=tuple(f'{n}{i}.example.com' for i in range(20)))
                for n in 'ab']
        clusters = build_clusters(apps)
        assert len(clusters) == 1
        assert clusters[0].over_envelope is True
        assert clusters[0].demand.domains == 40
        assert all(f.fits is False for f in clusters[0].feasibility.values())

    def test_feasible_clusters_are_not_flagged_over_envelope(self):
        apps = [make_facts(n, servers=(server('origin'),)) for n in 'ab']
        assert build_clusters(apps)[0].over_envelope is False

    def test_a_cluster_is_never_smaller_than_the_minimum(self):
        for cluster in build_clusters([make_facts(n) for n in 'abc']):
            assert cluster.size >= MIN_CLUSTER_SIZE

    def test_a_lone_app_produces_no_cluster(self):
        assert build_clusters([make_facts('solo')]) == []

    def test_incompatible_apps_produce_no_cluster(self):
        apps = [make_facts('a', region='eastus2'), make_facts('b', region='uksouth')]
        assert build_clusters(apps) == []


class TestClusterReporting:
    def test_ordered_by_savings_first(self):
        apps = ([make_facts(f'big{i}', servers=(server('shared'),)) for i in range(4)]
                + [make_facts(f'pair{i}', servers=(server('other'),), region='westus')
                   for i in range(2)])
        clusters = build_clusters(apps)
        assert clusters[0].apps_saved >= clusters[-1].apps_saved

    def test_apps_saved_is_all_but_one(self):
        apps = [make_facts(n, servers=(server('origin'),)) for n in 'abcd']
        assert build_clusters(apps)[0].apps_saved == 3

    def test_reconciliations_are_deduplicated_by_factor(self):
        apps = [
            make_facts('a', security=(('protection_mode', 'Active'),)),
            make_facts('b', security=(('protection_mode', 'Passive'),)),
            make_facts('c', security=(('protection_mode', 'Active'),)),
        ]
        cluster = build_clusters(apps)[0]
        factors = [r.factor for r in cluster.reconciliations()]
        assert len(factors) == len(set(factors))

    def test_pairwise_evidence_is_available(self):
        apps = [make_facts(n) for n in 'abc']
        rows = build_clusters(apps)[0].pairwise()
        assert len(rows) == 3  # 3 choose 2
        assert all(len(verdicts) > 0 for _a, _b, verdicts in rows)

    def test_clustered_names_covers_every_member(self):
        apps = [make_facts(n, servers=(server('origin'),)) for n in 'abcd']
        clusters = build_clusters(apps)
        assert clustered_names(clusters) == {'a', 'b', 'c', 'd'}

    def test_feasibility_is_evaluated_for_every_real_tier(self):
        cluster = build_clusters([make_facts(n) for n in 'ab'])[0]
        assert set(cluster.feasibility) == {TIER_LEGACY, TIER_ADVANCED, TIER_PREMIUM}
        for tier, feasibility in cluster.feasibility.items():
            assert feasibility is evaluate(cluster.demand, tier) or feasibility.tier == tier
