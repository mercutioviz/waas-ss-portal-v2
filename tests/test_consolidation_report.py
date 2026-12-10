"""Report assembly — framing, section placement, and the honesty rules.

These are tests about what the output is allowed to say. The two that carry
the most weight:

- an unassessable application never reaches a cluster, and is counted where
  the reader will see it;
- an unknown license tier produces *no* feasibility claim, rather than a
  negative one.

Both failure modes are silent: the report still renders, it just quietly
lies.
"""
import dataclasses
from datetime import datetime, timedelta, timezone

from app.consolidation.facts import STACK_STALE_AFTER_DAYS
from app.consolidation.license import (TIER_ADVANCED, TIER_LEGACY,
                                       TIER_PREMIUM, TIER_UNKNOWN)
from app.consolidation.report import (SECTION_INFEASIBLE, SECTION_NOW,
                                      SECTION_UNEVALUATED, SECTION_UPGRADE,
                                      build_report, tier_matrix, upgrade_note)
from tests.consolidation_helpers import make_facts, server, syslog


def legacy_apps(names, **kwargs):
    return [make_facts(n, tier=TIER_LEGACY, **kwargs) for n in names]


class TestSectionPlacement:
    def test_shared_backend_on_legacy_is_mergeable_now(self):
        apps = legacy_apps('abc', servers=(server('origin'),))
        report = build_report(apps)
        assert report.section(SECTION_NOW).clusters
        assert not report.section(SECTION_UPGRADE).clusters

    def test_divergent_backends_on_legacy_need_an_upgrade(self):
        apps = [make_facts(n, tier=TIER_LEGACY, servers=(server(f'origin-{n}'),))
                for n in 'abc']
        report = build_report(apps)
        assert not report.section(SECTION_NOW).clusters
        assert report.section(SECTION_UPGRADE).clusters

    def test_unknown_tier_goes_to_the_unevaluated_section(self):
        apps = [make_facts(n, tier='mystery', servers=(server('origin'),)) for n in 'ab']
        report = build_report(apps)
        assert report.account_tier == TIER_UNKNOWN
        assert report.section(SECTION_UNEVALUATED).clusters
        assert not report.section(SECTION_NOW).clusters

    def test_cluster_beyond_every_tier_is_reported_not_dropped(self):
        # 40 pooled domains exceeds every tier's limit of 30. The cluster is
        # still worth seeing, with the binding constraint named.
        apps = [make_facts(n, tier=TIER_PREMIUM, servers=(server('origin'),),
                           domains=tuple(f'{n}{i}.example.com' for i in range(20)))
                for n in 'ab']
        report = build_report(apps)
        section = report.section(SECTION_INFEASIBLE)
        assert section.clusters
        assert section.clusters[0].feasibility[TIER_PREMIUM].fits is False

    def test_free_savings_section_comes_before_the_upgrade_section(self):
        report = build_report(legacy_apps('ab', servers=(server('origin'),)))
        keys = [s.key for s in report.sections]
        assert keys.index(SECTION_NOW) < keys.index(SECTION_UPGRADE)


class TestHeadline:
    def test_counts_apps_and_savings(self):
        report = build_report(legacy_apps('abcd', servers=(server('origin'),)))
        assert report.headline.apps_total == 4
        assert report.headline.apps_assessable == 4
        assert report.headline.apps_saved_now == 3
        assert report.headline.clusters == 1

    def test_unassessed_apps_are_counted_separately(self):
        apps = legacy_apps('ab', servers=(server('origin'),))
        apps.append(make_facts('broken', tier=TIER_LEGACY,
                               unassessed=('log_servers: HTTP 500',)))
        report = build_report(apps)
        assert report.headline.apps_total == 3
        assert report.headline.apps_assessable == 2
        assert report.headline.apps_unassessed == 1

    def test_savings_split_across_the_two_populations(self):
        free = [make_facts(f'free{i}', tier=TIER_LEGACY, servers=(server('shared'),))
                for i in range(3)]
        paid = [make_facts(f'paid{i}', tier=TIER_LEGACY, region='westus',
                           servers=(server(f'origin-{i}'),)) for i in range(2)]
        report = build_report(free + paid)
        assert report.headline.apps_saved_now == 2
        assert report.headline.apps_saved_after_upgrade == 1
        assert report.headline.apps_saved_total == 3

    def test_infeasible_clusters_do_not_inflate_the_candidate_count(self):
        apps = [make_facts(n, tier=TIER_PREMIUM, servers=(server('origin'),),
                           domains=tuple(f'{n}{i}.example.com' for i in range(20)))
                for n in 'ab']
        report = build_report(apps)
        assert report.headline.clusters == 0
        assert report.headline.clusters_infeasible == 1
        assert report.headline.apps_saved_total == 0

    def test_no_candidates_reports_no_findings(self):
        report = build_report([make_facts('solo', tier=TIER_LEGACY)])
        assert report.headline.has_findings is False


class TestUnassessableApps:
    def test_never_appear_in_any_cluster(self):
        apps = legacy_apps('ab', servers=(server('origin'),))
        apps.append(make_facts('broken', tier=TIER_LEGACY, servers=(server('origin'),),
                               unassessed=('export: timeout',)))
        report = build_report(apps)
        for section in report.sections:
            for cluster in section.clusters:
                assert 'broken' not in cluster.names

    def test_are_listed_for_the_reader(self):
        apps = legacy_apps('ab', servers=(server('origin'),))
        apps.append(make_facts('broken', tier=TIER_LEGACY, unassessed=('security: 403',)))
        report = build_report(apps)
        assert [f.name for f in report.unassessed] == ['broken']

    def test_limitations_say_unknown_not_incompatible(self):
        apps = legacy_apps('ab', servers=(server('origin'),))
        apps.append(make_facts('broken', tier=TIER_LEGACY, unassessed=('security: 403',)))
        text = ' '.join(build_report(apps).limitations)
        assert 'not known to be incompatible' in text


class TestLimitationsAreGenerated:
    def test_no_readable_plan_points_at_the_v2_credentials(self):
        # The v4 list carries no license_plan at all, so nothing was read.
        text = ' '.join(build_report([make_facts('a', tier='')]).limitations)
        assert 'No licence plan could be read' in text
        assert 'email and password' in text

    def test_a_plan_we_read_but_do_not_model_says_so_instead(self):
        # "Developer" is live on real accounts and has no published limits.
        # Blaming missing credentials here would send the reader to add
        # credentials they already have.
        text = ' '.join(build_report([make_facts('a', tier='Developer')]).limitations)
        assert 'Developer' in text
        assert 'no published limits' in text
        assert 'No licence plan could be read' not in text

    def test_lapsed_licence_is_surfaced(self):
        facts = [make_facts('a', tier='Advanced'), make_facts('b', tier='Advanced')]
        facts[0] = dataclasses.replace(facts[0], license_plan_active=False)
        text = ' '.join(build_report(facts).limitations)
        assert 'not active' in text
        assert 'a' in text

    def test_missing_profiles_are_distinguished_from_unidentified_ones(self):
        apps = [
            make_facts('noprofile', tier=TIER_LEGACY),
            make_facts('profiled-empty', tier=TIER_LEGACY,
                       stack=(), stack_observed_at=datetime.now(timezone.utc)),
        ]
        text = ' '.join(build_report(apps).limitations)
        assert 'no stored site profile' in text
        assert 'That is a measurement, not a gap.' in text

    def test_stale_profiles_are_named(self):
        old = datetime.now(timezone.utc) - timedelta(days=STACK_STALE_AFTER_DAYS + 10)
        apps = [make_facts('a', tier=TIER_LEGACY, stack=('WordPress',), stack_observed_at=old)]
        text = ' '.join(build_report(apps).limitations)
        assert 'older than' in text

    def test_degraded_reads_are_mentioned_without_blocking(self):
        apps = legacy_apps('ab', servers=(server('origin'),))
        apps[0] = make_facts('a', tier=TIER_LEGACY, servers=(server('origin'),),
                             degraded=('certificates: HTTP 403',))
        report = build_report(apps)
        assert report.headline.apps_assessable == 2
        assert any('non-blocking read fail' in note for note in report.limitations)

    def test_always_names_what_the_api_cannot_see(self):
        text = ' '.join(build_report(legacy_apps('ab')).limitations)
        assert 'not visible here' in text

    def test_clean_run_has_no_spurious_notes(self):
        # Limitations must stay worth reading: a clean account gets only the
        # standing caveat, not a wall of boilerplate.
        apps = [make_facts(n, tier=TIER_LEGACY, servers=(server('origin'),),
                           stack=('nginx',), stack_observed_at=datetime.now(timezone.utc))
                for n in 'ab']
        assert len(build_report(apps).limitations) == 1


class TestUnclustered:
    def test_assessable_apps_with_no_candidate_are_listed(self):
        apps = legacy_apps('ab', servers=(server('origin'),))
        apps.append(make_facts('lonely', tier=TIER_LEGACY, region='antarctica'))
        report = build_report(apps)
        assert [f.name for f in report.unclustered] == ['lonely']

    def test_clustered_apps_are_not_listed_as_unclustered(self):
        report = build_report(legacy_apps('abc', servers=(server('origin'),)))
        assert report.unclustered == []


class TestClustersAreJudgedOnTheirOwnTier:
    """Regression: a mixed-plan account classified clusters against the
    wrong limits.

    Observed live — one account runs Developer, Advanced and Premium across
    its applications. `account_tier` ignores unknown tiers when picking the
    account's, so a single Premium application made the whole account read
    as Premium, and a cluster of Developer applications would then be
    checked against Premium's limits and reported as mergeable on a tier
    none of its members hold.
    """

    def test_unknown_plan_cluster_is_not_judged_by_a_sibling_tier(self):
        apps = [
            # Two Developer apps: readable plan, no published limits.
            make_facts('dev-a', tier='Developer', servers=(server('origin-d'),)),
            make_facts('dev-b', tier='Developer', servers=(server('origin-d'),)),
            # One Premium app elsewhere, enough to set the account tier.
            make_facts('prem', tier=TIER_PREMIUM, region='westus'),
        ]
        report = build_report(apps)
        assert report.account_tier == TIER_PREMIUM

        dev_cluster = next(c for s in report.sections for c in s.clusters
                           if 'dev-a' in c.names)
        assert dev_cluster.tier == TIER_UNKNOWN
        # Must be "not evaluated", never a Premium pass.
        assert report.section(SECTION_UNEVALUATED).clusters == [dev_cluster]
        assert report.section(SECTION_NOW).clusters == []

    def test_a_cluster_tier_matches_its_members(self):
        apps = [make_facts(n, tier=TIER_LEGACY, servers=(server('origin'),))
                for n in 'ab']
        cluster = build_report(apps).section(SECTION_NOW).clusters[0]
        assert cluster.tier == TIER_LEGACY
        assert all(m.tier == TIER_LEGACY for m in cluster.members)


class TestMixedTiers:
    def test_mixed_tiers_are_flagged(self):
        apps = [make_facts('a', tier=TIER_LEGACY), make_facts('b', tier=TIER_PREMIUM)]
        report = build_report(apps)
        assert report.mixed_tiers is True
        assert report.account_tier == TIER_UNKNOWN

    def test_uniform_tier_is_not_flagged(self):
        assert build_report(legacy_apps('ab')).mixed_tiers is False


class TestUpgradeNote:
    def test_legacy_to_advanced_warns_about_lost_retention(self):
        apps = [make_facts(n, tier=TIER_LEGACY, servers=(server(f'origin-{n}'),))
                for n in 'ab']
        cluster = build_report(apps).section(SECTION_UPGRADE).clusters[0]
        note = upgrade_note(cluster, TIER_LEGACY)
        assert note['target_tier'] == TIER_ADVANCED
        assert note['retention_delta_days'] == -15
        assert 'shortens log retention by 15 days' in note['warning']

    def test_no_note_when_no_upgrade_is_needed(self):
        cluster = build_report(legacy_apps('ab', servers=(server('origin'),))
                               ).section(SECTION_NOW).clusters[0]
        assert upgrade_note(cluster, TIER_LEGACY) is None

    def test_no_note_when_the_tier_is_unknown(self):
        apps = [make_facts(n, tier='mystery', servers=(server(f'origin-{n}'),))
                for n in 'ab']
        cluster = build_report(apps).section(SECTION_UNEVALUATED).clusters[0]
        assert upgrade_note(cluster, TIER_UNKNOWN) is None


class TestTierMatrix:
    def test_covers_every_real_tier_in_order(self):
        cluster = build_report(legacy_apps('ab', servers=(server('origin'),))
                               ).section(SECTION_NOW).clusters[0]
        rows = tier_matrix(cluster)
        assert [r['tier'] for r in rows] == [TIER_LEGACY, TIER_ADVANCED, TIER_PREMIUM]
        assert all(r['feasibility'] is not None for r in rows)

    def test_breach_describes_the_binding_constraint(self):
        apps = [make_facts(n, tier=TIER_LEGACY, servers=(server(f'origin-{n}'),))
                for n in 'ab']
        cluster = build_report(apps).section(SECTION_UPGRADE).clusters[0]
        legacy_row = tier_matrix(cluster)[0]
        assert 'traffic routing rules' in legacy_row['feasibility'].describe()


class TestSiemBlockerEndToEnd:
    def test_different_siem_targets_prevent_a_merge(self):
        apps = [
            make_facts('a', tier=TIER_LEGACY, servers=(server('origin'),),
                       log_servers=(syslog('siem-a.example.com'),)),
            make_facts('b', tier=TIER_LEGACY, servers=(server('origin'),),
                       log_servers=(syslog('siem-b.example.com'),)),
        ]
        report = build_report(apps)
        assert report.headline.clusters == 0
        assert len(report.unclustered) == 2
