"""Tests for the Traffic Analysis Advisor's pure modules.

Most of these pin a specific way the output can be wrong while still looking
authoritative. The measured facts behind them come from a live 95-application
account; where a test encodes one, the real figures are in the comment.
"""
import pytest

from app.traffic_advisor import cluster, report, scoring
from app.traffic_advisor import signals as sig


def app_row(requests=1_000_000, **kwargs):
    """A measured application. Signal counts default to quiet, not missing."""
    row = {'requests': requests, 'crawler': 0, 'googlebot': 0, 'googleother': 0,
           'not_found': 0, 'static_raw': 0, 'json': 0, 'media': 0}
    row.update(kwargs)
    return row


def codes(found):
    return {s['code'] for s in found}


# ---------------------------------------------------------------------------
# signals
# ---------------------------------------------------------------------------

class TestFilters:

    def test_crawler_is_one_call_with_both_casings(self):
        """Same-field clauses OR, so one call beats six that overlap."""
        clauses = sig.COUNT_FILTERS['crawler']['UserAgent']
        values = {c['value'] for c in clauses}
        assert 'bot' in values and 'Bot' in values
        assert all(c['condition'] == 'contains' for c in clauses)

    def test_every_filter_is_scoped_to_access_rows(self):
        for name, fields in sig.COUNT_FILTERS.items():
            assert fields.get('LogType') == [{'condition': 'is', 'value': 'TR'}], name

    def test_static_filter_carries_js_and_json_is_separate(self):
        """The correction only works if both are measured."""
        static_values = {c['value'] for c in sig.COUNT_FILTERS['static_raw']['URL']}
        assert '.js' in static_values
        assert '.json' not in static_values
        assert sig.COUNT_FILTERS['json']['URL'][0]['value'] == '.json'

    def test_filters_do_not_mutate_the_shared_access_filter(self):
        from app.logpull.windows import ACCESS_ONLY
        assert set(ACCESS_ONLY) == {'LogType'}


class TestStaticCorrection:

    def test_json_is_subtracted_from_the_js_match(self):
        # Live: static_raw 15,203,662 of which .json 15,190,822.
        row = app_row(requests=15_445_373, static_raw=15_203_662, json=15_190_822)
        assert sig.static_count(row) == 12_840

    def test_a_json_api_does_not_read_as_static_heavy(self):
        """The wrong recommendation this correction exists to prevent."""
        row = app_row(requests=15_445_373, static_raw=15_203_662, json=15_190_822)
        assert 'static-heavy' not in codes(sig.findings(row))

    def test_missing_json_count_makes_static_unknown_not_raw(self):
        """A failed correction must suppress the signal, not fall back to it."""
        row = app_row(requests=1_000_000, static_raw=990_000, json=None)
        assert sig.static_count(row) is None
        assert 'static-heavy' not in codes(sig.findings(row))

    def test_never_negative(self):
        row = app_row(static_raw=10, json=99)
        assert sig.static_count(row) == 0


class TestFindings:

    def test_crawler_heavy_fires_with_its_absolute_count(self):
        row = app_row(requests=12_844_464, crawler=9_568_276)
        found = [s for s in sig.findings(row) if s['code'] == 'crawler-heavy']
        assert found and found[0]['magnitude'] == 9_568_276
        assert '9,568,276' in found[0]['evidence']

    def test_magnitude_orders_above_share(self):
        """74% of 12.8M outranks 90% of 1.2M, which share alone would not."""
        big = sig.findings(app_row(requests=12_844_464, crawler=9_568_276))
        small = sig.findings(app_row(requests=1_280_649, crawler=1_152_753))
        assert big[0]['magnitude'] > small[0]['magnitude']

    def test_media_delivery_classifies_an_otherwise_silent_app(self):
        """Live: 40,884,993 of 40,889,099 requests were audio, 100 were bots."""
        row = app_row(requests=40_889_099, media=40_884_993, crawler=100)
        found = codes(sig.findings(row))
        assert 'media-delivery' in found

    def test_media_delivery_never_outranks_a_real_finding(self):
        row = app_row(requests=40_889_099, media=40_884_993, not_found=4_000_000)
        found = sig.findings(row)
        assert found[0]['code'] == '404-storm'

    def test_heavy_responses_from_bytes_per_request(self):
        # Live: 86,706 requests, 214.1 GB -> ~2.6 MB each.
        row = app_row(requests=86_706, metered_bytes=229_894_000_000)
        found = [s for s in sig.findings(row) if s['code'] == 'heavy-responses']
        assert found

    def test_heavy_responses_catches_the_biggest_app_on_the_account(self):
        """Live: 461 KB/request on the app holding 48% of the account's bytes.

        The first threshold was 500 KB and missed it, which is the one place
        a threshold must not be wrong.
        """
        row = app_row(requests=15_445_026, metered_bytes=7_296_000_000_000)
        assert 'heavy-responses' in codes(sig.findings(row))

    def test_attack_share_reports_absolute_bytes(self):
        """2.1% of 6.8 TB outweighs 6.1% of 230 GB; percentages hide that."""
        big = sig.findings(app_row(metered_bytes=7_294_000_000_000, bad_share=0.051))
        small = sig.findings(app_row(metered_bytes=246_000_000_000, bad_share=0.061))
        big_mag = [s for s in big if s['code'] == 'attack-share'][0]['magnitude']
        small_mag = [s for s in small if s['code'] == 'attack-share'][0]['magnitude']
        assert big_mag > small_mag

    def test_a_quiet_app_produces_nothing(self):
        assert sig.findings(app_row()) == []

    def test_missing_counts_produce_no_signal_rather_than_zero(self):
        row = {'requests': 1_000_000}
        assert sig.findings(row) == []
        assert sig.derive(row)['crawler_share'] is None


class TestFloor:

    def test_requests_alone_can_clear_it(self):
        assert sig.above_floor({'requests': 150_000, 'metered_bytes': 0})

    def test_bytes_alone_can_clear_it(self):
        """Live: 86,706 requests but 214 GB — a request floor dropped it."""
        assert sig.above_floor({'requests': 86_706,
                                'metered_bytes': 229_894_000_000})

    def test_small_on_both_is_below(self):
        assert not sig.above_floor({'requests': 500, 'metered_bytes': 1024})

    def test_without_bandwidth_the_byte_test_cannot_save_it(self):
        row = {'requests': 86_706, 'metered_bytes': 229_894_000_000}
        assert not sig.above_floor(row, bytes_available=False)


# ---------------------------------------------------------------------------
# scoring
# ---------------------------------------------------------------------------

class TestTiers:

    def _tier(self, row, bytes_available=True):
        return scoring.score_app('app', row, bytes_available)['tier']

    def test_failed_count_is_unassessed_not_empty(self):
        assert self._tier({'requests': None}) == scoring.TIER_UNASSESSED

    def test_signal_plus_cheap_pull_is_analyze_now(self):
        assert self._tier(app_row(requests=500_000, crawler=400_000)) == \
            scoring.TIER_ANALYZE_NOW

    def test_signal_plus_expensive_pull_is_sampled(self):
        assert self._tier(app_row(requests=12_000_000, crawler=9_000_000)) == \
            scoring.TIER_ANALYZE_SAMPLED

    def test_advice_needing_no_pull_is_not_filed_under_pull(self):
        row = app_row(requests=86_706, metered_bytes=229_894_000_000)
        assert self._tier(row) == scoring.TIER_ADVISORY

    def test_big_but_quiet_is_no_signal(self):
        assert self._tier(app_row(requests=4_000_000)) == scoring.TIER_NO_SIGNAL

    def test_small_is_below_floor(self):
        assert self._tier(app_row(requests=200)) == scoring.TIER_BELOW_FLOOR


class TestRankings:

    #: The real inversion: #1 by requests is #7 by bytes.
    ACCOUNT = {
        'streamer': {'requests': 40_889_099, 'metered_bytes': 319_000_000_000},
        'showdirector': {'requests': 15_445_373, 'metered_bytes': 7_294_000_000_000},
        'corp': {'requests': 17_623_040, 'metered_bytes': 893_000_000_000},
    }

    def test_both_rankings_are_produced_and_differ(self):
        scored, summary = scoring.score_account(self.ACCOUNT)
        by_name = {a['name']: a for a in scored}
        assert by_name['streamer']['rank_requests'] == 1
        assert by_name['showdirector']['rank_bytes'] == 1
        assert by_name['streamer']['rank_bytes'] != 1

    def test_unassessed_apps_stay_out_of_the_totals(self):
        apps = dict(self.ACCOUNT, broken={'requests': None, 'error': 'boom'})
        scored, summary = scoring.score_account(apps)
        assert summary['apps_unassessed'] == 1
        assert summary['total_requests'] == sum(
            a['requests'] for a in self.ACCOUNT.values())

    def test_pareto_counts_apps_not_percentages(self):
        scored, summary = scoring.score_account(self.ACCOUNT)
        assert summary['pareto_bytes']['count'] == 1       # showdirector alone
        assert summary['pareto_bytes']['of'] == 3

    def test_no_bandwidth_means_no_byte_ranking(self):
        apps = {'a': {'requests': 10}, 'b': {'requests': 20}}
        scored, summary = scoring.score_account(apps, bytes_available=False)
        assert summary['bytes_available'] is False
        assert summary['pareto_bytes'] is None


class TestCost:

    def test_cheap_app_needs_no_confirmation(self):
        assert scoring.cost(500_000)['needs_confirmation'] is False

    def test_expensive_app_is_flagged(self):
        c = scoring.cost(61_394_605)
        assert c['needs_confirmation'] is True
        assert c['sample_seconds'] < c['full_seconds']


# ---------------------------------------------------------------------------
# cluster
# ---------------------------------------------------------------------------

def farm(count, requests=1_300_000, crawler_share=0.85, **kwargs):
    """A site farm: same shape, slightly different sizes."""
    return {
        f'IR - site{i}.com': app_row(
            requests=requests + i * 1000,
            crawler=int((requests + i * 1000) * crawler_share),
            metered_bytes=150_000_000_000 + i, **kwargs)
        for i in range(count)
    }


class TestFamilies:

    def _scored(self, apps):
        scored, _ = scoring.score_account(apps)
        return scored

    def test_a_farm_collapses_to_one_candidate(self):
        """32 near-identical sites are one recommendation, not 32."""
        scored = self._scored(farm(32))
        found, singletons = cluster.families(scored)
        assert len(found) == 1
        assert found[0]['size'] == 32
        assert not singletons
        assert cluster.pull_savings(found) == 31

    def test_the_representative_is_the_largest_member(self):
        scored = self._scored(farm(5))
        found, _ = cluster.families(scored)
        members = found[0]['members']
        assert found[0]['representative'] == max(
            members, key=lambda a: a['metered_bytes'])['name']

    def test_family_totals_are_pooled(self):
        scored = self._scored(farm(4))
        found, _ = cluster.families(scored)
        assert found[0]['total_requests'] == sum(a['requests'] for a in scored)

    def test_two_lookalikes_are_not_a_family(self):
        scored = self._scored(farm(2))
        found, singletons = cluster.families(scored)
        assert not found
        assert len(singletons) == 2

    def test_differently_shaped_apps_do_not_group(self):
        apps = dict(farm(3))
        apps['cdn'] = app_row(requests=2_000_000, static_raw=1_900_000, json=0)
        scored = self._scored(apps)
        found, singletons = cluster.families(scored)
        assert found[0]['size'] == 3
        assert [a['name'] for a in singletons] == ['cdn']

    def test_unmeasured_apps_are_never_grouped(self):
        """No composition measured means no shape to match on."""
        apps = {f'small{i}': {'requests': 50} for i in range(5)}
        scored = self._scored(apps)
        found, singletons = cluster.families(scored)
        assert not found
        assert len(singletons) == 5

    def test_a_shared_absence_is_not_a_family(self):
        """Live: a 6.8 TB JSON API, a 588 GB service and a 212 GB tracker were
        grouped because none had a dominant class, and the report then claimed
        one pull covered all three."""
        apps = {
            'showdirector': app_row(requests=15_445_026, metered_bytes=7_296_000_000_000),
            'stratusuns': app_row(requests=3_747_638, metered_bytes=631_000_000_000),
            'xtracker': app_row(requests=4_191_884, metered_bytes=228_000_000_000),
        }
        scored, _ = scoring.score_account(apps)
        found, singletons = cluster.families(scored)
        assert found == []
        assert len(singletons) == 3

    def test_is_classifiable_requires_a_dominant_dimension(self):
        assert not cluster.is_classifiable(('none', 'some', 'none', 'none'))
        assert cluster.is_classifiable(('most', 'none', 'none', 'none'))

    def test_description_names_the_shape(self):
        scored = self._scored(farm(4))
        found, _ = cluster.families(scored)
        assert 'crawler' in found[0]['description']


# ---------------------------------------------------------------------------
# report
# ---------------------------------------------------------------------------

class TestReport:

    def test_limitations_name_the_missing_bandwidth(self):
        doc = report.build({'a': app_row()},
                           {'bytes_available': False, 'bytes_error': 'no v2 account'})
        text = ' '.join(doc['limitations'])
        assert 'no v2 account' in text
        assert 'request count' in text

    def test_limitations_warn_the_floor_degraded(self):
        doc = report.build({'a': app_row()}, {'bytes_available': False})
        assert any('floor degraded' in item for item in doc['limitations'])

    def test_figures_are_labelled_metered_not_egress(self):
        """The word may appear in the warning; it must not label a number."""
        doc = report.build({'a': app_row(metered_bytes=10 * 1024 ** 3)},
                           {'bytes_available': True})
        headline = ' '.join(doc['headline'])
        assert 'metered' in headline
        assert 'egress' not in headline.lower()

    def test_the_in_plus_out_caveat_is_stated(self):
        doc = report.build({'a': app_row(metered_bytes=10)}, {'bytes_available': True})
        assert any('in **and** out' in item for item in doc['limitations'])

    def test_unassessed_apps_are_counted_in_the_limits(self):
        doc = report.build({'ok': app_row(), 'bad': {'requests': None}}, {})
        assert any('could not be counted' in item for item in doc['limitations'])

    def test_overlap_warning_is_always_present(self):
        doc = report.build({'a': app_row()}, {})
        assert any('must not be summed' in item for item in doc['limitations'])

    def test_headline_leads_with_the_family(self):
        doc = report.build(farm(16), {'bytes_available': True})
        assert any('16 applications share one traffic signature' in line
                   for line in doc['headline'])

    def test_family_members_are_annotated_for_collapsing(self):
        doc = report.build(farm(5), {'bytes_available': True})
        members = doc['families'][0]['members']
        assert all(m['family'] == 0 for m in members)
        assert sum(1 for m in members if m['family_representative']) == 1

    def test_every_tier_is_represented_even_when_empty(self):
        doc = report.build({'a': app_row()}, {})
        assert [t['tier'] for t in doc['tiers']] == list(scoring.TIER_ORDER)

    def test_an_empty_account_does_not_crash(self):
        doc = report.build({}, {})
        assert doc['summary']['apps_total'] == 0
        assert doc['families'] == []
