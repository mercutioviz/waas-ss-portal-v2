"""Tests for the trial report (`app/trial_report.py`, `app/routes/trial.py`).

Each class below guards one way this page could lie to a customer who is
deciding whether to buy:

- `TestHeadlineIsExact` / `TestCountQueries` — headline numbers must come
  from count-only queries, never from `len(rows)`. This is the specific
  failure `/review` has, and the whole reason this page exists.
- `TestWindowSplit` — the two segments must be adjacent, half-open and
  gapless, or rows fall down the crack between them.
- `TestNormalisation` — raw counts across segments of different length
  compare nothing; everything comparable is a rate with a visible
  denominator.
- `TestVerdict` — the judgement lives in the service, and must decline to
  make one when the measurements cannot support it.
- `TestMissingVsZero` — "not measured" and "measured zero" mean opposite
  things and must render differently.
- `TestGeneratedLimits` — limits are built from what this run hit, not
  boilerplate.

Aggregation tests use synthetic dicts only (no WaasClient, no DB); route
tests use a stub client, matching `tests/test_review_report.py`.
"""
from datetime import datetime, timedelta, timezone

import pytest

from app import trial_report
from app.models import ConfigSnapshot, SecurityMetricSnapshot, User, WaasAccount
from app.routes.trial import (FILTER_TRAFFIC, FILTER_WAF, FILTER_WAF_DENIED,
                              _split_window, _trial_range)
from app.waas_client import WaasApiError

DAY = 86400

#: A fixed instant well clear of DST and epoch edges, so window arithmetic in
#: assertions can be done by hand.
WINDOW_START = 1_793_000_000


def _meta(*, baseline_days=7, span_days=30, **kwargs):
    baseline_seconds = baseline_days * DAY
    total = span_days * DAY
    meta = {
        'app_name': 'shop.example.com',
        'account_name': 'Acme WaaS',
        'window_start': WINDOW_START,
        'window_end': WINDOW_START + total,
        'split_at': WINDOW_START + baseline_seconds,
        'span_days': span_days,
        'baseline_days': baseline_days,
        'baseline_seconds': baseline_seconds,
        'current_seconds': total - baseline_seconds,
        'generated_at': '2026-12-01T00:00:00+00:00',
    }
    meta.update(kwargs)
    return meta


def _counts(tr=0, wf=0, deny=0):
    return {'tr': tr, 'wf': wf, 'deny': deny}


def _sample(rows=0, pages_fetched=0, pages_requested=3, stopped_reason=None):
    return {'rows': rows, 'pages_fetched': pages_fetched,
            'pages_requested': pages_requested, 'stopped_reason': stopped_reason}


def _group(attack_type='SQL Injection', count=10, deny_count=10, fp_confidence=0, **kwargs):
    group = {
        'attack_type': attack_type,
        'attack_name': attack_type,
        'attack_group': 'Injection',
        'rule_id': 'r1',
        'count': count,
        'deny_count': deny_count,
        'log_count': count - deny_count,
        'fp_confidence': fp_confidence,
        'top_sample_url': '/search',
    }
    group.update(kwargs)
    return group


def _build(**kwargs):
    """build() with every argument defaulted to something harmless."""
    params = {
        'counts': {'baseline': _counts(), 'current': _counts()},
        'sample': _sample(),
        'security_config': {'protection_mode': 'Active'},
    }
    params.update(kwargs)
    meta = params.pop('meta', None) or _meta()
    return trial_report.build(meta, **params)


class TestHeadlineIsExact:
    def test_headline_uses_exact_counts_not_the_row_sample(self):
        doc = _build(
            counts={'baseline': _counts(tr=40_000, wf=300, deny=200),
                    'current': _counts(tr=60_000, wf=700, deny=300)},
            sample=_sample(rows=12, pages_fetched=1),
        )
        # 100,000 requests and 500 blocks, not the 12 rows that were sampled.
        assert doc['window']['requests_logged'] == 100_000
        assert doc['window']['blocked'] == 500
        values = [kpi['value'] for kpi in doc['headline']]
        assert '100,000' in values
        assert '500' in values
        assert '12' not in values

    def test_window_totals_are_the_sum_of_the_two_segments(self):
        doc = _build(counts={'baseline': _counts(tr=10, wf=5, deny=3),
                             'current': _counts(tr=90, wf=15, deny=7)})
        assert doc['window']['requests_logged'] == 100
        assert doc['window']['waf_events'] == 20
        assert doc['window']['blocked'] == 10

    def test_detected_but_allowed_is_waf_events_minus_blocked(self):
        doc = _build(counts={'baseline': _counts(tr=1000, wf=100, deny=30),
                             'current': _counts(tr=1000, wf=100, deny=20)})
        assert doc['window']['detected_allowed'] == 150

    def test_likely_fp_kpi_is_labelled_as_coming_from_a_sample(self):
        doc = _build(
            counts={'baseline': _counts(tr=1000, wf=10, deny=10),
                    'current': _counts(tr=1000, wf=10, deny=10)},
            sample=_sample(rows=20, pages_fetched=1),
            fp_groups=[_group(fp_confidence=90)],
        )
        fp_kpi = [k for k in doc['headline'] if 'false-positive' in k['label']][0]
        assert 'sample' in fp_kpi['note']


class TestNormalisation:
    def test_block_rate_is_per_ten_thousand_logged_requests(self):
        doc = _build(counts={'baseline': _counts(tr=10_000, wf=50, deny=50),
                             'current': _counts(tr=10_000, wf=50, deny=50)})
        # 100 blocks over 20,000 requests = 50 per 10,000.
        assert doc['window']['block_rate'] == pytest.approx(50.0)

    def test_rate_is_none_rather_than_zero_without_a_denominator(self):
        doc = _build(counts={'baseline': _counts(tr=0, wf=5, deny=5),
                             'current': _counts(tr=0, wf=0, deny=0)})
        assert doc['window']['block_rate'] is None
        assert doc['comparison']['baseline']['block_rate'] is None

    def test_delta_is_none_when_the_baseline_rate_is_unknown(self):
        doc = _build(counts={'baseline': _counts(tr=0, wf=0, deny=0),
                             'current': _counts(tr=10_000, wf=10, deny=10)})
        assert doc['comparison']['block_rate_delta'] is None

    def test_segments_of_different_length_are_still_comparable_as_rates(self):
        # Baseline is a third the length but twice the block rate.
        doc = _build(
            meta=_meta(baseline_days=10, span_days=30),
            counts={'baseline': _counts(tr=10_000, wf=100, deny=100),
                    'current': _counts(tr=20_000, wf=100, deny=100)},
        )
        assert doc['comparison']['baseline']['block_rate'] == pytest.approx(100.0)
        assert doc['comparison']['current']['block_rate'] == pytest.approx(50.0)
        assert doc['comparison']['block_rate_delta'] == pytest.approx(-0.5)

    def test_comparable_is_false_when_a_half_carried_no_traffic(self):
        doc = _build(counts={'baseline': _counts(tr=0), 'current': _counts(tr=100)})
        assert doc['comparison']['comparable'] is False


class TestWindowSplit:
    def test_segments_are_adjacent_and_gapless(self):
        start, end = WINDOW_START, WINDOW_START + 30 * DAY
        mid, baseline_seconds, current_seconds = _split_window(start, end, 7)
        assert mid == start + 7 * DAY
        assert baseline_seconds + current_seconds == end - start
        # Half-open [start, mid) and [mid, end): the boundary instant is
        # shared, not skipped.
        assert start + baseline_seconds == mid

    def test_baseline_is_clamped_to_half_the_window(self):
        start, end = WINDOW_START, WINDOW_START + 10 * DAY
        mid, baseline_seconds, current_seconds = _split_window(start, end, 30)
        assert baseline_seconds == 5 * DAY
        assert current_seconds == 5 * DAY
        assert mid < end

    def test_neither_segment_can_collapse_to_nothing(self):
        start, end = WINDOW_START, WINDOW_START + 3600
        mid, baseline_seconds, current_seconds = _split_window(start, end, 7)
        assert baseline_seconds > 0
        assert current_seconds > 0
        assert start < mid < end


class TestTrialRange:
    def test_defaults_to_the_last_thirty_days(self):
        now = datetime(2026, 12, 1, tzinfo=timezone.utc)
        start, end = _trial_range(None, None, now=now)
        assert end == int(now.timestamp())
        assert end - start == 30 * DAY

    def test_end_is_clamped_to_now_for_a_trial_still_running(self):
        now = datetime(2026, 12, 1, tzinfo=timezone.utc)
        start, end = _trial_range('2026-11-01T00:00', '2026-12-25T00:00', now=now)
        assert end == int(now.timestamp())

    def test_a_window_longer_than_retention_is_refused(self):
        now = datetime(2026, 12, 1, tzinfo=timezone.utc)
        with pytest.raises(ValueError):
            _trial_range('2026-01-01T00:00', '2026-12-01T00:00', now=now)

    def test_an_inverted_window_is_refused(self):
        now = datetime(2026, 12, 1, tzinfo=timezone.utc)
        with pytest.raises(ValueError):
            _trial_range('2026-11-20T00:00', '2026-11-10T00:00', now=now)


class TestVerdict:
    def test_no_verdict_when_the_window_carried_nothing(self):
        doc = _build()
        assert doc['verdict'] is None

    def test_passive_mode_says_nothing_was_actually_blocked(self):
        doc = _build(
            counts={'baseline': _counts(tr=1000, wf=50, deny=50),
                    'current': _counts(tr=1000, wf=50, deny=50)},
            security_config={'protection_mode': 'Passive'},
        )
        assert doc['verdict']['tone'] == 'warning'
        assert 'passive' in doc['verdict']['headline'].lower()
        assert 'would' in doc['verdict']['headline']

    def test_zero_blocks_is_not_reported_as_a_clean_bill_of_health(self):
        doc = _build(counts={'baseline': _counts(tr=5000), 'current': _counts(tr=5000)})
        verdict = doc['verdict']
        assert verdict['tone'] == 'neutral'
        assert 'not engaging' in verdict['confidence']

    def test_a_high_false_positive_share_is_a_warning(self):
        doc = _build(
            counts={'baseline': _counts(tr=10_000, wf=100, deny=100),
                    'current': _counts(tr=10_000, wf=100, deny=100)},
            sample=_sample(rows=200, pages_fetched=1),
            fp_groups=[_group(count=150, deny_count=150, fp_confidence=90),
                       _group(attack_type='XSS', count=50, deny_count=50, fp_confidence=10)],
        )
        assert doc['verdict']['tone'] == 'warning'
        assert doc['blocked']['fp_share'] == pytest.approx(0.75)

    def test_a_low_false_positive_share_is_good(self):
        doc = _build(
            counts={'baseline': _counts(tr=10_000, wf=100, deny=100),
                    'current': _counts(tr=10_000, wf=100, deny=100)},
            sample=_sample(rows=200, pages_fetched=1),
            fp_groups=[_group(count=200, deny_count=200, fp_confidence=5)],
        )
        assert doc['verdict']['tone'] == 'good'

    def test_confidence_always_says_the_comparison_is_uncontrolled(self):
        doc = _build(
            counts={'baseline': _counts(tr=10_000, wf=10, deny=10),
                    'current': _counts(tr=10_000, wf=10, deny=10)},
            sample=_sample(rows=20, pages_fetched=1),
            fp_groups=[_group(count=20, deny_count=20, fp_confidence=0)],
        )
        assert 'uncontrolled' in doc['verdict']['confidence']

    def test_groups_that_never_blocked_do_not_count_toward_the_fp_share(self):
        doc = _build(
            counts={'baseline': _counts(tr=10_000, wf=100, deny=10),
                    'current': _counts(tr=10_000, wf=100, deny=10)},
            sample=_sample(rows=200, pages_fetched=1),
            fp_groups=[_group(count=180, deny_count=0, fp_confidence=95),
                       _group(attack_type='XSS', count=20, deny_count=20, fp_confidence=0)],
        )
        assert doc['blocked']['fp_share'] == pytest.approx(0.0)


class TestMissingVsZero:
    def test_zero_tuning_changes_is_a_measured_zero_not_a_gap(self):
        doc = _build(snapshots=[])
        assert doc['tuning']['count'] == 0
        assert not [g for g in doc['missing'] if 'uning' in g['what']]

    def test_an_absent_trend_is_a_gap(self):
        doc = _build(metric_snapshots=[])
        assert [g for g in doc['missing'] if g['what'] == 'Security trend']

    def test_a_present_trend_is_not_a_gap(self):
        doc = _build(metric_snapshots=[{'captured_at': 'x', 'blocked_count': 3}])
        assert not [g for g in doc['missing'] if g['what'] == 'Security trend']

    def test_blocked_requests_with_no_sampled_rows_is_a_gap(self):
        doc = _build(
            counts={'baseline': _counts(tr=100, wf=50, deny=50),
                    'current': _counts(tr=100, wf=50, deny=50)},
            fp_groups=[],
        )
        assert [g for g in doc['missing'] if g['what'] == 'Attack-type breakdown']

    def test_unreadable_security_config_is_a_gap(self):
        doc = _build(security_config={})
        assert [g for g in doc['missing'] if g['what'] == 'Protection mode']

    def test_every_gap_says_what_to_do_about_it(self):
        doc = _build(security_config={}, perf=None, metric_snapshots=[])
        assert doc['missing']
        for gap in doc['missing']:
            assert gap['what'] and gap['why'] and gap['how']


class TestGeneratedLimits:
    def test_sampling_factor_names_the_real_numbers(self):
        doc = _build(
            counts={'baseline': _counts(tr=50_000, wf=24_000, deny=100),
                    'current': _counts(tr=50_000, wf=24_210, deny=100)},
            sample=_sample(rows=3000, pages_fetched=3),
        )
        factor_limit = [l for l in doc['limits'] if '3,000' in l]
        assert factor_limit, doc['limits']
        assert '48,210' in factor_limit[0]
        assert 'headline counts are exact' in factor_limit[0]

    def test_no_sampling_caveat_when_the_sample_covered_the_window(self):
        doc = _build(
            counts={'baseline': _counts(tr=100, wf=10, deny=5),
                    'current': _counts(tr=100, wf=10, deny=5)},
            sample=_sample(rows=20, pages_fetched=1),
        )
        assert not [l for l in doc['limits'] if 'of the window' in l]

    def test_a_sample_stopped_by_the_budget_says_so(self):
        doc = _build(sample=_sample(rows=2000, pages_fetched=2, stopped_reason='budget'))
        assert [l for l in doc['limits'] if 'time budget' in l]

    def test_a_sample_stopped_by_an_error_says_so(self):
        doc = _build(sample=_sample(rows=1000, pages_fetched=1, stopped_reason='error'))
        assert [l for l in doc['limits'] if 'API error' in l]

    def test_incomplete_trend_coverage_is_measured_not_asserted(self):
        doc = _build(
            counts={'baseline': _counts(tr=10_000, wf=5000, deny=5000),
                    'current': _counts(tr=10_000, wf=5000, deny=5000)},
            metric_snapshots=[{'captured_at': 'x', 'blocked_count': 1000}],
        )
        assert doc['trend']['coverage'] == pytest.approx(0.1)
        assert doc['trend']['complete'] is False
        assert [l for l in doc['limits'] if '10.0%' in l]

    def test_complete_trend_coverage_produces_no_caveat(self):
        doc = _build(
            counts={'baseline': _counts(tr=10_000, wf=100, deny=50),
                    'current': _counts(tr=10_000, wf=100, deny=50)},
            metric_snapshots=[{'captured_at': 'x', 'blocked_count': 100}],
        )
        assert doc['trend']['complete'] is True
        assert not [l for l in doc['limits'] if 'Read the shape of the line' in l]

    def test_tuning_count_is_always_declared_a_floor(self):
        doc = _build()
        assert [l for l in doc['limits'] if 'floor, not a total' in l]

    def test_the_two_logs_are_never_presented_as_one_total(self):
        doc = _build()
        assert 'must not be added together' in doc['limits'][-1]

    def test_a_window_past_retention_is_flagged(self):
        doc = _build(meta=_meta(span_days=50), retention_days=30)
        assert [l for l in doc['limits'] if '50 days' in l]


class TestTuning:
    def test_counts_every_snapshot_not_every_distinct_template(self):
        snaps = [
            {'resource_type': 'template_apply', 'resource_label': 'Gold', 'is_reverted': False},
            {'resource_type': 'template_apply', 'resource_label': 'Gold', 'is_reverted': False},
            {'resource_type': 'fp_url_allow_create', 'resource_label': 'rule', 'is_reverted': True},
        ]
        doc = _build(snapshots=snaps)
        assert doc['tuning']['count'] == 3
        assert doc['tuning']['by_type']['template_apply'] == 2
        assert doc['tuning']['reverted_count'] == 1


# --------------------------------------------------------------------------
# Route tests
# --------------------------------------------------------------------------

class StubWaasClient:
    """Stands in for WaasClient in trial.report().

    `counts` maps a `(LogType, Action)` key to the total returned for **each**
    count query, so a symmetric window reports twice that over both halves.
    Pass a callable for `(key, from_epoch, to_epoch) -> int` when a test needs
    the two halves to differ.
    """

    def __init__(self, *, counts=None, waf_rows=None, access_rows=None,
                 security=None, fail_on=()):
        self.counts = counts if counts is not None else {}
        self.waf_rows = waf_rows or []
        self.access_rows = access_rows or []
        self.security = security if security is not None else {'protection_mode': 'Active'}
        self.fail_on = set(fail_on)
        self.calls = []

    def get_application(self, app_id):
        return {'name': app_id, 'endpoints': {'domains': []}}

    def get_security_config(self, app_id):
        return self.security

    def _count_for(self, key, from_epoch, to_epoch):
        if callable(self.counts):
            return self.counts(key, from_epoch, to_epoch)
        return self.counts.get(key, 0)

    def get_logs(self, app_id, quick_range='r_24h', page=1, items_per_page=50,
                 from_epoch=None, to_epoch=None, filter_fields=None, timeout=None):
        fields = filter_fields or {}
        log_type = (fields.get('LogType') or [{}])[0].get('value')
        action = (fields.get('Action') or [{}])[0].get('value')
        key = (log_type, action)
        self.calls.append({
            'key': key, 'page': page, 'items_per_page': items_per_page,
            'from': from_epoch, 'to': to_epoch,
        })
        if key in self.fail_on:
            raise WaasApiError('upstream exploded')

        total = self._count_for(key, from_epoch, to_epoch)
        if items_per_page == 1:
            return {'results': [], 'count': total}

        rows = self.waf_rows if log_type == 'WF' else self.access_rows
        offset = (page - 1) * items_per_page
        return {'results': rows[offset:offset + items_per_page],
                'count': total or len(rows)}

    @property
    def count_calls(self):
        return [c for c in self.calls if c['items_per_page'] == 1]


@pytest.fixture
def user(app, db):
    u = User(username='trial-tester', email='trial@example.com', role='user', is_active=True)
    u.set_password('x')
    db.session.add(u)
    db.session.commit()
    return u


@pytest.fixture
def account(app, db, user):
    acc = WaasAccount(user_id=user.id, account_name='Acme WaaS', is_active=True)
    acc.api_key = 'v4-key'
    db.session.add(acc)
    db.session.commit()
    return acc


@pytest.fixture
def logged_in_client(client, user):
    with client.session_transaction() as sess:
        sess['_user_id'] = str(user.id)
        sess['_fresh'] = True
    return client


class TestCountQueries:
    def test_headline_counts_come_from_count_only_queries(
        self, logged_in_client, account, monkeypatch
    ):
        stub = StubWaasClient(
            counts={('TR', None): 25_000, ('WF', None): 400, ('WF', 'DENY'): 150},
            waf_rows=[{'AttackType': 'SQLi', 'Action': 'DENY', 'RuleID': 'r1'}],
            access_rows=[{'HTTPStatus': 200}],
        )
        monkeypatch.setattr('app.routes.applications.WaasClient.from_account', lambda acc: stub)

        resp = logged_in_client.get(f'/trial/{account.id}/shop.example.com')
        assert resp.status_code == 200

        # Six count queries: three filters over each half of the window.
        assert len(stub.count_calls) == 6
        assert all(c['items_per_page'] == 1 for c in stub.count_calls)
        keys = sorted({c['key'] for c in stub.count_calls},
                      key=lambda k: (k[0] or '', k[1] or ''))
        assert keys == [('TR', None), ('WF', None), ('WF', 'DENY')]

        # 2 x 25,000 requests and 2 x 150 blocks, not the one sampled row.
        body = resp.get_data(as_text=True)
        assert '50,000' in body
        assert '300' in body

    def test_both_segments_are_queried_over_adjacent_half_open_windows(
        self, logged_in_client, account, monkeypatch
    ):
        stub = StubWaasClient(counts={('TR', None): 10})
        monkeypatch.setattr('app.routes.applications.WaasClient.from_account', lambda acc: stub)

        resp = logged_in_client.get(f'/trial/{account.id}/shop.example.com?baseline_days=7')
        assert resp.status_code == 200

        traffic_windows = sorted(
            (c['from'], c['to']) for c in stub.count_calls if c['key'] == ('TR', None)
        )
        assert len(traffic_windows) == 2
        (b_start, b_end), (c_start, c_end) = traffic_windows
        assert b_end == c_start            # adjacent — no gap, no overlap
        assert b_end - b_start == 7 * DAY
        assert c_end - c_start == 23 * DAY

    def test_the_denied_filter_combines_two_fields(
        self, logged_in_client, account, monkeypatch
    ):
        # Two conditions on the *same* field would OR; these are different
        # fields, so they AND into "WAF events that were denied".
        assert FILTER_WAF_DENIED['LogType'] == FILTER_WAF['LogType']
        assert FILTER_WAF_DENIED['Action'][0]['value'] == 'DENY'
        assert 'Action' not in FILTER_WAF
        assert 'Action' not in FILTER_TRAFFIC


class TestTrialReportRoute:
    def test_page_renders_for_an_account_with_no_activity(
        self, logged_in_client, account, monkeypatch
    ):
        stub = StubWaasClient()
        monkeypatch.setattr('app.routes.applications.WaasClient.from_account', lambda acc: stub)

        resp = logged_in_client.get(f'/trial/{account.id}/shop.example.com')
        assert resp.status_code == 200
        body = resp.get_data(as_text=True)
        assert 'Trial Report' in body
        assert 'No configuration changes were recorded' in body

    def test_page_still_renders_if_the_log_fetch_fails(
        self, logged_in_client, account, monkeypatch
    ):
        stub = StubWaasClient(fail_on={('WF', None)})
        monkeypatch.setattr('app.routes.applications.WaasClient.from_account', lambda acc: stub)

        resp = logged_in_client.get(f'/trial/{account.id}/shop.example.com')
        assert resp.status_code == 200
        assert 'Some data could not be fetched' in resp.get_data(as_text=True)

    def test_an_unowned_account_is_refused(self, app, db, logged_in_client, monkeypatch):
        other = User(username='trial-other', email='other@example.com', role='user', is_active=True)
        other.set_password('x')
        db.session.add(other)
        db.session.commit()
        foreign = WaasAccount(user_id=other.id, account_name='Not Yours', is_active=True)
        foreign.api_key = 'k'
        db.session.add(foreign)
        db.session.commit()

        resp = logged_in_client.get(f'/trial/{foreign.id}/shop.example.com')
        assert resp.status_code == 302

    def test_only_config_snapshots_inside_the_window_are_counted(
        self, app, db, logged_in_client, user, account, monkeypatch
    ):
        stub = StubWaasClient()
        monkeypatch.setattr('app.routes.applications.WaasClient.from_account', lambda acc: stub)

        now = datetime.utcnow()
        inside = ConfigSnapshot(
            user_id=user.id, account_id=account.id, app_id='shop.example.com',
            resource_type='template_apply', resource_label='Inside the trial',
            payload_before='{}', payload_applied='{}', created_at=now - timedelta(days=3),
        )
        outside = ConfigSnapshot(
            user_id=user.id, account_id=account.id, app_id='shop.example.com',
            resource_type='template_apply', resource_label='Long before the trial',
            payload_before='{}', payload_applied='{}', created_at=now - timedelta(days=200),
        )
        db.session.add_all([inside, outside])
        db.session.commit()

        resp = logged_in_client.get(f'/trial/{account.id}/shop.example.com')
        body = resp.get_data(as_text=True)
        assert 'Inside the trial' in body
        assert 'Long before the trial' not in body

    def test_trend_is_built_from_snapshots_inside_the_window(
        self, app, db, logged_in_client, account, monkeypatch
    ):
        stub = StubWaasClient(counts={('WF', 'DENY'): 5})
        monkeypatch.setattr('app.routes.applications.WaasClient.from_account', lambda acc: stub)

        now = datetime.utcnow()
        db.session.add(SecurityMetricSnapshot(
            account_id=account.id, app_id='shop.example.com', app_name='shop.example.com',
            captured_at=now - timedelta(days=2), quick_range='r_1h', blocked_count=4,
        ))
        db.session.commit()

        resp = logged_in_client.get(f'/trial/{account.id}/shop.example.com')
        body = resp.get_data(as_text=True)
        assert 'Blocked events over the trial' in body
        assert 'hourly snapshots' in body

    def test_an_impossible_window_is_refused_rather_than_guessed_at(
        self, logged_in_client, account, monkeypatch
    ):
        stub = StubWaasClient()
        monkeypatch.setattr('app.routes.applications.WaasClient.from_account', lambda acc: stub)

        resp = logged_in_client.get(
            f'/trial/{account.id}/shop.example.com'
            '?start=2026-11-20T00:00&end=2026-11-10T00:00'
        )
        assert resp.status_code == 302
        assert not stub.calls
