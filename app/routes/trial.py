"""Trial report — did this WaaS trial earn the renewal?

One read-only page per application over an explicit date range, assembled
from sources that already exist: the logs API, `ConfigSnapshot` history, and
the hourly `SecurityMetricSnapshot` trend. Nothing here writes.

The route does all fetching and hands plain dicts to `app.trial_report`,
which holds the judgement and the prose — the same split `app/routes/review.py`
and `app/review_service.py` use.

**Headline numbers come from count-only queries, never from a page of rows.**
`get_logs(..., items_per_page=1)` returns the API's exact total for a filter
and a window at the cost of one request; that is the primitive
`app/logpull/source.py:count` is built on. Row fetches are capped at 1000 per
page, so anything derived from rows (attack grouping, false-positive scoring)
is a sample and is reported as one. `/review` does not make this distinction
and presents a single page as a total; this page must not inherit that.

Windows are half-open `[start, end)` throughout, matching the log-pull
engine. The baseline and current segments share a boundary instant rather
than using `mid + 1`, which would open a one-second hole that silently drops
rows.
"""
import logging
import time
from datetime import datetime, timezone

from flask import (Blueprint, flash, g, redirect, render_template, request,
                   session, url_for)
from flask_babel import gettext as _
from flask_login import login_required, current_user

from app import traffic_insights, trial_report
from app.fp_scoring import group_waf_logs
from app.models import ConfigSnapshot, SecurityMetricSnapshot, get_user_accounts
from app.routes.applications import get_client_for_account
from app.routes.config_history import RESOURCE_TYPE_BADGES, RESOURCE_TYPE_LABELS
from app.routes.traffic import RangeError, _parse_instant
from app.waas_client import WaasApiError

bp = Blueprint('trial', __name__, url_prefix='/trial')

logger = logging.getLogger(__name__)

#: `r_60d` is the longest quick range the API offers, which is the clearest
#: signal available about how far back the logs actually go.
TRIAL_LOG_RETENTION_DAYS = 60
TRIAL_MAX_SPAN_DAYS = 60
TRIAL_DEFAULT_SPAN_DAYS = 30
TRIAL_DEFAULT_BASELINE_DAYS = 7

#: Row sample backing the breakdowns. Three pages stays well under the API's
#: 10k pagination ceiling and returns promptly; the budget is a floor under
#: how long the page can take when the API is slow, not a target.
TRIAL_WAF_SAMPLE_PAGES = 3
TRIAL_SAMPLE_PAGE_SIZE = 1000
TRIAL_SAMPLE_BUDGET_SECONDS = 45

#: Filters on *different* fields AND together, so WF + DENY is "blocked".
#: Two conditions on the *same* field would OR, which is why `Action` carries
#: a single condition rather than a list of them.
FILTER_WAF = {'LogType': [{'condition': 'is', 'value': 'WF'}]}
FILTER_TRAFFIC = {'LogType': [{'condition': 'is', 'value': 'TR'}]}
FILTER_WAF_DENIED = {
    'LogType': [{'condition': 'is', 'value': 'WF'}],
    'Action': [{'condition': 'is', 'value': 'DENY'}],
}


@bp.route('/')
@login_required
def index():
    """Launcher page: account -> application picker, mirroring review.index."""
    accounts = get_user_accounts(current_user)

    account_id = request.args.get('account_id', type=int)
    if account_id:
        session['current_account_id'] = account_id
    elif g.current_account:
        account_id = g.current_account.id

    selected_account = None
    applications = []

    if account_id:
        client, selected_account, perm = get_client_for_account(account_id)
        if client:
            try:
                result = client.list_applications_v2()
                applications = result.get('results', [])
            except WaasApiError as e:
                flash(_('Failed to load applications: %(error)s', error=str(e)), 'danger')

    return render_template(
        'trial/index.html',
        accounts=accounts,
        selected_account=selected_account,
        applications=applications,
    )


def _trial_range(start_text, end_text, now=None):
    """Validate an explicit `[start, end)`, or default to the last 30 days.

    Deliberately not `app.routes.traffic._custom_range`: that one caps the
    span at 30 days and refuses a recent end because it is about to schedule
    a full log pull. This page issues count queries against a window that has
    already happened, so it needs neither restriction — but it does need its
    own, since a window longer than the API's retention would quietly report
    a partial total as a complete one.
    """
    now_epoch = int((now or datetime.now(timezone.utc)).timestamp())

    if not (start_text or '').strip() and not (end_text or '').strip():
        return now_epoch - TRIAL_DEFAULT_SPAN_DAYS * 86400, now_epoch

    start = _parse_instant(start_text)
    end = _parse_instant(end_text)

    if end <= start:
        raise RangeError(_('The end of the trial must be after the start.'))
    if start >= now_epoch:
        raise RangeError(_('The trial window starts in the future.'))
    # A window ending "now or later" is the common case for a trial still
    # running. Clamping is honest because the end actually used is the one
    # printed on the report.
    end = min(end, now_epoch)
    if end - start > TRIAL_MAX_SPAN_DAYS * 86400:
        raise RangeError(
            _('That window covers %(days)s days; the maximum is %(max)s.',
              days=round((end - start) / 86400, 1), max=TRIAL_MAX_SPAN_DAYS))
    return start, end


def _split_window(start, end, baseline_days):
    """Half-open `[start, mid)` and `[mid, end)` — adjacent, no gap, no overlap.

    The requested baseline is clamped to half the window so neither segment
    can collapse to nothing; a baseline longer than the remainder is not a
    baseline.
    """
    span = end - start
    requested = max(1, baseline_days) * 86400
    baseline_seconds = max(1, min(requested, span // 2 or 1))
    mid = start + baseline_seconds
    return mid, baseline_seconds, end - mid


def _count(client, app_id, filter_fields, start, end):
    """The API's exact total for one filter over one window. One request."""
    result = client.get_logs(
        app_id, page=1, items_per_page=1,
        from_epoch=start, to_epoch=end,
        filter_fields=filter_fields,
    )
    return (result.get('count') if isinstance(result, dict) else 0) or 0


def _segment_counts(client, app_id, start, end):
    return {
        'tr': _count(client, app_id, FILTER_TRAFFIC, start, end),
        'wf': _count(client, app_id, FILTER_WAF, start, end),
        'deny': _count(client, app_id, FILTER_WAF_DENIED, start, end),
    }


def _sample_waf(client, app_id, start, end, clock=time.monotonic):
    """Bounded row sample for the attack-type breakdown.

    Stops for one of three reasons, and which one matters to the reader: the
    window ran out (complete, no caveat), the API failed, or the time budget
    expired. Only the last two produce a limits entry, so "stopped_reason"
    stays None on the clean path.
    """
    rows = []
    pages_fetched = 0
    stopped_reason = None
    deadline = clock() + TRIAL_SAMPLE_BUDGET_SECONDS

    for page in range(1, TRIAL_WAF_SAMPLE_PAGES + 1):
        if page > 1 and clock() >= deadline:
            stopped_reason = 'budget'
            break
        try:
            result = client.get_logs(
                app_id, page=page, items_per_page=TRIAL_SAMPLE_PAGE_SIZE,
                from_epoch=start, to_epoch=end, filter_fields=FILTER_WAF,
            )
        except WaasApiError as e:
            logger.warning('Trial report: WAF sample page %s failed for app=%s: %s',
                           page, app_id, e)
            stopped_reason = 'error'
            break

        batch = (result.get('results') if isinstance(result, dict) else None) or []
        rows.extend(batch)
        pages_fetched += 1
        if len(batch) < TRIAL_SAMPLE_PAGE_SIZE:
            break

    return rows, {
        'rows': len(rows),
        'pages_fetched': pages_fetched,
        'pages_requested': TRIAL_WAF_SAMPLE_PAGES,
        'stopped_reason': stopped_reason,
    }


def _snapshot_to_dict(snap):
    return {
        'id': snap.id,
        'resource_type': snap.resource_type,
        'resource_label': snap.resource_label,
        'section': snap.section,
        'created_at': snap.created_at,
        'is_reverted': snap.is_reverted,
    }


@bp.route('/<int:account_id>/<app_id>')
@login_required
def report(account_id, app_id):
    """Trial report for one application over one explicit window."""
    client, account, perm = get_client_for_account(account_id)
    if not client:
        flash(_('Account not found or inactive.'), 'danger')
        return redirect(url_for('trial.index'))

    try:
        start, end = _trial_range(request.args.get('start'), request.args.get('end'))
    except RangeError as e:
        flash(str(e), 'warning')
        return redirect(url_for('trial.index', account_id=account_id))

    baseline_days = request.args.get('baseline_days', TRIAL_DEFAULT_BASELINE_DAYS, type=int)
    mid, baseline_seconds, current_seconds = _split_window(start, end, baseline_days)

    application = {}
    security_config = {}
    counts = {'baseline': {}, 'current': {}}
    fp_groups = []
    sample_meta = {'rows': 0, 'pages_fetched': 0,
                   'pages_requested': TRIAL_WAF_SAMPLE_PAGES, 'stopped_reason': None}
    perf = None
    error = None

    try:
        application = client.get_application(app_id)
        security_config = client.get_security_config(app_id)

        counts['baseline'] = _segment_counts(client, app_id, start, mid)
        counts['current'] = _segment_counts(client, app_id, mid, end)

        waf_rows, sample_meta = _sample_waf(client, app_id, start, end)
        fp_groups = group_waf_logs(waf_rows)

        access_result = client.get_logs(
            app_id, page=1, items_per_page=TRIAL_SAMPLE_PAGE_SIZE,
            from_epoch=start, to_epoch=end, filter_fields=FILTER_TRAFFIC,
        )
        access_rows = access_result.get('results', [])
        # The exact window total, not this page's length, so `sample.truncated`
        # describes the window rather than the page.
        perf = traffic_insights.analyze(
            access_rows,
            total_from_api=(counts['baseline'].get('tr', 0) + counts['current'].get('tr', 0)),
        )
    except WaasApiError as e:
        error = str(e)
        logger.warning('Trial report data fetch failed for account=%s app=%s: %s',
                       account_id, app_id, e)

    # Naive UTC, because every DateTime column in the app is written with
    # `datetime.utcnow()` and comparing those against an aware value raises.
    window_start_dt = datetime.fromtimestamp(start, timezone.utc).replace(tzinfo=None)
    window_end_dt = datetime.fromtimestamp(end, timezone.utc).replace(tzinfo=None)

    snapshots = (
        ConfigSnapshot.query
        .filter(
            ConfigSnapshot.account_id == account_id,
            ConfigSnapshot.app_id == app_id,
            ConfigSnapshot.created_at >= window_start_dt,
            ConfigSnapshot.created_at < window_end_dt,
        )
        .order_by(ConfigSnapshot.created_at.asc())
        .all()
    )

    metric_rows = (
        SecurityMetricSnapshot.query
        .filter(
            SecurityMetricSnapshot.account_id == account_id,
            SecurityMetricSnapshot.app_id == app_id,
            SecurityMetricSnapshot.captured_at >= window_start_dt,
            SecurityMetricSnapshot.captured_at < window_end_dt,
        )
        .order_by(SecurityMetricSnapshot.captured_at.asc())
        .all()
    )

    meta = {
        'app_name': app_id,
        'account_name': account.account_name,
        'window_start': start,
        'window_end': end,
        'split_at': mid,
        'span_days': round((end - start) / 86400, 1),
        'baseline_days': round(baseline_seconds / 86400, 1),
        'baseline_seconds': baseline_seconds,
        'current_seconds': current_seconds,
        'generated_at': datetime.now(timezone.utc).isoformat(),
    }

    doc = trial_report.build(
        meta,
        counts=counts,
        fp_groups=fp_groups,
        sample=sample_meta,
        snapshots=[_snapshot_to_dict(s) for s in snapshots],
        metric_snapshots=[m.to_dict() for m in metric_rows],
        perf=perf,
        security_config=security_config,
        retention_days=TRIAL_LOG_RETENTION_DAYS,
    )

    return render_template(
        'trial/report.html',
        account=account,
        app_id=app_id,
        application=application,
        doc=doc,
        error=error,
        form_start=window_start_dt.strftime('%Y-%m-%dT%H:%M'),
        form_end=window_end_dt.strftime('%Y-%m-%dT%H:%M'),
        baseline_days=int(round(baseline_seconds / 86400)) or 1,
        resource_labels=RESOURCE_TYPE_LABELS,
        resource_badges=RESOURCE_TYPE_BADGES,
    )
