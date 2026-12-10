"""Traffic Analysis Advisor — which applications is a pull worth running on?

Its own blueprint rather than more routes on `traffic`, following the split
`traffic_compare` already established: `traffic` owns `/traffic`,
`traffic_compare` owns `/traffic/compare`, and this owns `/traffic/advisor`.
Registration order matters for the more specific prefixes.

Account access is owner-only, matching the Consolidation Advisor: a report
that ranks every application by traffic and names its attack share is an
account-wide disclosure, not a per-application one.
"""
import logging
import uuid

from flask import (Blueprint, current_app, flash, g, jsonify, redirect,
                   render_template, request, session, url_for)
from flask_babel import gettext as _
from flask_login import current_user, login_required

from app import db, limiter, socketio
from app.background_tasks import run_traffic_advisor_scan
from app.models import AuditLog, TrafficAdvisorScan, WaasAccount, get_user_accounts
from app.socketio_events import pending_join
from app.traffic_advisor import signals as sig

bp = Blueprint('traffic_advisor', __name__, url_prefix='/traffic/advisor')

logger = logging.getLogger(__name__)

STATUS_BADGES = {
    TrafficAdvisorScan.STATUS_PENDING: 'bg-secondary',
    TrafficAdvisorScan.STATUS_SCANNING: 'bg-info',
    TrafficAdvisorScan.STATUS_COMPLETE: 'bg-success',
    TrafficAdvisorScan.STATUS_ERROR: 'bg-danger',
}

TIER_BADGES = {
    'analyze-now': 'bg-success',
    'analyze-sampled': 'bg-warning text-dark',
    'advisory': 'bg-info text-dark',
    'no-signal': 'bg-secondary',
    'below-floor': 'bg-light text-dark border',
    'unassessed': 'bg-danger',
}

#: Window the scan measures. Fixed at 30 days because that is the hard ceiling
#: on the v2 bandwidth report — `r_45d` and above return HTTP 500 — and a
#: byte figure over a different window than the request counts would make the
#: two rankings incomparable.
WINDOW_DAYS = 30


def _get_account_for_user(account_id):
    return WaasAccount.query.filter_by(id=account_id, user_id=current_user.id).first()


def _get_scan_for_user(scan_id):
    return TrafficAdvisorScan.query.filter_by(
        id=scan_id, user_id=current_user.id).first_or_404()


@bp.route('/')
@login_required
def index():
    """Account picker and this user's scan history.

    Scoped to one account by default so the navbar's account switcher is
    honoured; `account_id=all` is the explicit opt-out, as on the
    Consolidation Advisor.
    """
    accounts = get_user_accounts(current_user)

    requested = (request.args.get('account_id') or '').strip()
    show_all = requested.lower() == 'all'

    selected_account = None
    if not show_all:
        account_id = request.args.get('account_id', type=int)
        if account_id:
            selected_account = _get_account_for_user(account_id)
            if selected_account:
                session['current_account_id'] = selected_account.id
        elif g.current_account:
            selected_account = _get_account_for_user(g.current_account.id)

    scans_query = TrafficAdvisorScan.query.filter_by(user_id=current_user.id)
    if selected_account:
        scans_query = scans_query.filter_by(account_id=selected_account.id)
    scans = scans_query.order_by(TrafficAdvisorScan.created_at.desc()).limit(25).all()

    default_account = selected_account
    if default_account is None and g.current_account:
        default_account = _get_account_for_user(g.current_account.id)

    return render_template(
        'traffic_advisor/index.html',
        accounts=accounts,
        selected_account=selected_account,
        default_account=default_account,
        scans=scans,
        status_badges=STATUS_BADGES,
        window_days=WINDOW_DAYS,
        floor_requests=sig.FLOOR_REQUESTS,
        floor_gb=sig.FLOOR_BYTES // 1024 ** 3,
    )


@bp.route('/scan', methods=['POST'])
@login_required
@limiter.limit('5 per minute')
def start_scan():
    account_id = request.form.get('account_id', type=int)
    account = _get_account_for_user(account_id) if account_id else None
    if not account:
        flash(_('Account not found.'), 'danger')
        return redirect(url_for('traffic_advisor.index'))

    if not account.is_active:
        flash(_('Account "%(name)s" is deactivated.', name=account.account_name),
              'warning')
        return redirect(url_for('traffic_advisor.index', account_id=account.id))

    # Hundreds of exact counts against the customer's account. Two at once on
    # the same account would double that for no benefit.
    running = TrafficAdvisorScan.query.filter(
        TrafficAdvisorScan.user_id == current_user.id,
        TrafficAdvisorScan.account_id == account.id,
        TrafficAdvisorScan.status.in_(TrafficAdvisorScan.ACTIVE_STATUSES),
    ).first()
    if running:
        flash(_('A scan is already running for this account.'), 'info')
        return redirect(url_for('traffic_advisor.watch_scan', scan_id=running.id))

    session_id = str(uuid.uuid4())
    scan = TrafficAdvisorScan(
        user_id=current_user.id,
        account_id=account.id,
        status=TrafficAdvisorScan.STATUS_PENDING,
        session_id=session_id,
        window_days=WINDOW_DAYS,
    )
    db.session.add(scan)
    db.session.commit()

    AuditLog.log(
        user_id=current_user.id,
        action='traffic_advisor_scan',
        resource_type='waas_account',
        resource_id=account.id,
        details=f'Started traffic advisor scan for account {account.account_name}',
        ip_address=request.remote_addr,
    )

    # Pre-create the join-signal Event before spawning, or the browser's join
    # can arrive first and be dropped. Same race as the profiler.
    pending_join(session_id)

    real_app = current_app._get_current_object()
    socketio.start_background_task(
        run_traffic_advisor_scan, real_app, scan.id, session_id)

    return redirect(url_for('traffic_advisor.watch_scan', scan_id=scan.id))


@bp.route('/<int:scan_id>/watch')
@login_required
def watch_scan(scan_id):
    scan = _get_scan_for_user(scan_id)

    if scan.status == TrafficAdvisorScan.STATUS_COMPLETE:
        return redirect(url_for('traffic_advisor.report', scan_id=scan.id))
    if scan.status == TrafficAdvisorScan.STATUS_ERROR:
        flash(_('Scan failed: %(err)s', err=scan.error_message or 'unknown error'),
              'danger')
        return redirect(url_for('traffic_advisor.index', account_id=scan.account_id))

    return render_template('traffic_advisor/watch.html',
                           scan=scan, session_id=scan.session_id)


@bp.route('/<int:scan_id>/status')
@login_required
def scan_status(scan_id):
    """Durable progress, polled as a fallback when SocketIO events are lost."""
    scan = _get_scan_for_user(scan_id)
    payload = scan.to_dict()
    if scan.status == TrafficAdvisorScan.STATUS_COMPLETE:
        payload['redirect_url'] = url_for('traffic_advisor.report', scan_id=scan.id)
    return jsonify(payload)


@bp.route('/<int:scan_id>/report')
@login_required
def report(scan_id):
    """The finished report. A database read — never a second pass over the API."""
    scan = _get_scan_for_user(scan_id)

    if scan.status != TrafficAdvisorScan.STATUS_COMPLETE:
        return redirect(url_for('traffic_advisor.watch_scan', scan_id=scan.id))

    document = scan.result
    if not document:
        flash(_('This scan completed but stored no report.'), 'warning')
        return redirect(url_for('traffic_advisor.index', account_id=scan.account_id))

    return render_template('traffic_advisor/report.html',
                           scan=scan, doc=document, tier_badges=TIER_BADGES)


@bp.route('/<int:scan_id>/delete', methods=['POST'])
@login_required
@limiter.limit('20 per minute')
def delete_scan(scan_id):
    scan = _get_scan_for_user(scan_id)
    account_id = scan.account_id
    db.session.delete(scan)
    db.session.commit()
    flash(_('Scan deleted.'), 'success')
    return redirect(url_for('traffic_advisor.index', account_id=account_id))
