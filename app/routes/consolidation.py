"""Consolidation Advisor — does this account carry applications it doesn't need?

Routes:

    GET  /consolidation/                    account picker + scan history
    POST /consolidation/scan                start a scan (account_id)
    GET  /consolidation/<id>/watch          progress page (SocketIO room = session_id)
    GET  /consolidation/<id>/status         JSON status, polled as a fallback
    GET  /consolidation/<id>/report         the finished report
    POST /consolidation/<id>/delete         remove a scan

This module performs **all** the WaaS I/O for the feature and hands plain
dicts to `app/consolidation/`, which holds the judgement and the prose — the
same split `app/routes/review.py` / `app/review_service.py` and
`app/routes/trial.py` / `app/trial_report.py` use.

The scan itself runs in `app/background_tasks.py:run_consolidation_scan`,
because roughly five API calls per application over a 59-app account is ~300
requests and minutes of wall clock. The report route never re-scans: it reads
`result_data` off the row.

Read-only throughout. Nothing here writes to a customer's WaaS account, and
phase 1 deliberately produces no merge plan — see `docs/CONSOLIDATION_ADVISOR.md`
§8 for why executing a merge stays out of scope.
"""
import logging
import uuid

from flask import (Blueprint, current_app, flash, g, jsonify, redirect,
                   render_template, request, session, url_for)
from flask_babel import gettext as _
from flask_login import current_user, login_required

from app import db, limiter, socketio
from app.background_tasks import run_consolidation_scan
from app.consolidation.license import TIER_SHORT_LABELS, TIER_UNKNOWN
from app.models import AuditLog, ConsolidationScan, WaasAccount, get_user_accounts
from app.socketio_events import pending_join

bp = Blueprint('consolidation', __name__, url_prefix='/consolidation')

logger = logging.getLogger(__name__)

SCAN_STATUS_BADGES = {
    ConsolidationScan.STATUS_PENDING: 'bg-secondary',
    ConsolidationScan.STATUS_SCANNING: 'bg-info',
    ConsolidationScan.STATUS_COMPLETE: 'bg-success',
    ConsolidationScan.STATUS_ERROR: 'bg-danger',
}

#: Sections rendered as "this is a finding you can act on". The
#: exceeds-every-tier section is rendered separately and more quietly.
ACTIONABLE_SECTIONS = ('mergeable_now', 'mergeable_after_upgrade',
                       'feasibility_unknown')


def _get_account_for_user(account_id):
    """Owner-only account lookup.

    Matches `profiler._get_account_for_user`: sharing is out of scope here,
    because a consolidation report exposes every application's back-end
    topology at once.
    """
    return WaasAccount.query.filter_by(id=account_id, user_id=current_user.id).first()


def _get_scan_for_user(scan_id):
    return ConsolidationScan.query.filter_by(
        id=scan_id, user_id=current_user.id).first_or_404()


@bp.route('/')
@login_required
def index():
    """Account picker plus this user's scan history.

    The history is scoped to one account by default, because a reader
    arriving from the navbar's account switcher expects the page to honour
    it. That makes an *absent* ``account_id`` mean "use the portal-wide
    scope", not "show everything" — so ``account_id=all`` is the explicit
    opt-out. Without a distinct value for it there is no way to ask for
    every account, since the session scope would simply be reapplied and the
    page would come back looking unchanged.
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
                # Only ever write the portal-wide scope with an id this user
                # has just been confirmed to own. Writing it first let a
                # foreign or shared id land in the session, where it then
                # failed the owner-only lookup and silently showed every
                # account's scans under the heading of one.
                session['current_account_id'] = selected_account.id
        elif g.current_account:
            # `g.current_account` honours sharing; this page does not, so the
            # scope only narrows the list when the user actually owns it.
            selected_account = _get_account_for_user(g.current_account.id)

    scans_query = ConsolidationScan.query.filter_by(user_id=current_user.id)
    if selected_account:
        scans_query = scans_query.filter_by(account_id=selected_account.id)
    scans = scans_query.order_by(ConsolidationScan.created_at.desc()).limit(25).all()

    # Keep the scan form pointed at the scoped account even while the history
    # below it shows every account.
    default_account = selected_account
    if default_account is None and g.current_account:
        default_account = _get_account_for_user(g.current_account.id)

    return render_template(
        'consolidation/index.html',
        accounts=accounts,
        selected_account=selected_account,
        default_account=default_account,
        scans=scans,
        status_badges=SCAN_STATUS_BADGES,
    )


@bp.route('/scan', methods=['POST'])
@login_required
@limiter.limit('5 per minute')
def start_scan():
    """Kick off a scan for one account."""
    account_id = request.form.get('account_id', type=int)
    account = _get_account_for_user(account_id) if account_id else None
    if not account:
        flash(_('Account not found.'), 'danger')
        return redirect(url_for('consolidation.index'))

    if not account.is_active:
        flash(_('Account "%(name)s" is deactivated.', name=account.account_name), 'warning')
        return redirect(url_for('consolidation.index', account_id=account.id))

    # A scan is ~300 API calls against the customer's account. Two at once on
    # the same account would double that for no benefit, so reuse the running
    # one rather than starting a second.
    running = ConsolidationScan.query.filter(
        ConsolidationScan.user_id == current_user.id,
        ConsolidationScan.account_id == account.id,
        ConsolidationScan.status.in_(ConsolidationScan.ACTIVE_STATUSES),
    ).first()
    if running:
        flash(_('A scan is already running for this account.'), 'info')
        return redirect(url_for('consolidation.watch_scan', scan_id=running.id))

    session_id = str(uuid.uuid4())
    scan = ConsolidationScan(
        user_id=current_user.id,
        account_id=account.id,
        status=ConsolidationScan.STATUS_PENDING,
        session_id=session_id,
    )
    db.session.add(scan)
    db.session.commit()

    AuditLog.log(
        user_id=current_user.id,
        action='consolidation_scan',
        resource_type='waas_account',
        resource_id=account.id,
        details=f'Started consolidation scan for account {account.account_name}',
        ip_address=request.remote_addr,
    )

    # Pre-create the join-signal Event synchronously, before spawning the
    # greenlet: otherwise the browser's `join` can arrive and be dropped
    # before the greenlet registers the Event. Same race as the profiler.
    pending_join(session_id)

    real_app = current_app._get_current_object()
    socketio.start_background_task(
        run_consolidation_scan, real_app, scan.id, session_id)

    return redirect(url_for('consolidation.watch_scan', scan_id=scan.id))


@bp.route('/<int:scan_id>/watch')
@login_required
def watch_scan(scan_id):
    scan = _get_scan_for_user(scan_id)

    if scan.status == ConsolidationScan.STATUS_COMPLETE:
        return redirect(url_for('consolidation.report', scan_id=scan.id))
    if scan.status == ConsolidationScan.STATUS_ERROR:
        flash(_('Scan failed: %(err)s', err=scan.error_message or 'unknown error'), 'danger')
        return redirect(url_for('consolidation.index', account_id=scan.account_id))

    return render_template(
        'consolidation/watch.html',
        scan=scan,
        session_id=scan.session_id,
    )


@bp.route('/<int:scan_id>/status')
@login_required
def scan_status(scan_id):
    """Cheap JSON status, polled by the watch page as a fallback for dropped
    SocketIO events."""
    scan = _get_scan_for_user(scan_id)
    payload = {
        'status': scan.status,
        'apps_scanned': scan.apps_scanned,
        'apps_total': scan.apps_total,
    }
    if scan.status == ConsolidationScan.STATUS_COMPLETE:
        payload['redirect_url'] = url_for('consolidation.report', scan_id=scan.id)
    elif scan.status == ConsolidationScan.STATUS_ERROR:
        payload['error_message'] = scan.error_message
    return jsonify(payload)


@bp.route('/<int:scan_id>/report')
@login_required
def report(scan_id):
    """The finished report — a database read, never a rescan."""
    scan = _get_scan_for_user(scan_id)

    if scan.status != ConsolidationScan.STATUS_COMPLETE:
        return redirect(url_for('consolidation.watch_scan', scan_id=scan.id))

    result = scan.result
    if not result:
        # Complete but empty should be impossible; say so rather than
        # rendering an empty page that reads like "no candidates found".
        flash(_('This scan completed but stored no result. Re-run it.'), 'warning')
        return redirect(url_for('consolidation.index', account_id=scan.account_id))

    sections = result.get('sections', [])
    actionable = [s for s in sections
                  if s['key'] in ACTIONABLE_SECTIONS and s['clusters']]
    infeasible = next((s for s in sections
                       if s['key'] == 'exceeds_every_tier' and s['clusters']), None)

    return render_template(
        'consolidation/report.html',
        scan=scan,
        account=scan.account,
        result=result,
        headline=result.get('headline', {}),
        actionable_sections=actionable,
        infeasible_section=infeasible,
        tier_labels=TIER_SHORT_LABELS,
        tier_unknown=TIER_UNKNOWN,
    )


@bp.route('/<int:scan_id>/delete', methods=['POST'])
@login_required
def delete_scan(scan_id):
    scan = _get_scan_for_user(scan_id)

    if scan.is_active:
        flash(_('Cannot delete a scan that is still running.'), 'warning')
        return redirect(url_for('consolidation.index', account_id=scan.account_id))

    account_id = scan.account_id
    account_name = scan.account.account_name if scan.account else 'unknown'

    AuditLog.log(
        user_id=current_user.id,
        action='consolidation_scan_delete',
        resource_type='consolidation_scan',
        resource_id=scan.id,
        details=f'Deleted consolidation scan for account {account_name}',
        ip_address=request.remote_addr,
    )

    db.session.delete(scan)
    db.session.commit()

    flash(_('Consolidation scan deleted.'), 'success')
    return redirect(url_for('consolidation.index', account_id=account_id))
