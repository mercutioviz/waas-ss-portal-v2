"""Migration Assessment — appliance config export → WaaS readiness report.

Routes:

    GET  /migration/                      upload form + this user's assessments
    POST /migration/upload                parse an export, persist, redirect
    GET  /migration/<id>/report           the assessment
    GET  /migration/<id>/inventory.json   the scrubbed inventory, as data
    POST /migration/<id>/delete           remove an assessment

This module does all the Flask work — upload handling, persistence, rendering —
and hands plain bytes to `app/migration/`, which holds the parsing and (from
phase 2) the judgement. Same split as `app/routes/consolidation.py` /
`app/consolidation/`.

**No WaaS account is involved.** A migration assessment is what an SA runs
before the customer has one, so there is no `account_id` anywhere here and no
`WaasClient` is constructed. Nothing in this blueprint touches a customer's
WaaS account, or the network at all.

**The uploaded file is never written to disk.** It is read from the
`FileStorage` in memory, parsed, and dropped; only the scrubbed inventory is
persisted. `UPLOAD_FOLDER` is deliberately not used.

Phase 1 reports the object inventory and stops short of judging it — see
`docs/MIGRATION_ASSESSMENT.md` §1 for why the capability table cannot be
written until a real export has been inventoried.
"""
import datetime
import hashlib
import logging

from flask import (Blueprint, abort, current_app, flash, jsonify, redirect,
                   render_template, request, url_for)
from flask_babel import gettext as _
from flask_login import current_user, login_required
from werkzeug.utils import secure_filename

from app import db, limiter
from app.forms import ApplianceConfigUploadForm
from app.migration import MigrationParseError, build_report, parse_export
from app.migration.liveness import build_liveness
from app.migration.shareable import build_shareable
from app.models import AuditLog, MigrationAssessment
from app.probe_identity import probe_user_agent

bp = Blueprint('migration', __name__, url_prefix='/migration')

logger = logging.getLogger(__name__)

#: Shown in the history list and on the report.
MAX_HISTORY = 25


@bp.before_request
def allow_large_uploads():
    """Raise the body-size ceiling for this blueprint only.

    An appliance config export runs to tens of megabytes — far past the 16MB
    `MAX_CONTENT_LENGTH` that suits certificate uploads. Raising that global
    would hand every endpoint in the portal a ceiling it has no use for, so
    the limit is lifted per-request here instead. Flask 3.1 makes
    `request.max_content_length` settable for exactly this.

    This must run before anything touches `request.form` or `request.files`,
    since the limit is enforced when the body is parsed, not when it arrives.
    It does: the only app-level `before_request` is `resolve_current_account`,
    which reads the session, and there is no global `CSRFProtect` parsing the
    form ahead of the view. If one is ever added, it will run *before* this
    hook — app-level hooks precede blueprint ones — and uploads over 16MB will
    start failing again with no change here.

    nginx has its own ceiling and rejects a large body before Flask ever sees
    it; `client_max_body_size` in `deploy/nginx/` is the matching half.
    """
    request.max_content_length = current_app.config['MIGRATION_MAX_UPLOAD_BYTES']


def _get_assessment_for_user(assessment_id):
    """Owner-only lookup. These exports are the most sensitive artefact the
    portal handles, so there is no sharing path — not even a read-only one."""
    return MigrationAssessment.query.filter_by(
        id=assessment_id, user_id=current_user.id).first_or_404()


@bp.route('/')
@login_required
def index():
    form = ApplianceConfigUploadForm()
    assessments = (MigrationAssessment.query
                   .filter_by(user_id=current_user.id)
                   .order_by(MigrationAssessment.created_at.desc())
                   .limit(MAX_HISTORY).all())
    return render_template('migration/index.html',
                           form=form, assessments=assessments)


@bp.route('/upload', methods=['POST'])
@login_required
@limiter.limit('10 per minute')
def upload():
    form = ApplianceConfigUploadForm()
    if not form.validate_on_submit():
        for field, errors in form.errors.items():
            for error in errors:
                flash(error, 'danger')
        return redirect(url_for('migration.index'))

    storage = form.config_file.data
    raw = storage.read()
    if not raw:
        flash(_('That file is empty.'), 'danger')
        return redirect(url_for('migration.index'))

    try:
        inventory = parse_export(raw)
    except MigrationParseError as exc:
        # The parser writes its messages for the person who uploaded the file,
        # so show it rather than a generic failure.
        flash(str(exc), 'danger')
        return redirect(url_for('migration.index'))
    except Exception:
        logger.exception('Unexpected failure parsing appliance config export')
        flash(_('That file could not be read as an appliance configuration '
                'export. If it is a Complete Configuration export, this is a '
                'bug worth reporting.'), 'danger')
        return redirect(url_for('migration.index'))

    assessment = MigrationAssessment(
        user_id=current_user.id,
        source_filename=secure_filename(storage.filename or '') or None,
        source_bytes=len(raw),
        source_sha256=hashlib.sha256(raw).hexdigest(),
        appliance_version=inventory.get('appliance_version'),
        label=(form.label.data or '').strip() or None,
    )
    assessment.inventory = inventory
    try:
        assessment.result = build_report(inventory)
    except Exception:
        # The inventory is the expensive, irreplaceable half — the report is a
        # pure function of it and can be rebuilt on the report page. Never
        # lose an upload because the assessment layer tripped over something
        # new in the file.
        logger.exception('Failed to build migration report; inventory kept')
    db.session.add(assessment)
    db.session.commit()

    # `raw` goes out of scope here and is never written anywhere.
    AuditLog.log(
        user_id=current_user.id,
        action='migration_assessment',
        resource_type='migration_assessment',
        resource_id=assessment.id,
        details=(f'Analyzed appliance config export '
                 f'{assessment.source_filename or "(unnamed)"}: '
                 f'{inventory.get("object_count", 0)} objects, '
                 f'{inventory.get("type_count", 0)} types'),
        ip_address=request.remote_addr,
    )

    return redirect(url_for('migration.report', assessment_id=assessment.id))


@bp.route('/<int:assessment_id>/report')
@login_required
def report(assessment_id):
    assessment = _get_assessment_for_user(assessment_id)
    inventory = assessment.inventory
    if not inventory:
        flash(_('This assessment stored no inventory. Upload the export again.'),
              'warning')
        return redirect(url_for('migration.index'))

    # The assessment is a pure function of the inventory, so a missing or
    # stale one is rebuilt rather than re-uploaded. That is also how an
    # improved capability table reaches assessments already on file.
    result = assessment.result
    if not result:
        try:
            result = build_report(inventory)
            assessment.result = result
            db.session.commit()
        except Exception:
            logger.exception('Failed to build migration report')
            flash(_('The assessment could not be built from this inventory. '
                    'The object inventory below is still accurate.'), 'warning')
            result = None

    return render_template('migration/report.html',
                           assessment=assessment,
                           inventory=inventory,
                           result=result,
                           liveness=assessment.liveness,
                           headline=(result or {}).get('headline', {}),
                           envelope=inventory.get('envelope', {}),
                           secrets=inventory.get('secrets', {}),
                           types=inventory.get('types', []))


@bp.route('/<int:assessment_id>/share')
@login_required
def shareable(assessment_id):
    """The assessment as a customer may see it.

    A projection of the same result the internal report renders, with the
    appliance's own topology removed — see `app/migration/shareable.py` for
    what goes and what stays. Not a second analysis: a second analysis would
    drift, and the first time the two disagreed nobody would know which was
    right.

    `?hostnames=0` drops the hostname list too. Hostnames are public by
    definition and a sizing conversation without them is hard to read, so
    they are included by default — but whether a customer's full name list
    belongs in a forwardable document is their call, not this code's.
    """
    assessment = _get_assessment_for_user(assessment_id)
    result = assessment.result
    if not result:
        flash(_('Build the assessment before sharing it.'), 'warning')
        return redirect(url_for('migration.report', assessment_id=assessment.id))

    include_hostnames = request.args.get('hostnames', '1') != '0'
    return render_template(
        'migration/shareable.html',
        assessment=assessment,
        share=build_shareable(result, include_hostnames=include_hostnames),
        include_hostnames=include_hostnames)


@bp.route('/<int:assessment_id>/probe', methods=['POST'])
@login_required
@limiter.limit('3 per minute')
def probe(assessment_id):
    """Opt-in live DNS/TLS check of the hostnames this appliance serves.

    **The only route in this blueprint that touches the network**, and the
    only one that touches a third party's infrastructure. Everything else is
    arithmetic over an uploaded file, which is why it can be run on a
    customer's config without asking anyone. This cannot: it sends DNS
    queries and TLS handshakes to hosts the portal's operator does not own,
    from this host's address, on behalf of a conversation that may not have
    started yet. So it is a deliberate button rather than part of the upload,
    it is rate-limited harder than anything else here, and the result records
    when it ran.

    It stays in-request rather than becoming a background task because the
    work is bounded by construction — `MAX_HOSTNAMES` names, each with a 3s
    DNS and 5s TLS ceiling — and because a task queue for something the user
    is watching would be machinery without a payoff. The ceiling matters on
    this deployment: gunicorn runs a single gevent worker, so the bound is
    what keeps one probe from being everyone's outage.
    """
    assessment = _get_assessment_for_user(assessment_id)
    result = assessment.result
    if not result:
        flash(_('Build the assessment before probing its hostnames.'), 'warning')
        return redirect(url_for('migration.report', assessment_id=assessment.id))

    # Resolved here, in the request, where the app context is real — never
    # inside the probe. See `app/probe_identity.py`.
    user_agent = probe_user_agent()

    try:
        liveness = build_liveness(result.get('sizing') or {},
                                  result.get('tls') or {},
                                  user_agent=user_agent)
    except Exception:
        logger.exception('Live hostname check failed')
        flash(_('The live check could not be completed. The rest of the '
                'assessment is unaffected.'), 'danger')
        return redirect(url_for('migration.report', assessment_id=assessment.id))

    assessment.liveness = liveness
    assessment.liveness_at = datetime.datetime.utcnow()
    # Logged because this one reached outside the portal. Which hostnames
    # were contacted, and on whose behalf, is exactly what someone would need
    # to answer later if a customer asks why their DNS saw us.
    AuditLog.log(
        user_id=current_user.id,
        action='migration_probe',
        resource_type='migration_assessment',
        resource_id=assessment.id,
        details=(f'Live DNS/TLS check of {len(liveness["checked"])} hostname(s) '
                 f'for migration assessment {assessment.id}: '
                 f'{", ".join(h["hostname"] for h in liveness["checked"][:10])}'
                 f'{"…" if len(liveness["checked"]) > 10 else ""}'),
        ip_address=request.remote_addr,
    )
    db.session.commit()

    flash(_('Checked %(n)d hostname(s).', n=len(liveness['checked'])), 'success')
    return redirect(url_for('migration.report', assessment_id=assessment.id))


@bp.route('/<int:assessment_id>/rebuild', methods=['POST'])
@login_required
@limiter.limit('10 per minute')
def rebuild(assessment_id):
    """Re-run the assessment against the stored inventory.

    The whole reason `inventory_data` is kept separately from `result_data`:
    the report is a pure function of the inventory, so improving the
    capability table can be replayed against every export already on file
    without asking a customer for another one. The capability table changes
    often, and will keep doing so.
    """
    assessment = _get_assessment_for_user(assessment_id)
    inventory = assessment.inventory
    if not inventory:
        flash(_('This assessment has no inventory to re-run.'), 'warning')
        return redirect(url_for('migration.index'))

    try:
        assessment.result = build_report(inventory)
        db.session.commit()
        flash(_('Assessment re-run against the current capability table.'),
              'success')
    except Exception:
        logger.exception('Failed to rebuild migration report')
        db.session.rollback()
        flash(_('The assessment could not be rebuilt. The inventory is '
                'unchanged.'), 'danger')

    return redirect(url_for('migration.report', assessment_id=assessment.id))


@bp.route('/<int:assessment_id>/inventory.json')
@login_required
def inventory_json(assessment_id):
    """The scrubbed inventory as data.

    The report page renders the same structure, but the format study in
    `docs/MIGRATION_ASSESSMENT.md` §1 is easier to write against JSON than
    against HTML, and it is the natural way to hand an inventory to someone
    working on the parser.
    """
    assessment = _get_assessment_for_user(assessment_id)
    inventory = assessment.inventory
    if not inventory:
        abort(404)
    return jsonify({
        'assessment': assessment.to_dict(),
        'inventory': inventory,
    })


@bp.route('/<int:assessment_id>/delete', methods=['POST'])
@login_required
def delete(assessment_id):
    assessment = _get_assessment_for_user(assessment_id)
    label = assessment.display_label

    AuditLog.log(
        user_id=current_user.id,
        action='migration_assessment_delete',
        resource_type='migration_assessment',
        resource_id=assessment.id,
        details=f'Deleted migration assessment {label}',
        ip_address=request.remote_addr,
    )

    db.session.delete(assessment)
    db.session.commit()

    flash(_('Assessment deleted.'), 'success')
    return redirect(url_for('migration.index'))
