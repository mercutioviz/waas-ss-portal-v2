from flask import Blueprint, render_template, redirect, url_for, flash, request
from flask_login import login_required, current_user
from flask_babel import gettext as _
from functools import wraps
from app import db
from app.models import User, WaasAccount, AuditLog
from app.forms import SystemSettingsForm, UserCreateForm, UserEditForm
from app.settings_registry import GROUPS, REGISTRY
from app import limiter

bp = Blueprint('admin', __name__, url_prefix='/admin')


def admin_required(f):
    """Decorator to require admin role"""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not current_user.is_authenticated or current_user.role != 'admin':
            flash(_('You do not have permission to access the admin area.'), 'danger')
            return redirect(url_for('main.dashboard'))
        return f(*args, **kwargs)
    return decorated_function


@bp.route('/')
@login_required
@admin_required
def index():
    """Admin dashboard"""
    user_count = User.query.count()
    active_users = User.query.filter_by(is_active=True).count()
    account_count = WaasAccount.query.count()
    recent_logs = AuditLog.query.order_by(AuditLog.timestamp.desc()).limit(20).all()

    from flask import current_app
    from app.logpull.store import corpus_bytes

    return render_template(
        'admin/index.html',
        user_count=user_count,
        active_users=active_users,
        account_count=account_count,
        recent_logs=recent_logs,
        logpull_bytes=corpus_bytes(current_app.instance_path),
    )


@bp.route('/users')
@login_required
@admin_required
def list_users():
    """List all users"""
    users = User.query.order_by(User.username).all()
    return render_template('admin/users.html', users=users)


@bp.route('/users/create', methods=['GET', 'POST'])
@login_required
@admin_required
@limiter.limit("10 per minute", methods=["POST"])
def create_user():
    """Create a new user"""
    form = UserCreateForm()
    if form.validate_on_submit():
        user = User(
            username=form.username.data,
            email=form.email.data,
            first_name=form.display_name.data or form.username.data,
            role=form.role.data,
            is_active=True
        )
        user.set_password(form.password.data)
        db.session.add(user)
        db.session.commit()

        AuditLog.log(
            user_id=current_user.id,
            action='user_create',
            resource_type='user',
            resource_id=user.id,
            details=f'Created user: {user.username} (role: {user.role})',
            ip_address=request.remote_addr
        )

        flash(_('User "%(username)s" created successfully.', username=user.username), 'success')
        return redirect(url_for('admin.list_users'))

    return render_template('admin/user_create.html', form=form)


@bp.route('/users/<int:user_id>/edit', methods=['GET', 'POST'])
@login_required
@admin_required
@limiter.limit("20 per minute", methods=["POST"])
def edit_user(user_id):
    """Edit a user"""
    user = User.query.get_or_404(user_id)
    form = UserEditForm(obj=user)

    if form.validate_on_submit():
        user.email = form.email.data
        user.first_name = form.display_name.data
        user.role = form.role.data
        user.is_active = form.is_active.data

        if form.new_password.data:
            user.set_password(form.new_password.data)

        db.session.commit()

        AuditLog.log(
            user_id=current_user.id,
            action='user_edit',
            resource_type='user',
            resource_id=user.id,
            details=f'Edited user: {user.username}',
            ip_address=request.remote_addr
        )

        flash(_('User "%(username)s" updated.', username=user.username), 'success')
        return redirect(url_for('admin.list_users'))

    return render_template('admin/user_edit.html', form=form, edit_user=user)


@bp.route('/users/<int:user_id>/toggle', methods=['POST'])
@login_required
@admin_required
@limiter.limit("20 per minute")
def toggle_user(user_id):
    """Enable/disable a user"""
    user = User.query.get_or_404(user_id)
    if user.id == current_user.id:
        flash(_('You cannot disable your own account.'), 'danger')
        return redirect(url_for('admin.list_users'))

    user.is_active = not user.is_active
    db.session.commit()

    action = 'enabled' if user.is_active else 'disabled'
    AuditLog.log(
        user_id=current_user.id,
        action=f'user_{action}',
        resource_type='user',
        resource_id=user.id,
        details=f'User {user.username} {action}',
        ip_address=request.remote_addr
    )

    if user.is_active:
        flash(_('User "%(username)s" has been enabled.', username=user.username), 'success')
    else:
        flash(_('User "%(username)s" has been disabled.', username=user.username), 'success')
    return redirect(url_for('admin.list_users'))


@bp.route('/audit-log')
@login_required
@admin_required
def audit_log():
    """View audit log"""
    page = request.args.get('page', 1, type=int)
    per_page = 50

    # Optional filters
    user_filter = request.args.get('user_id', type=int)
    action_filter = request.args.get('action')
    date_from = request.args.get('date_from', '')
    date_to = request.args.get('date_to', '')

    query = AuditLog.query

    if user_filter:
        query = query.filter_by(user_id=user_filter)
    if action_filter:
        query = query.filter_by(action=action_filter)
    if date_from:
        from datetime import datetime
        try:
            query = query.filter(AuditLog.timestamp >= datetime.strptime(date_from, '%Y-%m-%d'))
        except ValueError:
            pass
    if date_to:
        from datetime import datetime, timedelta
        try:
            query = query.filter(AuditLog.timestamp < datetime.strptime(date_to, '%Y-%m-%d') + timedelta(days=1))
        except ValueError:
            pass

    logs = query.order_by(AuditLog.timestamp.desc()).paginate(
        page=page, per_page=per_page, error_out=False
    )

    users = User.query.order_by(User.username).all()
    actions = db.session.query(AuditLog.action).distinct().order_by(AuditLog.action).all()
    actions = [a[0] for a in actions]

    return render_template(
        'admin/audit_log.html',
        logs=logs,
        users=users,
        actions=actions,
        user_filter=user_filter,
        action_filter=action_filter,
        date_from=date_from,
        date_to=date_to,
    )


# --- Storage utilities -----------------------------------------------------

@bp.route('/storage')
@login_required
@admin_required
def storage():
    """Disk usage for log pulls, with manual cleanup.

    Pulled log rows are the only thing the portal writes that reaches
    gigabytes, so this is where an admin goes when the disk is filling. The
    retention sweep runs nightly; this page is the manual override.
    """
    import shutil

    from flask import current_app
    from app import settings
    from app.logpull.preflight import MAX_TOTAL_BYTES
    from app.logpull.store import PullStore, corpus_bytes
    from app.models import LogPull

    pulls = LogPull.query.order_by(LogPull.created_at.desc()).all()
    rows = []
    for pull in pulls:
        store = PullStore(current_app.instance_path, pull.id)
        rows.append({'pull': pull, 'size': store.size_bytes()})

    usage = shutil.disk_usage(current_app.instance_path)
    total = corpus_bytes(current_app.instance_path)

    return render_template(
        'admin/storage.html',
        rows=rows,
        corpus_bytes=total,
        corpus_max_bytes=MAX_TOTAL_BYTES,
        disk_free=usage.free,
        disk_total=usage.total,
        raw_retention_days=settings.get('log_pull_raw_retention_days'),
        result_retention_days=settings.get('log_pull_result_retention_days'),
    )


@bp.route('/storage/<int:pull_id>/delete-raw', methods=['POST'])
@login_required
@admin_required
def storage_delete_raw(pull_id):
    """Drop the bulk rows but keep the pull and its analysis."""
    from flask import current_app
    from app.logpull.store import PullStore
    from app.models import LogPull

    pull = LogPull.query.get_or_404(pull_id)
    if pull.is_active:
        flash(_('That pull is still running. Cancel it first.'), 'warning')
        return redirect(url_for('admin.storage'))

    freed = PullStore(current_app.instance_path, pull.id).delete_raw()
    pull.raw_deleted = True
    pull.bytes_on_disk = PullStore(current_app.instance_path, pull.id).size_bytes()
    db.session.commit()

    AuditLog.log(user_id=current_user.id, action='logpull_delete_raw',
                 details=f'Deleted raw rows for log pull #{pull.id} '
                         f'({freed / 1e6:.1f} MB freed)')
    flash(_('Freed %(mb).1f MB. The analysis for that pull is still available.',
            mb=freed / 1e6), 'success')
    return redirect(url_for('admin.storage'))


@bp.route('/storage/<int:pull_id>/delete', methods=['POST'])
@login_required
@admin_required
def storage_delete_pull(pull_id):
    from flask import current_app
    from app.logpull.store import PullStore
    from app.models import LogPull

    pull = LogPull.query.get_or_404(pull_id)
    if pull.is_active:
        flash(_('That pull is still running. Cancel it first.'), 'warning')
        return redirect(url_for('admin.storage'))

    freed = PullStore(current_app.instance_path, pull.id).delete_all()
    label = f'#{pull.id} ({pull.app_name})'
    db.session.delete(pull)
    db.session.commit()

    AuditLog.log(user_id=current_user.id, action='logpull_delete',
                 details=f'Deleted log pull {label} ({freed / 1e6:.1f} MB freed)')
    flash(_('Deleted pull %(label)s and freed %(mb).1f MB.', label=label,
            mb=freed / 1e6), 'success')
    return redirect(url_for('admin.storage'))


@bp.route('/storage/reap', methods=['POST'])
@login_required
@admin_required
def storage_reap():
    """Run the retention sweep now instead of waiting for the nightly cron."""
    from flask import current_app
    from app.background_tasks import run_log_pull_cleanup

    affected = run_log_pull_cleanup(current_app._get_current_object())
    AuditLog.log(user_id=current_user.id, action='logpull_reap',
                 details=f'Manual retention sweep affected {affected} pull(s)')
    flash(_('Retention sweep complete: %(n)s pull(s) affected.', n=affected), 'success')
    return redirect(url_for('admin.storage'))


# --- Administered settings --------------------------------------------------

def _csrf_token_is_valid():
    """Check the `csrf_token` field of a POST that is not a `FlaskForm`.

    `POST /admin/settings` is a real `FlaskForm`, so WTForms validates its
    token as part of `validate_on_submit()`. The two POSTs here that are not
    — the per-setting reset and the test email — get nothing for free: this
    app installs no global `CSRFProtect` (see the note in
    `app/routes/migration.py`), so a hand-written `<input name="csrf_token">`
    is decorative unless a route actually checks it. Without this, a forged
    cross-site POST could reset any setting on this page, which is the first
    place in the portal where that rewrites app-wide configuration.

    Scoped deliberately to the two routes this feature introduced. Every
    other non-WTForms POST in the app shares the same gap and needs its own
    pass; a global `CSRFProtect` added here would change all of them at once,
    unreviewed.

    Mirrors `CSRFProtect`'s own structure: the `WTF_CSRF_ENABLED` gate lives
    in its `before_request` wrapper, not in `validate_csrf`, which checks the
    token unconditionally. Honouring the flag here is what keeps the test
    suite (`WTF_CSRF_ENABLED = False` under `TestingConfig`) able to post
    without a token, exactly as it can to a `FlaskForm` route.
    """
    from flask import current_app
    from flask_wtf.csrf import validate_csrf
    from wtforms import ValidationError

    if not current_app.config.get('WTF_CSRF_ENABLED', True):
        return True
    try:
        validate_csrf(request.form.get('csrf_token'))
    except ValidationError:
        return False
    return True


def _settings_audit_details(key, old, new):
    """The audit line for one changed setting.

    An encrypted setting records only that it changed: the whole point of
    storing it encrypted is that neither the old nor the new value should be
    readable, and the audit log is readable by every admin on
    `/admin/audit-log`. Writing the plaintext there would undo the
    encryption through the back door.
    """
    if REGISTRY[key].value_type == 'encrypted':
        return f'Changed {key} (encrypted; value not recorded)'
    return f'Changed {key}: {old!r} -> {new!r}'


@bp.route('/settings', methods=['GET', 'POST'])
@login_required
@admin_required
def settings():
    """Administered settings page: one card per registry group.

    The template renders itself from `REGISTRY`/`GROUPS` rather than naming
    fields by hand, so a setting added to the registry appears here with no
    template change and cannot drift out of sync with the form (see
    "Form-template sync" in CLAUDE.md).

    On POST only what actually changed is written, one `settings.set` and
    one audit row per key. `changed_values()` is called only after a
    successful validation: it has no guard of its own, and on a form that
    failed validation an unparseable integer field reads as `None`, which
    `settings.set` would happily store.
    """
    from app import settings as app_settings

    if request.method == 'POST':
        form = SystemSettingsForm()
    else:
        # `all_effective()` redacts `mail_password` to the REDACTED
        # sentinel, and WTForms' PasswordField hides its value when
        # rendering anyway, so neither the real password nor the sentinel
        # reaches the page. A blank submission means "leave it alone"
        # (Review Focus 5).
        form = SystemSettingsForm(data=app_settings.all_effective())

    if form.validate_on_submit():
        before = app_settings.all_effective()
        changed = form.changed_values()
        # Each key is its own commit (both `settings.set` and `AuditLog.log`
        # commit), so a save that raises part-way leaves the earlier keys
        # stored and the rest not. Accepted: every value here has already
        # passed validation, the audit row is written next to the write it
        # describes, and a partial save is visible on the page that comes
        # back. Making it atomic means one transaction across the group
        # apply hooks too, which is a bigger change than this task.
        for key, value in changed.items():
            app_settings.set(key, value, user_id=current_user.id)
            AuditLog.log(
                user_id=current_user.id,
                action='settings_update',
                resource_type='setting',
                details=_settings_audit_details(key, before.get(key), value),
                ip_address=request.remote_addr,
            )
        if changed:
            flash(_('Saved %(n)s setting(s).', n=len(changed)), 'success')
        else:
            flash(_('No changes to save.'), 'info')
        return redirect(url_for('admin.settings'))

    if request.method == 'POST':
        flash(_('Nothing was saved — please correct the errors below.'), 'danger')

    return render_template(
        'admin/settings.html',
        form=form,
        groups=GROUPS,
        registry=REGISTRY,
    )


@bp.route('/settings/reset', methods=['POST'])
@login_required
@admin_required
def settings_reset():
    """Revert one setting to its registry default by deleting its stored row.

    POST-only with an explicit `csrf_token` field, checked here by
    `_csrf_token_is_valid()` — nothing else in this app checks it for a route
    that is not a `FlaskForm`. The key arrives in the body rather than the
    URL because every reset button on the page belongs to one small form
    outside the main settings form — HTML forms cannot nest, and the button's
    own `name`/`value` is what names the setting.

    Encrypted settings have no reset: "default" for `mail_password` is
    whatever `MAIL_PASSWORD` held in the environment at startup, so a reset
    would silently restore an old environment password instead of clearing
    anything. The button is not rendered for them and the route refuses the
    key as well — the template is not the security boundary.
    """
    from app import settings as app_settings

    if not _csrf_token_is_valid():
        flash(_('That request could not be verified. Please try again.'), 'danger')
        return redirect(url_for('admin.settings'))

    key = request.form.get('key', '')
    setting = REGISTRY.get(key)
    if setting is None or setting.value_type == 'encrypted':
        flash(_('That setting cannot be reset.'), 'danger')
        return redirect(url_for('admin.settings'))

    old = app_settings.get(key)
    if not app_settings.unset(key):
        flash(_('"%(label)s" is already at its default.', label=setting.label), 'info')
        return redirect(url_for('admin.settings'))

    AuditLog.log(
        user_id=current_user.id,
        action='settings_reset',
        resource_type='setting',
        details=f'Reset {key} to its default: {old!r} -> {setting.default!r}',
        ip_address=request.remote_addr,
    )
    flash(_('"%(label)s" reset to its default.', label=setting.label), 'success')
    return redirect(url_for('admin.settings'))


#: Bounded well below gunicorn's 120s worker timeout (see CLAUDE.md) so a
#: relay that completes the TCP handshake and then stalls — mid-STARTTLS,
#: mid-AUTH, or just never replies — flashes a failure instead of hanging
#: the request until nginx's own 180s proxy timeout kills it with a 504.
#: flask_mail 0.10.0 passes smtplib no timeout at all, so without this the
#: socket inherits Python's "block forever" default. A module attribute
#: (not a local constant) so a test can shrink it instead of actually
#: waiting out a real stall.
TEST_EMAIL_TIMEOUT_SECONDS = 15


@bp.route('/settings/test-email', methods=['POST'])
@login_required
@admin_required
def settings_test_email():
    """Send a one-off test message to the signed-in admin's own address.

    Proves the stored SMTP settings actually work without waiting for a real
    password reset or scheduled report to surface a bad relay. A relay
    failure here — refused, or merely unresponsive — is an operational fact,
    not a bug in the portal, so it is caught and flashed rather than allowed
    to 500 or to hang the request indefinitely.

    The timeout uses `gevent.Timeout`, not `socket.setdefaulttimeout`: the
    latter is process-global, and every request here runs in its own
    greenlet sharing one process, so it would leak onto concurrent WaaS API
    calls and log pulls. `gevent.Timeout` subclasses `BaseException` when it
    raises itself, which `except Exception` below would not catch — so it is
    given an explicit `TimeoutError` (an `OSError` subclass) to raise instead,
    which the existing handler already catches.

    Its `csrf_token` field is checked for the same reason the reset route's
    is — see `_csrf_token_is_valid()`. A forged send is a smaller prize than
    a forged config change, but it is still an admin's mail relay being used
    on someone else's say-so.
    """
    import gevent
    from flask_mail import Message
    from app import mail

    if not _csrf_token_is_valid():
        flash(_('That request could not be verified. Please try again.'), 'danger')
        return redirect(url_for('admin.settings'))

    try:
        msg = Message(
            subject=_('WaaS Self-Service Portal: test email'),
            recipients=[current_user.email],
            body=_('This is a test message sent from the portal\'s admin settings '
                   'page to confirm the configured SMTP relay works.'),
        )
        with gevent.Timeout(TEST_EMAIL_TIMEOUT_SECONDS,
                             TimeoutError(_('SMTP relay did not respond in time.'))):
            mail.send(msg)
    except Exception as exc:
        flash(_('Could not send test email: %(error)s', error=str(exc)), 'danger')
    else:
        flash(_('Test email sent to %(email)s.', email=current_user.email), 'success')

    AuditLog.log(
        user_id=current_user.id,
        action='settings_test_email',
        resource_type='setting',
        details=f'Sent test email to {current_user.email}',
        ip_address=request.remote_addr,
    )
    return redirect(url_for('admin.settings'))
