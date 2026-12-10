from flask import (Blueprint, render_template, redirect, url_for, flash, request,
                   session, jsonify, current_app)
from flask_login import login_required, current_user
from flask_babel import gettext as _
from datetime import datetime
from app import db
from app.models import WaasAccount, AuditLog, AccountShare, User, get_user_accounts, get_account_for_user, can_write, can_admin
from app.forms import WaasAccountForm, RotateApiKeyForm, ShareAccountForm
from app.waas_client import WaasClient, WaasApiError
from app import limiter
from app import v2_scope
from app.overview_dashboard import app_names, extract_app_list

bp = Blueprint('accounts', __name__, url_prefix='/accounts')


def _apply_v2_scope(account, client):
    """Verify the account and record **which** WaaS account it addresses.

    Returns ``(chosen, reason, description)``; ``chosen`` is None when nothing
    could be established, in which case ``waas_account_id`` is left as it is.

    Picking by position — what this used to do — records the wrong account on
    any v2 login that carries more than one, and the v2 API reports the
    mistake as an empty account rather than as an error. See `app/v2_scope.py`.
    """
    info = client.verify_account()
    accounts_list = info.get('accounts') or []

    expected = set()
    if account.has_api_key:
        try:
            expected = set(app_names(extract_app_list(client.list_applications())))
        except WaasApiError as exc:
            # No cross-check available; v2_scope falls back to the login's
            # own default, which is still better than position zero.
            current_app.logger.warning(
                f'v2 scope: could not list v4 applications for account '
                f'{account.id}: {exc}')

    def names_for(candidate_id):
        token, _expiry = WaasClient.v2_login(
            account.waas_email, account.waas_password, account_id=candidate_id)
        listing = WaasClient(api_key=token).list_applications_v2()
        return {row.get('name') for row in (listing.get('results') or [])
                if row.get('name')}

    chosen, reason = v2_scope.choose_account(
        accounts_list,
        current_account_idx=info.get('current_account_idx') or 0,
        expected_names=expected or None,
        names_for=names_for if expected else None,
    )

    if chosen:
        new_id = str(chosen.get('id') or '')
        if new_id and new_id != (account.waas_account_id or ''):
            account.waas_account_id = new_id
            # The cached token is scoped to the account we just stopped
            # addressing. Keeping it would serve the old account's data.
            account.v2_auth_token = None
            account.v2_token_expiry = None

    return chosen, reason, v2_scope.describe(
        chosen, reason, expected_count=len(expected),
        candidate_count=len(accounts_list))


@bp.route('/')
@login_required
def list_accounts():
    """List user's WaaS accounts (owned + shared)"""
    accounts = get_user_accounts(current_user)
    owned = [a for a in accounts if a._permission == 'owner']
    shared = [a for a in accounts if a._permission != 'owner']
    return render_template('accounts/list.html', accounts=owned, shared_accounts=shared)


@bp.route('/switch', methods=['POST'])
@login_required
def switch_account():
    """Set the persistent current-account scope. Used by the navbar switcher
    and the command palette; every account-scoped page reads g.current_account
    as its default once this is set."""
    account_id = request.form.get('account_id', type=int)
    if account_id:
        account, perm = get_account_for_user(account_id, current_user)
        if account:
            session['current_account_id'] = account.id
        else:
            flash(_('Account not found or access denied.'), 'danger')

    next_url = request.form.get('next', '')
    if not (next_url.startswith('/') and not next_url.startswith('//')):
        next_url = url_for('main.dashboard')
    return redirect(next_url)


@bp.route('/add', methods=['GET', 'POST'])
@login_required
@limiter.limit("10 per minute", methods=["POST"])
def add_account():
    """Add a new WaaS API account"""
    form = WaasAccountForm()
    if form.validate_on_submit():
        account = WaasAccount(
            user_id=current_user.id,
            account_name=form.account_name.data,
        )

        # Store credentials (at least one set is guaranteed by form validation)
        if form.api_key.data and form.api_key.data.strip():
            account.api_key = form.api_key.data.strip()
        if form.api_key_expiry.data:
            account.api_key_expiry = form.api_key_expiry.data
        if form.waas_email.data and form.waas_email.data.strip():
            account.waas_email = form.waas_email.data.strip()
        if form.waas_password.data and form.waas_password.data.strip():
            account.waas_password = form.waas_password.data.strip()

        # Save first so we have an ID for audit log
        db.session.add(account)
        db.session.commit()

        # Attempt verification if v2 credentials are available
        flash_msg = _('Account "%(name)s" added successfully.', name=account.account_name)
        if account.has_v2_credentials:
            try:
                # Login via v2 to get auth token, then verify
                client = WaasClient.from_account(account)
                chosen, reason, scope_text = _apply_v2_scope(account, client)
                account.last_verified = datetime.utcnow()
                account.is_active = True
                db.session.commit()
                if chosen:
                    flash_msg = _('Account "%(name)s" added and verified. WaaS account: %(scope)s.',
                                  name=account.account_name, scope=scope_text)
                else:
                    flash_msg = _('Account "%(name)s" added and verified, but its WaaS account '
                                  'could not be identified: %(scope)s.',
                                  name=account.account_name, scope=scope_text)
            except WaasApiError as e:
                flash_msg = _('Account "%(name)s" added, but verification failed: %(error)s. You can retry later.', name=account.account_name, error=str(e))
        elif account.has_api_key:
            flash_msg = _('Account "%(name)s" added successfully.', name=account.account_name) + ' ' + _('Add WaaS email/password credentials to enable account verification.')

        AuditLog.log(
            user_id=current_user.id,
            action='account_add',
            resource_type='waas_account',
            resource_id=account.id,
            details=f'Added WaaS account: {account.account_name}',
            ip_address=request.remote_addr
        )

        flash(flash_msg, 'success')
        return redirect(url_for('accounts.list_accounts'))

    return render_template('accounts/add.html', form=form)


@bp.route('/<int:account_id>')
@login_required
def view_account(account_id):
    """View WaaS account details"""
    account, perm = get_account_for_user(account_id, current_user)
    if not account:
        flash(_('Account not found or access denied.'), 'danger')
        return redirect(url_for('accounts.list_accounts'))

    # Get shares for display
    shares = AccountShare.query.filter_by(account_id=account_id).all() if can_admin(perm) else []
    share_form = ShareAccountForm() if can_admin(perm) else None

    return render_template('accounts/view.html', account=account, permission=perm,
                           shares=shares, share_form=share_form)


@bp.route('/<int:account_id>/edit', methods=['GET', 'POST'])
@login_required
@limiter.limit("20 per minute", methods=["POST"])
def edit_account(account_id):
    """Edit a WaaS account"""
    account, perm = get_account_for_user(account_id, current_user, min_permission='admin')
    if not account:
        flash(_('Account not found or insufficient permissions.'), 'danger')
        return redirect(url_for('accounts.list_accounts'))

    # Pre-populate form; don't expose secrets in the form value
    form = WaasAccountForm(obj=account)

    if request.method == 'GET':
        # Show placeholder hints but don't fill in secret fields
        form.api_key.data = ''
        form.waas_email.data = account.waas_email or ''
        form.waas_password.data = ''
        form.api_key_expiry.data = account.api_key_expiry

    if form.is_submitted() and form.validate(is_edit=True, account=account):
        account.account_name = form.account_name.data
        account.api_key_expiry = form.api_key_expiry.data

        # Update credentials only if new values provided
        if form.api_key.data and form.api_key.data.strip():
            account.api_key = form.api_key.data.strip()
        if form.waas_email.data and form.waas_email.data.strip():
            account.waas_email = form.waas_email.data.strip()
        if form.waas_password.data and form.waas_password.data.strip():
            account.waas_password = form.waas_password.data.strip()

        # Invalidate cached v2 token when credentials change
        if form.waas_email.data or form.waas_password.data:
            account.v2_auth_token = None
            account.v2_token_expiry = None

        db.session.commit()

        AuditLog.log(
            user_id=current_user.id,
            action='account_edit',
            resource_type='waas_account',
            resource_id=account.id,
            details=f'Edited WaaS account: {account.account_name}',
            ip_address=request.remote_addr
        )

        flash(_('Account "%(name)s" updated.', name=account.account_name), 'success')
        return redirect(url_for('accounts.view_account', account_id=account.id))

    return render_template('accounts/edit.html', form=form, account=account)


@bp.route('/<int:account_id>/verify', methods=['POST'])
@login_required
@limiter.limit("10 per minute")
def verify_account(account_id):
    """Re-verify a WaaS account using v2 credentials"""
    account, perm = get_account_for_user(account_id, current_user, min_permission='write')
    if not account:
        flash(_('Account not found or insufficient permissions.'), 'danger')
        return redirect(url_for('accounts.list_accounts'))

    if not account.has_v2_credentials:
        flash(
            _('Cannot verify "%(name)s": WaaS email/password credentials are required for verification. Edit the account to add v2 credentials.', name=account.account_name),
            'warning'
        )
        return redirect(url_for('accounts.view_account', account_id=account_id))

    try:
        client = WaasClient.from_account(account)
        # v2 response: {"accounts": [{"id": ..., "name": ...}, ...],
        #               "current_account_idx": N, ...}
        chosen, reason, scope_text = _apply_v2_scope(account, client)
        account.last_verified = datetime.utcnow()
        account.is_active = True
        db.session.commit()

        if chosen:
            flash(_('Account "%(name)s" verified. WaaS account: %(scope)s.',
                    name=account.account_name, scope=scope_text), 'success')
        else:
            flash(_('Account "%(name)s" verified, but its WaaS account could not be '
                    'identified: %(scope)s.',
                    name=account.account_name, scope=scope_text), 'warning')
    except WaasApiError as e:
        flash(_('Verification failed for "%(name)s": %(error)s', name=account.account_name, error=str(e)), 'danger')

    return redirect(url_for('accounts.view_account', account_id=account_id))


@bp.route('/<int:account_id>/delete', methods=['POST'])
@login_required
@limiter.limit("10 per minute")
def delete_account(account_id):
    """Permanently delete a WaaS account and all its portal data (owner only).

    Portal-local: the Barracuda WaaS tenant is never touched.
    """
    from app.account_deletion import account_delete_blockers, delete_waas_account

    # require_active=False: a deactivated account must still be deletable.
    account, perm = get_account_for_user(account_id, current_user,
                                         require_active=False, min_permission='admin')
    if not account or perm != 'owner':
        flash(_('Only the account owner can delete an account.'), 'danger')
        return redirect(url_for('accounts.list_accounts'))

    account_name = account.account_name

    # The dialog gates on this too, but that is JavaScript. An irreversible
    # delete should not be reachable by a bare POST to the URL. Case-sensitive,
    # matching CONFIRM_WORD in accounts/_delete_modal.html.
    if request.form.get('confirm', '').strip() != 'YES':
        flash(_('Deletion was not confirmed. Nothing was deleted.'), 'warning')
        return redirect(url_for('accounts.view_account', account_id=account_id))

    blockers = account_delete_blockers(account)
    if blockers:
        for blocker in blockers:
            flash(blocker, 'warning')
        return redirect(url_for('accounts.view_account', account_id=account_id))

    result = delete_waas_account(account, current_app.instance_path)

    # Audit after the delete commits — AuditLog.log() commits internally, so
    # logging first would leave a row claiming a delete that then failed.
    # resource_id now dangles (and SQLite reuses rowids), so the name has to
    # live in the details text.
    rows = sum(result['counts'].values())
    AuditLog.log(
        user_id=current_user.id,
        action='account_delete',
        resource_type='waas_account',
        resource_id=account_id,
        details=(f'Deleted WaaS account: {account_name} '
                 f'({rows} related row(s), {result["bytes_freed"] / 1e6:.1f} MB freed)'),
        ip_address=request.remote_addr
    )

    # g.current_account self-heals on the next request, but clearing it here
    # keeps the redirect from doing a pointless lookup miss.
    if session.get('current_account_id') == account_id:
        session.pop('current_account_id', None)

    flash(_('Account "%(name)s" and its %(rows)d related record(s) have been deleted.',
            name=account_name, rows=rows), 'success')
    return redirect(url_for('accounts.list_accounts'))


@bp.route('/<int:account_id>/delete-impact')
@login_required
@limiter.limit("30 per minute")
def delete_impact(account_id):
    """JSON summary of what deleting this account would destroy.

    Fetched when the confirmation dialog opens rather than rendered with the
    list, so the count queries only run when somebody actually opens it.
    Owner-only, same as the delete itself — otherwise it is a row-count oracle
    for accounts the caller cannot see.
    """
    from app.account_deletion import account_delete_blockers, account_delete_impact

    account, perm = get_account_for_user(account_id, current_user,
                                         require_active=False, min_permission='admin')
    if not account or perm != 'owner':
        return jsonify({'error': 'Not found'}), 404

    impact = account_delete_impact(account)
    return jsonify({
        'account_name': account.account_name,
        'blockers': account_delete_blockers(account),
        'impact': [row for row in impact if row['count']],
        'total': sum(row['count'] for row in impact),
    })


@bp.route('/<int:account_id>/rotate-key', methods=['GET', 'POST'])
@login_required
@limiter.limit("10 per minute")
def rotate_key(account_id):
    """Rotate the API key for a WaaS account."""
    account, perm = get_account_for_user(account_id, current_user, min_permission='admin')
    if not account:
        flash(_('Account not found or insufficient permissions.'), 'danger')
        return redirect(url_for('accounts.list_accounts'))

    form = RotateApiKeyForm()

    if form.validate_on_submit():
        new_key = form.new_api_key.data.strip()

        # Optionally verify the new key with a lightweight API call
        if form.verify_key.data:
            try:
                test_client = WaasClient(api_key=new_key)
                test_client.list_applications()
            except WaasApiError as e:
                flash(_('New API key verification failed: %(error)s. Key was NOT saved.', error=str(e)), 'danger')
                return render_template('accounts/rotate_key.html', form=form, account=account)

        # Save the new key and optional expiry
        account.api_key = new_key
        account.api_key_expiry = form.api_key_expiry.data
        # Invalidate cached v2 tokens
        account.v2_auth_token = None
        account.v2_token_expiry = None
        db.session.commit()

        AuditLog.log(
            user_id=current_user.id,
            action='account_key_rotation',
            resource_type='waas_account',
            resource_id=account.id,
            details=f'Rotated API key for account: {account.account_name}',
            ip_address=request.remote_addr,
        )

        flash(_('API key rotated successfully for "%(name)s".', name=account.account_name), 'success')
        return redirect(url_for('accounts.view_account', account_id=account.id))

    return render_template('accounts/rotate_key.html', form=form, account=account)


# ---- Sharing routes ----

@bp.route('/<int:account_id>/sharing')
@login_required
def sharing(account_id):
    """Manage account sharing (owner/admin only)"""
    account, perm = get_account_for_user(account_id, current_user, min_permission='admin')
    if not account:
        flash(_('Account not found or insufficient permissions.'), 'danger')
        return redirect(url_for('accounts.list_accounts'))

    shares = AccountShare.query.filter_by(account_id=account_id).all()
    form = ShareAccountForm()
    return render_template('accounts/sharing.html', account=account, shares=shares,
                           form=form, permission=perm)


@bp.route('/<int:account_id>/sharing/add', methods=['POST'])
@login_required
@limiter.limit("10 per minute")
def add_share(account_id):
    """Share account with another user"""
    account, perm = get_account_for_user(account_id, current_user, min_permission='admin')
    if not account:
        flash(_('Account not found or insufficient permissions.'), 'danger')
        return redirect(url_for('accounts.list_accounts'))

    form = ShareAccountForm()
    if form.validate_on_submit():
        target_user = User.query.filter(
            (User.username == form.username.data) | (User.email == form.username.data)
        ).first()

        if target_user.id == account.user_id:
            flash(_('Cannot share an account with its owner.'), 'warning')
            return redirect(url_for('accounts.sharing', account_id=account_id))

        if target_user.id == current_user.id:
            flash(_('Cannot share an account with yourself.'), 'warning')
            return redirect(url_for('accounts.sharing', account_id=account_id))

        existing = AccountShare.query.filter_by(account_id=account_id, user_id=target_user.id).first()
        if existing:
            existing.permission = form.permission.data
            existing.granted_by = current_user.id
            existing.granted_at = datetime.utcnow()
            db.session.commit()
            flash(_('Updated sharing permissions for %(user)s.', user=target_user.display_name), 'success')
        else:
            share = AccountShare(
                account_id=account_id,
                user_id=target_user.id,
                permission=form.permission.data,
                granted_by=current_user.id
            )
            db.session.add(share)
            db.session.commit()
            flash(_('Account shared with %(user)s.', user=target_user.display_name), 'success')

        AuditLog.log(
            user_id=current_user.id,
            action='account_share',
            resource_type='waas_account',
            resource_id=account.id,
            details=f'Shared account "{account.account_name}" with {target_user.username} ({form.permission.data})',
            ip_address=request.remote_addr
        )
    else:
        for field, errors in form.errors.items():
            for error in errors:
                flash(error, 'danger')

    return redirect(url_for('accounts.sharing', account_id=account_id))


@bp.route('/<int:account_id>/sharing/<int:share_id>/revoke', methods=['POST'])
@login_required
@limiter.limit("10 per minute")
def revoke_share(account_id, share_id):
    """Remove a share"""
    account, perm = get_account_for_user(account_id, current_user, min_permission='admin')
    if not account:
        flash(_('Account not found or insufficient permissions.'), 'danger')
        return redirect(url_for('accounts.list_accounts'))

    share = AccountShare.query.filter_by(id=share_id, account_id=account_id).first()
    if not share:
        flash(_('Share not found.'), 'danger')
        return redirect(url_for('accounts.sharing', account_id=account_id))

    username = share.user.username
    db.session.delete(share)
    db.session.commit()

    AuditLog.log(
        user_id=current_user.id,
        action='account_share_revoke',
        resource_type='waas_account',
        resource_id=account.id,
        details=f'Revoked share for {username} on account "{account.account_name}"',
        ip_address=request.remote_addr
    )

    flash(_('Share revoked for %(user)s.', user=username), 'success')
    return redirect(url_for('accounts.sharing', account_id=account_id))
