"""Revert dispatch logic for ConfigSnapshot rollback.

Given a ConfigSnapshot's resource_type/section, replays the captured
payload_before through the matching WaasClient write method.
"""
from datetime import datetime
from app import db
from app.models import ConfigSnapshot, AuditLog
from app.config_apply import apply_config, apply_succeeded, apply_error_summary
from app.greenlet_pool import pooled_map
from app.poc_mode import error_summary, failures, restore_policies
from app.waas_client import WaasApiError

IMPORT_REPLAY_TYPES = {'template_apply', 'raw_config_apply', 'template_bulk_apply', 'raw_config_bulk_apply'}

SECTION_UPDATE_METHODS = {
    'basic_security': 'update_security_config',
    'request_limits': 'update_request_limits',
    'clickjacking_protection': 'update_clickjacking_protection',
    'data_theft_protection': 'update_data_theft_protection',
}


def revert_snapshot(snapshot, client, user_id):
    """Replay a ConfigSnapshot's payload_before via the WaasClient.

    Raises ValueError if the snapshot was already reverted, or
    WaasApiError (propagated from the client call) on API failure.
    Returns the new ConfigSnapshot recording the revert action.
    """
    if snapshot.reverted_at:
        raise ValueError('This snapshot has already been reverted.')

    payload_before = snapshot.payload_before_dict
    app_id = snapshot.app_id

    if snapshot.resource_type in IMPORT_REPLAY_TYPES:
        # Route by key, same as the forward apply: payload_before may carry
        # section-only settings (protection_mode and friends) that /import/
        # rejects. Snapshots taken before capture_before() existed simply have
        # no such keys and still replay as a single import call.
        results = apply_config(
            client, app_id, payload_before,
            include_servers=True, include_endpoints=True,
        )
        if not apply_succeeded(results):
            raise WaasApiError(f'Revert failed: {apply_error_summary(results)}')

    elif snapshot.resource_type == 'security_config_update':
        method_name = SECTION_UPDATE_METHODS.get(snapshot.section)
        if not method_name:
            raise ValueError(f'Unknown security config section "{snapshot.section}" — cannot revert.')
        getattr(client, method_name)(app_id, payload_before)

    elif snapshot.resource_type == 'bulk_security_update':
        if snapshot.section == 'basic_security':
            client.update_security_config(app_id, payload_before)
        elif snapshot.section == 'endpoints':
            client.import_application(app_id, {'endpoints': payload_before}, include_endpoints=True)
        else:
            raise ValueError(f'Unknown bulk security section "{snapshot.section}" — cannot revert.')

    elif snapshot.resource_type == 'server_update':
        client.import_application(app_id, {'servers': payload_before}, include_servers=True)

    elif snapshot.resource_type == 'endpoint_update':
        client.update_application_endpoints(app_id, payload_before)

    elif snapshot.resource_type == 'fp_url_allow_create':
        # Additive action — nothing to replay. "Revert" means deleting the
        # rule this snapshot recorded the creation of.
        rule_name = (snapshot.payload_applied_dict or {}).get('name')
        if not rule_name:
            raise ValueError('Snapshot has no recorded rule name — cannot revert.')
        client.delete_url_access_rule(app_id, rule_name)

    elif snapshot.resource_type == 'poc_mode_enable':
        # Turning PoC mode off *is* this revert — the security page's Off
        # button and the config-history revert button run this same code, so
        # they cannot drift apart. Blind replay: whatever a managed policy
        # looks like now, it goes back to what was recorded at turn-on.
        recorded = payload_before.get('policies') or []
        if not recorded:
            raise ValueError('This PoC mode snapshot has no recorded policies — cannot revert.')
        # A policy WaaS refuses to make permissive never changed on the way
        # in, so there is nothing to restore and its refusal here must not
        # block the revert — otherwise PoC mode could never be turned off.
        results = restore_policies(client, app_id, recorded, mapper=pooled_map)
        if failures(results):
            raise WaasApiError(f'Revert failed: {error_summary(results)}')

    else:
        raise ValueError(f'Unknown resource_type "{snapshot.resource_type}" — cannot revert.')

    revert_record = ConfigSnapshot.record(
        user_id=user_id,
        account_id=snapshot.account_id,
        app_id=app_id,
        app_name=snapshot.app_name,
        resource_type=snapshot.resource_type,
        resource_label=snapshot.resource_label,
        section=snapshot.section,
        payload_before=snapshot.payload_applied_dict or {},
        payload_applied=payload_before,
        reverted_from_id=snapshot.id,
    )

    snapshot.reverted_at = datetime.utcnow()
    snapshot.reverted_by_id = user_id
    db.session.commit()

    AuditLog.log(
        user_id=user_id,
        action='config_revert',
        resource_type=snapshot.resource_type,
        resource_id=snapshot.id,
        details=f'Reverted {snapshot.resource_type} on app {app_id} to state from snapshot #{snapshot.id}',
    )

    return revert_record
