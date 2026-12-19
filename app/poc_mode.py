"""PoC mode — geo-only enforcement via the violation-response action table.

A proof-of-concept often needs WaaS to enforce *geo blocking only*, with every
other protection watching and logging. WaaS cannot express that: its protection
mode is all-or-nothing. The violation-response action table can, because each
policy carries its own ``action``.

PoC mode on drops every blocking policy to ``Allow and Log`` except
``GeoIP Policy Matched(342)``; PoC mode off replays the state recorded when it
was turned on.

**This module touches the violation-response table and nothing else** — not
``ip_reputation`` (including ``blocked_countries``), not ``protection_mode``.
Whether geo blocking is configured at all is the SA's job, deliberately.

No ``flask`` import belongs here. The client is passed in as a parameter, the
way ``app/config_apply.py`` does it, so the logic stays testable without an app
context.
"""

from app.waas_client import WaasApiError

#: The GeoIP policy, by name and by the attack-action id its name ends with.
GEOIP_POLICY_NAME = 'GeoIP Policy Matched(342)'
GEOIP_POLICY_SUFFIX = '(342)'

#: Actions that deny the request. Note this is about ``action``, not
#: ``deny_response``: a policy set to "Close Connection" denies just as surely
#: as one that sends a response page, so selecting on the response would leave
#: it enforcing and quietly break the POC's promise.
BLOCKING_ACTIONS = frozenset({'Protect and Log', 'Protect with no Log'})

#: What a blocking policy becomes while PoC mode is on.
POC_ACTION = 'Allow and Log'


def active_snapshot(account_id, app_id):
    """The snapshot that makes PoC mode "on" for this app, or None.

    PoC mode has no state of its own: it is on exactly when an unreverted
    ``poc_mode_enable`` snapshot exists. One source of truth, and the
    config-history revert button turns it off just as the security page does.

    ``reverted_from_id`` is part of the predicate, not decoration.
    ``revert_snapshot`` records the undo as a *new* snapshot carrying the
    original ``resource_type`` with ``reverted_at`` still NULL — so without
    this clause the act of turning PoC mode off would immediately re-assert
    that it was on, and pressing Off again would flip every policy back to
    Allow and Log while flashing that it had restored them. Only a row that
    reverts nothing is an enable.
    """
    from app.models import ConfigSnapshot

    return (
        ConfigSnapshot.query
        .filter_by(account_id=account_id, app_id=app_id,
                   resource_type='poc_mode_enable', reverted_at=None,
                   reverted_from_id=None)
        .order_by(ConfigSnapshot.created_at.desc())
        .first()
    )


#: Substring WaaS uses when a policy's action may not be changed at all.
#: Matching the vendor's prose is brittle, but it is the only signal: the
#: status is a plain 400 and the body is ``{"action": ["Follow up action is
#: not editable"]}``. If the wording changes, refusals degrade to ordinary
#: failures — noisy, not dangerous.
REFUSAL_MARKER = 'not editable'


def api_detail(error):
    """The API's own explanation, not the generic "HTTP 400".

    ``WaasClient`` builds the exception message from the status line and puts
    the response body in ``response_data``, so ``str(e)`` alone tells a user
    nothing about why their request was rejected.
    """
    data = getattr(error, 'response_data', None)
    messages = []
    if isinstance(data, dict):
        for field, value in data.items():
            if isinstance(value, (list, tuple)):
                messages += [f'{field}: {m}' for m in value]
            else:
                messages.append(f'{field}: {value}')
    elif isinstance(data, str) and data.strip():
        messages.append(data.strip())
    return '; '.join(messages) or str(error)


def _is_refusal(error):
    """True when WaaS will not let this policy's action change at all.

    Some policies are protocol checks WaaS always enforces — Malformed
    Content Length(123) is one — and it rejects any attempt to make them
    permissive. That is an expected outcome, not a failure: the POC is still
    correct, and because the policy never changed there is nothing to restore
    when PoC mode is turned off.
    """
    return (getattr(error, 'status_code', None) == 400
            and REFUSAL_MARKER in api_detail(error).lower())


def _sequential_map(fn, items):
    return [fn(item) for item in items]


def _write_policies(client, app_id, items, mapper=None):
    """PATCH each (name, payload) pair, recording the outcome per policy.

    Never raises: one policy the API refuses must not abandon the rest, and
    the caller needs to know exactly which ones landed. Same contract as
    ``app/config_apply.py:apply_config``.

    ``mapper(fn, items) -> list`` lets a caller run the writes concurrently.
    It defaults to sequential because this module knows nothing about
    greenlets or app contexts; see ``app/greenlet_pool.py`` for the pooled one
    the routes pass in. A mapper must preserve input order.
    """
    mapper = mapper or _sequential_map

    def write(item):
        name, payload = item
        try:
            client.update_violation_response_policy(app_id, name, payload)
            return {'name': name, 'success': True, 'refused': False, 'error': None}
        except WaasApiError as e:
            return {'name': name, 'success': False,
                    'refused': _is_refusal(e), 'error': api_detail(e)}

    return list(mapper(write, list(items)))


def apply_poc_mode(client, app_id, to_change, mapper=None):
    """Drop each policy to ``Allow and Log``, touching no other field.

    Only ``action`` is sent, so ``deny_response``, ``response_page`` and the
    follow-up settings survive the POC untouched and come back with the
    policy when PoC mode is switched off.
    """
    return _write_policies(
        client, app_id,
        [(p['name'], {'action': POC_ACTION}) for p in to_change],
        mapper=mapper,
    )


def restore_policies(client, app_id, recorded, mapper=None):
    """Replay recorded policy objects, minus the name that addresses them.

    A blind restore: whatever a policy looks like now, it goes back to what
    was recorded when PoC mode was turned on. Entries with no name are
    skipped — they could not have been written on the way in either.
    """
    return _write_policies(
        client, app_id,
        [
            (p['name'], {k: v for k, v in p.items() if k != 'name'})
            for p in recorded
            if isinstance(p.get('name'), str) and p['name']
        ],
        mapper=mapper,
    )


def failures(results):
    """Writes that genuinely went wrong — refusals are not among them."""
    return [r for r in results if not r['success'] and not r['refused']]


def refusals(results):
    """Policies WaaS will not let PoC mode change. An expected outcome."""
    return [r for r in results if r['refused']]


def all_succeeded(results):
    """True if every attempted write actually landed, and at least one ran.

    Strict: a refusal is not a success. Callers deciding whether something
    went *wrong* want ``failures()`` instead.
    """
    return bool(results) and all(r['success'] for r in results)


def error_summary(results):
    """Human-readable summary of genuine failures, or None if there were none."""
    bad = failures(results)
    if not bad:
        return None
    return '; '.join(f"{r['name']}: {r['error']}" for r in bad)


def normalize_policies(payload):
    """Coerce whatever the policies endpoint returned into a list of dicts.

    The v4 spec declares an array, but the same component appears in the
    export document wrapped as ``{'policies': [...]}``. Accept both, and
    anything else becomes an empty list rather than an exception — a policy
    table we cannot read is reported as "unavailable", not as a 500.
    """
    if isinstance(payload, dict):
        payload = payload.get('policies')
    if not isinstance(payload, list):
        return []
    return [p for p in payload if isinstance(p, dict)]


def is_geoip_policy(policy):
    """True for the one policy PoC mode must never touch."""
    name = policy.get('name')
    if not isinstance(name, str):
        return False
    return name == GEOIP_POLICY_NAME or name.endswith(GEOIP_POLICY_SUFFIX)


def is_blocking(policy):
    """True if this policy currently denies requests."""
    return policy.get('action') in BLOCKING_ACTIONS


def classify_policies(policies):
    """Split a policy table into what PoC mode changes, skips, and protects.

    Returns ``{'geoip': dict|None, 'to_change': list, 'untouched': list}``.

    A policy with no usable name is dropped from both lists: it can neither be
    PATCHed (its name is the URL) nor restored, so counting it would overstate
    what the toggle is about to do.
    """
    geoip = None
    to_change = []
    untouched = []

    for policy in policies:
        if is_geoip_policy(policy):
            geoip = policy
            continue
        if not isinstance(policy.get('name'), str) or not policy['name']:
            continue
        (to_change if is_blocking(policy) else untouched).append(policy)

    return {'geoip': geoip, 'to_change': to_change, 'untouched': untouched}


def geoip_status(policies):
    """``'enforcing'``, ``'not_enforcing'``, or ``'missing'``.

    Turning PoC mode on when geo is not enforcing produces a POC in which
    nothing blocks at all — the silent opposite of what was promised — so the
    caller warns on anything but ``'enforcing'``.
    """
    geoip = classify_policies(policies)['geoip']
    if geoip is None:
        return 'missing'
    return 'enforcing' if is_blocking(geoip) else 'not_enforcing'
