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
