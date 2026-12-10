"""Which WaaS account does this portal row actually address?

A `WaasAccount` carries two independent credential sets — a v4 API key and a
v2 email/password — and **nothing makes them agree**. The v4 key reaches one
WaaS account; the v2 login lands on the user's *default* account, which may be
a different one entirely. Account verification used to record
``accounts_list[0]``, the first account on the v2 login, which is right only by
luck: on one live login the 95 applications lived under the fourth entry while
the first was an unrelated empty account.

Getting this wrong is quiet rather than loud. Against the wrong account the v2
API answers ``GET /applications/`` with ``200`` and ``count: 0``, and
``/report/bandwidth_summary/`` with ``HTTP 500``. Both read as *"this account
has nothing"*, which is indistinguishable from good news.

So the account is chosen by **evidence**: mint a token for each candidate and
keep the one whose application list overlaps the list the row's API key
reaches. That is the same test ``traffic_hints.scope_matches`` applies after
the fact, used here to make the choice rather than to audit it.

Pure module — the caller supplies the probe and owns every API call.
"""
import logging

logger = logging.getLogger(__name__)

#: Ceiling on how many candidate accounts get probed. Each costs a login plus
#: an application list, and a login with more accounts than this is better
#: served by the operator naming the account than by the portal guessing.
MAX_PROBES = 10

#: Why an account was chosen. Carried into the flash message and the audit log
#: so a surprising result can be explained without re-running anything.
BY_ONLY = 'only'
BY_OVERLAP = 'overlap'
BY_DEFAULT = 'default'
NO_MATCH = 'no_match'
NO_ACCOUNTS = 'none'


def _ordered(accounts, current_account_idx):
    """Candidates with the login's own default account first.

    The default is both the most likely answer and the cheapest to confirm,
    and trying it first means the common single-account case costs one probe.
    """
    try:
        index = int(current_account_idx)
    except (TypeError, ValueError):
        index = 0
    if not 0 <= index < len(accounts):
        index = 0
    return [accounts[index]] + [a for i, a in enumerate(accounts) if i != index]


def choose_account(accounts, current_account_idx=0, expected_names=None,
                   names_for=None, max_probes=MAX_PROBES):
    """Pick the account this portal row addresses.

    Args:
        accounts: the ``accounts`` list from ``GET /v2/waasapi/accounts/``.
        current_account_idx: that response's ``current_account_idx`` — the
            login's default account.
        expected_names: application names the row's **v4 API key** reaches,
            or None when the row has no API key to cross-check against.
        names_for: ``callable(account_id) -> set[str]`` returning the v2
            application names visible under that account. Only called when
            there is something to compare it with.
        max_probes: ceiling on candidates probed.

    Returns:
        ``(account_dict | None, reason)``. A None account means **leave
        ``waas_account_id`` as it is** — an unverified row must not start
        pointing somewhere new on a guess.
    """
    accounts = [a for a in (accounts or []) if isinstance(a, dict)]
    if not accounts:
        return None, NO_ACCOUNTS

    candidates = _ordered(accounts, current_account_idx)

    # With no API key there is no second opinion to weigh the v2 login
    # against, so the login's own default is the best available answer. It is
    # still an improvement on position zero.
    if not expected_names or names_for is None:
        return (candidates[0], BY_ONLY) if len(accounts) == 1 else (candidates[0], BY_DEFAULT)

    # A one-account login is *not* automatically the right account. Observed
    # live: a portal row whose v4 key reaches 9 applications, sharing a v2
    # login that sees a different account's 17 — zero overlap, and nothing to
    # switch to, because that login has no other account. The honest answer
    # there is "this row has no usable v2 account", not "the only one must be
    # it". So the single-account case is probed like any other.

    wanted = set(expected_names)
    for candidate in candidates[:max_probes]:
        account_id = candidate.get('id')
        if account_id is None:
            continue
        try:
            found = names_for(account_id)
        except Exception as exc:                       # noqa: BLE001 — probe is caller's
            logger.warning(f'v2 scope probe failed for account {account_id}: {exc}')
            continue
        if found and (set(found) & wanted):
            return candidate, BY_OVERLAP

    # Every candidate was probed and none holds these applications. Saying so
    # is more useful than falling back to the default, which would record an
    # account we have positive evidence against.
    return None, NO_MATCH


def describe(chosen, reason, expected_count=0, candidate_count=0):
    """One sentence explaining the choice, for a flash message or audit line."""
    name = (chosen or {}).get('name') or 'unknown'
    if reason == BY_ONLY:
        return f'{name} — the only account on this WaaS login'
    if reason == BY_OVERLAP:
        return f'{name} — the account holding the applications this API key reaches'
    if reason == BY_DEFAULT:
        return (f'{name} — this login\'s default account, not cross-checked '
                f'(no API key on this portal account)')
    if reason == NO_MATCH:
        if candidate_count == 1:
            return (f'the only account on this WaaS login holds none of the '
                    f'{expected_count} applications this API key reaches, so v2 data '
                    f'for this account would describe a different one — the recorded '
                    f'account was left unchanged')
        return (f'none of the {candidate_count} accounts on this WaaS login holds the '
                f'{expected_count} applications this API key reaches — the recorded '
                f'account was left unchanged')
    return 'this WaaS login returned no accounts'
