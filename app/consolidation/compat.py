"""What two applications' facts mean for each other.

The central design decision of this feature: **factors are not binary.** A
naive advisor asks "are these two apps the same?" and reports a blocker
whenever any setting differs, which buries every real candidate under
cosmetic noise. Each factor here is one of four kinds instead:

- `HARD_BLOCKER` — the merged application cannot express both values. There is
  one application, one deployment region, one set of log export targets. No
  amount of configuration makes these coexist, so the pair is excluded.
- `RECONCILABLE` — the values differ, but either the merged application scopes
  them per host, or they unify upward to the stricter of the two. This becomes
  a line item in the migration plan with the behaviour change named.
- `ATTRACTOR` — the values match, which is positive evidence for merging and
  feeds the ranking.
- `UNKNOWN` — not readable. Never treated as agreement.

Two factors from the original brief deliberately come out weaker than
expected, both because of what the v4 API turned out to support:

**Certificates are not a blocker.** SNI means one application serves many
certificates, selected per hostname. Two applications each holding their own
wildcard merge cleanly and the survivor carries both.

**Differing back-end technology is not a hard blocker.** `app_profiles`
(`/applications/{app}/app_profiles/`) scope URL, form and JSON policy by
`host`, so a WordPress origin and a Tomcat origin can share one application
with different profiles. What genuinely blocks is the four *app-wide* sections
in `facts.APP_WIDE_SECURITY_KEYS`, which have no per-host equivalent.

See `docs/CONSOLIDATION_ADVISOR.md` §3 for the full factor table.
"""
from __future__ import annotations

from dataclasses import dataclass

HARD_BLOCKER = 'hard_blocker'
RECONCILABLE = 'reconcilable'
ATTRACTOR = 'attractor'
NEUTRAL = 'neutral'
UNKNOWN = 'unknown'

#: Ranking weights for attractors. Identical back ends dominate everything
#: else because that is the factor which decides whether a merge needs any
#: routing rules at all — and therefore whether it is possible on Legacy.
ATTRACTOR_WEIGHTS = {
    'backend': 100,
    'stack': 40,
    'security': 30,
    'tls': 20,
    'app_group': 10,
    'log_servers': 5,
}


@dataclass(frozen=True)
class FactorVerdict:
    """One factor's reading on one pair of applications."""
    factor: str
    label: str
    kind: str
    detail: str = ''

    @property
    def is_blocker(self):
        return self.kind == HARD_BLOCKER


def _verdict(factor, label, kind, detail=''):
    return FactorVerdict(factor=factor, label=label, kind=kind, detail=detail)


def _compare_region(a, b):
    if not a.region_primary or not b.region_primary:
        return _verdict('region', 'Deployment region', UNKNOWN,
                        'Deployment region missing from at least one export.')
    if (a.region_primary, a.region_secondary) == (b.region_primary, b.region_secondary):
        return _verdict('region', 'Deployment region', ATTRACTOR,
                        f'Both deploy to {a.region_primary}.')
    return _verdict(
        'region', 'Deployment region', HARD_BLOCKER,
        f'{a.name} deploys to {a.region_primary or "?"}, '
        f'{b.name} to {b.region_primary or "?"}. One application has one deployment.')


def _compare_dedicated_ip(a, b):
    if a.dedicated_ip == b.dedicated_ip:
        return _verdict('dedicated_ip', 'Dedicated IP', NEUTRAL,
                        'Both dedicated.' if a.dedicated_ip else 'Neither uses a dedicated IP.')
    dedicated = a if a.dedicated_ip else b
    return _verdict(
        'dedicated_ip', 'Dedicated IP', HARD_BLOCKER,
        f'{dedicated.name} has a dedicated IP and the other does not. '
        'Merging would move traffic to a different address, which breaks any '
        'customer firewall rule pinned to it.')


def _compare_log_servers(a, b):
    if not a.log_servers and not b.log_servers:
        return _verdict('log_servers', 'SIEM log export', NEUTRAL,
                        'Neither exports logs to a SIEM.')
    if a.log_server_key == b.log_server_key:
        destinations = ', '.join(s.describe() for s in a.log_servers)
        return _verdict('log_servers', 'SIEM log export', ATTRACTOR,
                        f'Both export to {destinations}.')
    return _verdict(
        'log_servers', 'SIEM log export', HARD_BLOCKER,
        f'{a.name} exports to [{", ".join(s.describe() for s in a.log_servers) or "nothing"}], '
        f'{b.name} to [{", ".join(s.describe() for s in b.log_servers) or "nothing"}]. '
        'Export targets belong to the application, not to a domain or a route, '
        'so a merged application can only have one set.')


def _compare_tier(a, b):
    from app.consolidation.license import TIER_UNKNOWN

    if a.tier == TIER_UNKNOWN or b.tier == TIER_UNKNOWN:
        return _verdict('tier', 'License tier', UNKNOWN,
                        'License plan not readable (needs v2 account credentials).')
    if a.tier == b.tier:
        return _verdict('tier', 'License tier', NEUTRAL, f'Both on {a.tier}.')
    return _verdict('tier', 'License tier', HARD_BLOCKER,
                    f'{a.name} is {a.tier}, {b.name} is {b.tier}.')


def _compare_backend(a, b):
    if not a.servers or not b.servers:
        return _verdict('backend', 'Back-end servers', UNKNOWN,
                        'At least one application lists no origin servers.')
    if a.server_group_key == b.server_group_key:
        return _verdict(
            'backend', 'Back-end servers', ATTRACTOR,
            f'Identical back end ({", ".join(s.describe() for s in a.servers)}). '
            'Needs no routing rule, so this pair can merge on any tier including Legacy.')

    shared = set(a.servers) & set(b.servers)
    if shared:
        detail = (f'Partially shared back end ({", ".join(s.describe() for s in sorted(shared))} '
                  f'in common). Needs one routing rule to separate them.')
    else:
        detail = ('Different back ends. Needs one routing rule, which Legacy does '
                  'not provide.')
    return _verdict('backend', 'Back-end servers', RECONCILABLE, detail)


def _compare_tls(a, b):
    if a.tls is None or b.tls is None:
        return _verdict('tls', 'Frontend TLS', UNKNOWN,
                        'No https block in at least one export.')
    if a.tls == b.tls:
        return _verdict('tls', 'Frontend TLS', ATTRACTOR, 'Identical TLS posture.')

    differing = sorted(
        key for key, value in a.tls
        if value != dict(b.tls).get(key)
    )
    return _verdict(
        'tls', 'Frontend TLS', RECONCILABLE,
        f'Differs on {", ".join(differing)}. Frontend TLS is application-wide, so '
        'the merged application must adopt one posture — unify upward to the '
        'stricter of the two.')


def _compare_security(a, b):
    if not a.security or not b.security:
        return _verdict('security', 'App-wide security', UNKNOWN,
                        'Security configuration not readable for at least one application.')
    if a.security == b.security:
        return _verdict('security', 'App-wide security', ATTRACTOR,
                        'Identical app-wide security sections.')

    b_map = dict(b.security)
    differing = sorted(key for key, value in a.security if value != b_map.get(key))
    return _verdict(
        'security', 'App-wide security', RECONCILABLE,
        f'Differs on {", ".join(differing)}. These four sections have no per-host '
        'equivalent, so they must be reconciled to one value before merging.')


def _compare_stack(a, b):
    if not a.has_stack or not b.has_stack:
        return _verdict('stack', 'Back-end technology', UNKNOWN,
                        'No stored site profile for at least one application.')

    shared = set(a.stack) & set(b.stack)
    if set(a.stack) == set(b.stack):
        return _verdict('stack', 'Back-end technology', ATTRACTOR,
                        f'Same stack ({", ".join(a.stack)}).')
    if shared:
        return _verdict('stack', 'Back-end technology', ATTRACTOR,
                        f'Overlapping stack ({", ".join(sorted(shared))}).')
    return _verdict(
        'stack', 'Back-end technology', RECONCILABLE,
        f'{a.name} runs [{", ".join(a.stack)}], {b.name} runs [{", ".join(b.stack)}]. '
        'Not a blocker — app_profiles scope URL, form and JSON policy per host — '
        'but the per-host profiles have to be built as part of the migration.')


def _compare_certificates(a, b):
    total = len(set(a.certificates) | set(b.certificates))
    if not a.certificates and not b.certificates:
        return _verdict('certificates', 'Certificates', NEUTRAL,
                        'No SNI certificates listed on either application.')
    return _verdict(
        'certificates', 'Certificates', NEUTRAL,
        f'Merged application would carry {total} SNI certificate(s). '
        'Not a blocker: SNI selects a certificate per hostname, so distinct '
        'wildcards coexist on one application.')


def _compare_app_group(a, b):
    if a.app_group and a.app_group == b.app_group:
        return _verdict('app_group', 'Application group', ATTRACTOR,
                        f'Both in group "{a.app_group}" — already managed together.')
    return _verdict('app_group', 'Application group', NEUTRAL, '')


#: Evaluated in this order; the order is what the report renders.
_COMPARATORS = (
    _compare_region,
    _compare_dedicated_ip,
    _compare_log_servers,
    _compare_tier,
    _compare_backend,
    _compare_tls,
    _compare_security,
    _compare_stack,
    _compare_certificates,
    _compare_app_group,
)


def compare(a, b):
    """Every factor's verdict on one pair of applications."""
    return tuple(comparator(a, b) for comparator in _COMPARATORS)


def hard_blockers(verdicts):
    """Just the blocking verdicts, for exclusion and for display."""
    return tuple(v for v in verdicts if v.kind == HARD_BLOCKER)


def attractors(verdicts):
    return tuple(v for v in verdicts if v.kind == ATTRACTOR)


def reconcilables(verdicts):
    return tuple(v for v in verdicts if v.kind == RECONCILABLE)


def unknowns(verdicts):
    return tuple(v for v in verdicts if v.kind == UNKNOWN)


def attractor_score(verdicts):
    """Rank a pair by how much positive evidence there is for merging.

    Only attractors score. Reconcilable differences deliberately do not
    subtract: they are migration work, and letting them push a pair's score
    negative would hide genuinely good candidates that happen to need a
    settings pass.
    """
    return sum(
        ATTRACTOR_WEIGHTS.get(v.factor, 0)
        for v in verdicts if v.kind == ATTRACTOR
    )


def compatible(a, b):
    """Whether two applications could share one application at all.

    Does not consider license limits — that is `license.evaluate()`. This is
    only about whether anything makes the pair impossible in principle.
    """
    if not (a.is_assessable and b.is_assessable):
        return False
    return not hard_blockers(compare(a, b))
