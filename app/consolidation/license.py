"""License tiers and the arithmetic that decides whether a merge fits.

The limits come from the Barracuda legacy-license comparison:
https://documentation.campus.barracuda.com/wiki/spaces/WAFAAS/pages/3932644/Legacy+Licenses

Two things in that table are counter-intuitive enough to be worth stating
before anyone reads a number out of this module:

**Advanced is tighter than Legacy** on domains per application (10 vs 30) and
on origin servers (3 vs 10). A migration from Legacy to Advanced can therefore
*reduce* an account's consolidation headroom. That is exactly the kind of fact
that should surface while a contract is being negotiated rather than after.

**Legacy allows zero routing rules, which is not the same as "Legacy cannot
consolidate."** With no routing rules every domain on an application is served
by the default server pool — so two applications that already point at the
same back end merge on Legacy with no rule at all, and no upgrade. Only
clusters with *divergent* back ends need Advanced or Premium. `rules_needed`
below is `backends - 1` for precisely this reason: one back end is the default
pool and costs nothing.

Conflating those two populations would bury free savings underneath an upsell.
`report.py` keeps them apart and this module gives it the numbers to do so.
"""
from __future__ import annotations

from dataclasses import dataclass

#: Tier identifiers. `TIER_UNKNOWN` is a first-class value, not an error: the
#: tier is read from `license_plan`, which only the v2 API returns, and v2
#: calls need email+password credentials. An account configured with an API
#: key alone yields no tier at all, and that must never be rendered as
#: permissive. See `evaluate()`.
TIER_LEGACY = 'legacy'
TIER_ADVANCED = 'advanced'
TIER_PREMIUM = 'premium'
TIER_UNKNOWN = 'unknown'

#: Ascending order of permissiveness for presentation. `TIER_UNKNOWN` is
#: deliberately absent — it is not a point on this scale.
TIER_ORDER = (TIER_LEGACY, TIER_ADVANCED, TIER_PREMIUM)

TIER_LABELS = {
    TIER_LEGACY: 'Legacy',
    TIER_ADVANCED: 'Application Protection Advanced',
    TIER_PREMIUM: 'Application Protection Premium',
    TIER_UNKNOWN: 'Unknown',
}

#: Short labels for table headers.
TIER_SHORT_LABELS = {
    TIER_LEGACY: 'Legacy',
    TIER_ADVANCED: 'Advanced',
    TIER_PREMIUM: 'Premium',
    TIER_UNKNOWN: 'Unknown',
}


@dataclass(frozen=True)
class TierLimits:
    """Per-application limits for one license tier."""
    domains_per_app: int
    routing_rules: int
    origin_servers: int
    log_export_servers: int
    log_retention_days: int


LIMITS = {
    TIER_LEGACY: TierLimits(
        domains_per_app=30, routing_rules=0, origin_servers=10,
        log_export_servers=2, log_retention_days=45,
    ),
    TIER_ADVANCED: TierLimits(
        domains_per_app=10, routing_rules=5, origin_servers=3,
        log_export_servers=1, log_retention_days=30,
    ),
    TIER_PREMIUM: TierLimits(
        domains_per_app=30, routing_rules=10, origin_servers=7,
        log_export_servers=2, log_retention_days=60,
    ),
}

#: Pseudo-tier used only as the growth bound in `clustering.py`. It is the
#: element-wise maximum of every real tier — the envelope of what *any*
#: license permits — and it is deliberately not a product anyone can buy.
#:
#: It exists because **no single tier is uniformly the most permissive.**
#: Premium allows the most routing rules (10 vs Legacy's 0), but Legacy
#: allows more origin servers (10 vs Premium's 7). Growing clusters against
#: Premium would therefore refuse to build a cluster needing 8 origin
#: servers — even on a Legacy account, where that cluster is a free merge
#: needing no upgrade at all. That would drop precisely the findings §2 of
#: the design doc says to lead with.
#:
#: Excluded from `TIER_ORDER`, so it is never evaluated against or rendered.
TIER_ENVELOPE = '_envelope'

LIMITS[TIER_ENVELOPE] = TierLimits(
    domains_per_app=max(t.domains_per_app for t in LIMITS.values()),
    routing_rules=max(t.routing_rules for t in LIMITS.values()),
    origin_servers=max(t.origin_servers for t in LIMITS.values()),
    log_export_servers=max(t.log_export_servers for t in LIMITS.values()),
    # Retention is not a constraint on merging; the envelope's value is
    # meaningless and is never read.
    log_retention_days=max(t.log_retention_days for t in LIMITS.values()),
)

#: The bound clusters are grown against. `evaluate_all()` then reports which
#: real tiers the finished cluster fits. Growing against the account's own
#: tier instead would hide every "this would merge if you upgraded" finding,
#: which is half the point of the feature.
GROWTH_TIER = TIER_ENVELOPE

#: Human labels for each limit, used in breach messages.
LIMIT_LABELS = {
    'domains_per_app': 'domains on one application',
    'routing_rules': 'traffic routing rules',
    'origin_servers': 'origin servers',
    'log_export_servers': 'SIEM log export servers',
}


#: Plan names the API really returns that have no published limits. They are
#: read successfully and then deliberately not modelled — which is a
#: different thing from "we could not read the plan", and the report says so.
#: `Developer` is live on real accounts; the legacy-licence comparison page
#: does not list it.
UNMODELLED_PLANS = frozenset({'developer', 'trial', 'poc'})


def plan_name(license_plan):
    """Pull the plan name out of whatever ``license_plan`` turns out to be.

    **The v2 API returns an object, not a string**, and nothing in either
    Swagger spec documents the field at all — `list_applications_v2`'s own
    docstring just lists the key. Observed live:

        {"name": "Advanced",
         "expiry": "2029-04-11T23:59:59Z",
         "expired_state": "Active"}

    This function exists so that one undocumented shape cannot crash a scan
    again. Anything unrecognised yields ``''``, which `normalise_tier` turns
    into `TIER_UNKNOWN` — never a guess.
    """
    if isinstance(license_plan, dict):
        for key in ('name', 'plan_name', 'plan', 'display_name'):
            value = license_plan.get(key)
            if isinstance(value, str) and value.strip():
                return value.strip()
        return ''
    if isinstance(license_plan, str):
        return license_plan.strip()
    return ''


def plan_is_active(license_plan):
    """Whether the plan reports itself as active, or ``None`` if not stated.

    Observed values of ``expired_state``: ``"Active"``. A plan that has
    lapsed should not have its limits quoted as though they still apply, so
    the report surfaces this rather than silently assuming.
    """
    if not isinstance(license_plan, dict):
        return None
    state = license_plan.get('expired_state')
    if not isinstance(state, str) or not state.strip():
        return None
    return state.strip().lower() == 'active'


def normalise_tier(license_plan):
    """Map a raw ``license_plan`` onto a tier constant.

    Accepts the dict the v2 API actually returns, or a bare string.

    Matched on substrings rather than equality because the exact values the
    API returns are undocumented, and the one thing worse than an unknown
    tier is a *wrong* one — a mis-mapped plan would produce confident
    feasibility numbers against limits the customer does not have. Anything
    unrecognised returns `TIER_UNKNOWN`, which suppresses the claim entirely.
    """
    text = plan_name(license_plan).lower()
    if not text:
        return TIER_UNKNOWN

    # Named plans we can read but have no limits for. Checked before the
    # substring matches so a future "Developer Premium" cannot inherit
    # Premium's numbers.
    if text in UNMODELLED_PLANS:
        return TIER_UNKNOWN

    # Order matters: check the specific product names before "legacy", since a
    # plan could plausibly be labelled "Legacy Advanced".
    if 'premium' in text:
        return TIER_PREMIUM
    if 'advanced' in text:
        return TIER_ADVANCED
    if 'legacy' in text:
        return TIER_LEGACY
    return TIER_UNKNOWN


@dataclass(frozen=True)
class Demand:
    """What one candidate cluster would need of whatever tier it lands on.

    Tier-independent by construction: these are properties of the merged
    application, counted once across the whole cluster.
    """
    apps: int
    domains: int
    backends: int
    origin_servers: int
    log_servers: int

    @property
    def rules_needed(self):
        """Routing rules the merged application would have to carry.

        ``backends - 1``: one back end is served by the default server pool
        and needs no rule. A cluster whose applications all share one back end
        therefore needs zero rules and merges on any tier, Legacy included.
        """
        return max(self.backends - 1, 0)

    @property
    def apps_saved(self):
        """Applications the customer stops paying for if this cluster merges."""
        return max(self.apps - 1, 0)


@dataclass(frozen=True)
class Breach:
    """One limit a cluster exceeds on a given tier."""
    limit_name: str
    needed: int
    allowed: int

    @property
    def label(self):
        return LIMIT_LABELS.get(self.limit_name, self.limit_name)

    def describe(self):
        return f'needs {self.needed} {self.label}, limit {self.allowed}'


@dataclass(frozen=True)
class Feasibility:
    """Whether a cluster fits one tier, and if not, why not.

    ``fits`` is a **tri-state**. ``None`` means "no claim made" — the tier is
    unknown, so the arithmetic was not run. It is never ``False`` in that
    case, because "we did not check" and "we checked and it does not fit" are
    opposite statements and rendering them the same way is how a report like
    this lies.
    """
    tier: str
    fits: bool | None
    breaches: tuple[Breach, ...] = ()

    @property
    def evaluated(self):
        return self.fits is not None

    def describe(self):
        if self.fits is None:
            return 'not evaluated (license tier unknown)'
        if self.fits:
            return 'fits'
        return '; '.join(b.describe() for b in self.breaches)


def demand(facts_list):
    """Count what a cluster of `AppFacts` would need as one merged app.

    Every count is over the **union** across the cluster, because the merged
    application holds one of each: domains are pooled, distinct back ends are
    pooled, log export targets are pooled.
    """
    domains = set()
    servers = set()
    backends = set()
    log_servers = set()

    for facts in facts_list:
        domains.update(facts.domains)
        servers.update(facts.servers)
        log_servers.update(facts.log_servers)
        # A "back end" is the set of servers an application sends traffic to.
        # Two apps pointing at the same set share a back end and need no rule
        # to tell them apart; two apps pointing at different sets need one.
        if facts.servers:
            backends.add(facts.server_group_key)

    return Demand(
        apps=len(facts_list),
        domains=len(domains),
        backends=len(backends),
        origin_servers=len(servers),
        log_servers=len(log_servers),
    )


def evaluate(cluster_demand, tier):
    """Check one cluster's demand against one tier's limits.

    Returns a `Feasibility` whose ``fits`` is ``None`` for `TIER_UNKNOWN` —
    see the dataclass docstring.
    """
    limits = LIMITS.get(tier)
    if limits is None:
        return Feasibility(tier=tier, fits=None, breaches=())

    checks = (
        ('domains_per_app', cluster_demand.domains, limits.domains_per_app),
        ('routing_rules', cluster_demand.rules_needed, limits.routing_rules),
        ('origin_servers', cluster_demand.origin_servers, limits.origin_servers),
        ('log_export_servers', cluster_demand.log_servers, limits.log_export_servers),
    )

    breaches = tuple(
        Breach(limit_name=name, needed=needed, allowed=allowed)
        for name, needed, allowed in checks
        if needed > allowed
    )
    return Feasibility(tier=tier, fits=not breaches, breaches=breaches)


def evaluate_all(cluster_demand):
    """Evaluate a cluster against every known tier.

    Returns an ordered dict keyed by tier. Reporting every tier rather than
    only the account's own is what lets the report answer "which of these
    merges would the tier we are about to buy actually permit?" — the
    question that makes this useful during a license migration.
    """
    return {tier: evaluate(cluster_demand, tier) for tier in TIER_ORDER}


def fits_without_upgrade(cluster_demand, tier):
    """Can this cluster merge on the tier the account already holds?

    ``None`` when the tier is unknown. This is the test that separates the
    report's two populations: realised savings available today, versus
    savings contingent on a license upgrade.
    """
    return evaluate(cluster_demand, tier).fits


def cheapest_tier(cluster_demand):
    """The least permissive tier this cluster fits on, or ``None``.

    Used to answer "what would we have to be on for this to work?"
    """
    for tier in TIER_ORDER:
        if evaluate(cluster_demand, tier).fits:
            return tier
    return None


def retention_change(from_tier, to_tier):
    """Log retention delta in days when moving tiers, or ``None``.

    Surfaced because it is the one way an upgrade can make a customer
    measurably worse off: Legacy keeps logs 45 days and Advanced keeps them
    30, so consolidating onto Advanced silently shortens the forensic window.
    """
    before = LIMITS.get(from_tier)
    after = LIMITS.get(to_tier)
    if before is None or after is None:
        return None
    return after.log_retention_days - before.log_retention_days
