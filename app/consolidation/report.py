"""Ordering, framing, and what the report is allowed to claim.

This module decides what a reader meets and in what order. It measures
nothing and fetches nothing.

The framing decision that matters most is the **two populations**:

- *Mergeable now* — the cluster fits the tier the account already holds.
  Usually this means the applications share a back end, so the merge needs
  zero routing rules and works even on Legacy. These are savings available
  today, with no license change.
- *Mergeable after an upgrade* — the cluster needs routing rules, or more
  domains or origin servers than the current tier allows.

Collapsing those two into one list would bury free savings underneath an
upsell, which is both worse advice and less persuasive at renewal. They are
separate sections and the free one comes first.

Four honesty rules, inherited from `app/trial_report.py` and
`app/logpull/report.py` because this output invites a destructive action:

- **Unreadable is not compatible.** Applications whose blocking reads failed
  appear in their own section and in the headline count, never inside a
  cluster.
- **Not measured is not measured-zero.** An application with no stored site
  profile has an *unknown* stack. One profiled and found to run nothing
  recognisable has an *unidentified* stack. They render differently.
- **No cluster is ever called safe to merge.** The verdict is "no blocker
  detected among the factors we can read", and the factors we could not read
  are named on the cluster itself.
- **Limits are generated, not boilerplate.** The limitations section lists
  what *this* run actually hit, so it stays worth reading.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from app.consolidation import clustering
from app.consolidation.facts import STACK_STALE_AFTER_DAYS, account_tier
from app.consolidation.license import (TIER_LABELS, TIER_ORDER, TIER_UNKNOWN,
                                       cheapest_tier, evaluate,
                                       retention_change)

#: Section keys, in presentation order.
SECTION_NOW = 'mergeable_now'
SECTION_UPGRADE = 'mergeable_after_upgrade'
SECTION_UNEVALUATED = 'feasibility_unknown'
SECTION_INFEASIBLE = 'exceeds_every_tier'

SECTION_TITLES = {
    SECTION_NOW: 'Mergeable on the current license',
    SECTION_UPGRADE: 'Mergeable after a license upgrade',
    SECTION_UNEVALUATED: 'Compatible, feasibility not evaluated',
    SECTION_INFEASIBLE: 'Compatible but exceeds every tier',
}

SECTION_BLURBS = {
    SECTION_NOW: (
        'These need no license change. In most cases the applications already '
        'share a back end, so the merged application needs zero routing rules '
        'and the merge is possible even on Legacy.'
    ),
    SECTION_UPGRADE: (
        'These need routing rules, or more domains or origin servers than the '
        'current tier allows. Worth costing against the per-application saving '
        'before committing to an upgrade.'
    ),
    SECTION_UNEVALUATED: (
        'No blocker was found between these applications, but their license '
        'tier could not be read, so no claim is made about whether a merge '
        'would fit. Add v2 credentials (email and password) to the account to '
        'evaluate them.'
    ),
    SECTION_INFEASIBLE: (
        'Nothing blocks these applications from sharing one application, but '
        'the merged result would exceed the limits of every tier. Listed '
        'because the binding constraint is worth knowing.'
    ),
}


@dataclass
class Headline:
    """The counts a reader should see before any recommendation."""
    apps_total: int = 0
    apps_assessable: int = 0
    apps_unassessed: int = 0
    #: Candidate clusters — groups the reader could act on. Deliberately
    #: excludes the "exceeds every tier" section: those are reported so the
    #: binding constraint is visible, not offered as recommendations, and
    #: counting them would inflate the headline with work nobody can do.
    clusters: int = 0
    clusters_infeasible: int = 0
    apps_saved_now: int = 0
    apps_saved_after_upgrade: int = 0

    @property
    def apps_saved_total(self):
        return self.apps_saved_now + self.apps_saved_after_upgrade

    @property
    def has_findings(self):
        return self.clusters > 0


@dataclass
class Section:
    key: str
    title: str
    blurb: str
    clusters: list = field(default_factory=list)

    @property
    def apps_saved(self):
        return sum(c.apps_saved for c in self.clusters)

    def __bool__(self):
        return bool(self.clusters)


@dataclass
class Report:
    headline: Headline
    account_tier: str
    sections: list
    unassessed: list
    unclustered: list
    limitations: list
    mixed_tiers: bool = False

    def section(self, key):
        for section in self.sections:
            if section.key == key:
                return section
        return None

    @property
    def populated_sections(self):
        return [s for s in self.sections if s.clusters]


def classify(cluster, account_tier=None):
    """Which section a cluster belongs to.

    Judged against **the cluster's own tier**, not the account's. Accounts
    mix plans — one real account runs Developer, Advanced and Premium across
    17 applications — and every member of a cluster shares a tier by
    construction, so the cluster's is both well-defined and the only one
    that makes the verdict true. ``account_tier`` is accepted and ignored so
    existing callers keep working.

    "Fits no tier at all" is checked first because it is true independently
    of what anyone holds — the one verdict available even when the plan was
    unreadable.
    """
    if cheapest_tier(cluster.demand) is None:
        return SECTION_INFEASIBLE
    if cluster.tier == TIER_UNKNOWN:
        return SECTION_UNEVALUATED
    if evaluate(cluster.demand, cluster.tier).fits:
        return SECTION_NOW
    return SECTION_UPGRADE


def _stack_limitation(facts_list):
    """Describe what the tech-stack signal did and did not cover.

    Separates "no profile" from "profiled, nothing recognised" because they
    mean opposite things, and names stale readings rather than passing them
    off as current.
    """
    no_profile = [f.name for f in facts_list if f.stack_observed_at is None]
    unidentified = [f.name for f in facts_list
                    if f.stack_observed_at is not None and not f.stack]
    stale = [f.name for f in facts_list if f.stack_is_stale]

    notes = []
    if no_profile:
        notes.append(
            f'{len(no_profile)} application(s) have no stored site profile, so their '
            'back-end technology is unknown rather than absent. Run the profiler '
            'against them to sharpen the ranking: '
            + ', '.join(sorted(no_profile)[:8])
            + ('…' if len(no_profile) > 8 else '')
        )
    if unidentified:
        notes.append(
            f'{len(unidentified)} application(s) were profiled but no technology was '
            'identified. That is a measurement, not a gap.'
        )
    if stale:
        notes.append(
            f'{len(stale)} application(s) have a site profile older than '
            f'{STACK_STALE_AFTER_DAYS} days; their stack is reported as last seen, '
            'not as current.'
        )
    return notes


def build_limitations(facts_list, unassessed, tier, degraded):
    """Generate the limitations list from what this run actually hit."""
    notes = []

    if unassessed:
        notes.append(
            f'{len(unassessed)} application(s) could not be assessed because a '
            'required read failed, and are excluded from every cluster below. '
            'They are not known to be incompatible — they are unknown.'
        )

    if tier == TIER_UNKNOWN:
        # Three different reasons produce the same unknown tier, and telling
        # the reader the wrong one sends them to fix the wrong thing.
        unmodelled = sorted({
            f.license_plan_raw for f in facts_list
            if f.license_plan_raw and f.tier == TIER_UNKNOWN
        })
        readable = [f for f in facts_list if f.license_plan_raw]

        if unmodelled:
            notes.append(
                'Licence plan(s) %s were read but have no published limits, so '
                'no feasibility claim is made for applications on them. The '
                'limits used here come from the legacy-licence comparison, '
                'which documents Legacy, Advanced and Premium only.'
                % ', '.join(unmodelled)
            )
        if not readable:
            notes.append(
                'No licence plan could be read for any application. '
                'license_plan comes from the v2 application list, which needs '
                'email and password credentials on the account; an API key '
                'alone is not enough, and the v4 list does not carry it. No '
                'feasibility claim is made against tier limits.'
            )

    lapsed = sorted({f.name for f in facts_list if f.license_plan_active is False})
    if lapsed:
        notes.append(
            '%d application(s) report a licence that is not active, so their '
            'tier limits may not apply: %s'
            % (len(lapsed), ', '.join(lapsed[:8]) + ('…' if len(lapsed) > 8 else ''))
        )

    if degraded:
        notes.append(
            f'{len(degraded)} application(s) had a non-blocking read fail '
            '(certificates or traffic rules). Clustering is unaffected; the '
            'certificate inventory and routing-rule headroom may be incomplete.'
        )

    notes.extend(_stack_limitation(facts_list))

    notes.append(
        'Compatibility is judged only on factors readable through the WaaS API. '
        'Application-level concerns — shared sessions, cookie scope, customer '
        'change-control boundaries, who owns which hostname — are not visible '
        'here and must be checked before acting.'
    )

    return notes


def build_report(facts_list, clusters=None):
    """Assemble the full report from an account's facts.

    ``clusters`` is injectable so the clustering pass can be tested and
    re-run independently of presentation.
    """
    facts_list = list(facts_list)
    assessable = [f for f in facts_list if f.is_assessable]
    unassessed = [f for f in facts_list if not f.is_assessable]
    degraded = [f for f in assessable if f.degraded_reasons]

    tier = account_tier(facts_list)
    mixed_tiers = len({f.tier for f in facts_list if f.tier != TIER_UNKNOWN}) > 1

    if clusters is None:
        clusters = clustering.build_clusters(assessable)

    sections = [
        Section(key=key, title=SECTION_TITLES[key], blurb=SECTION_BLURBS[key])
        for key in (SECTION_NOW, SECTION_UPGRADE, SECTION_UNEVALUATED, SECTION_INFEASIBLE)
    ]
    by_key = {s.key: s for s in sections}
    for cluster in clusters:
        by_key[classify(cluster)].clusters.append(cluster)

    clustered = clustering.clustered_names(clusters)
    unclustered = [f for f in assessable if f.name not in clustered]

    actionable = sum(
        len(by_key[key].clusters)
        for key in (SECTION_NOW, SECTION_UPGRADE, SECTION_UNEVALUATED)
    )
    headline = Headline(
        apps_total=len(facts_list),
        apps_assessable=len(assessable),
        apps_unassessed=len(unassessed),
        clusters=actionable,
        clusters_infeasible=len(by_key[SECTION_INFEASIBLE].clusters),
        apps_saved_now=by_key[SECTION_NOW].apps_saved,
        apps_saved_after_upgrade=by_key[SECTION_UPGRADE].apps_saved,
    )

    return Report(
        headline=headline,
        account_tier=tier,
        sections=sections,
        unassessed=unassessed,
        unclustered=unclustered,
        limitations=build_limitations(facts_list, unassessed, tier, degraded),
        mixed_tiers=mixed_tiers,
    )


def upgrade_note(cluster, from_tier):
    """What upgrading for this cluster would cost in log retention, if anything.

    An upgrade is usually framed as strictly better. It is not: Legacy keeps
    logs for 45 days and Advanced for 30, so consolidating onto Advanced
    shortens the forensic window. Surfaced per cluster so the trade-off is
    visible at the point of decision.
    """
    target = cheapest_tier(cluster.demand)
    if target is None or from_tier == TIER_UNKNOWN or target == from_tier:
        return None

    delta = retention_change(from_tier, target)
    note = {
        'target_tier': target,
        'target_label': TIER_LABELS.get(target, target),
        'retention_delta_days': delta,
    }
    if delta is not None and delta < 0:
        note['warning'] = (
            f'Moving to {TIER_LABELS.get(target, target)} shortens log retention by '
            f'{abs(delta)} days.'
        )
    return note


def tier_matrix(cluster):
    """Per-tier verdict rows for rendering a cluster's feasibility table."""
    return [
        {
            'tier': tier,
            'label': TIER_LABELS.get(tier, tier),
            'feasibility': cluster.feasibility.get(tier),
        }
        for tier in TIER_ORDER
    ]
