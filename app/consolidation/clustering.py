"""Grouping applications into candidate clusters.

Two passes, and the choice between them is the whole design:

**Pass 1 — merge-key bucketing, O(n).** Every hard blocker in `compat.py` is
an equality test on a small set of application-wide values: deployment region,
dedicated IP, log export targets, license tier. So instead of testing n²
pairs and hoping the result is transitive, hash those four into a *merge key*.
Applications sharing a key provably have no hard blocker between any pair of
them, which makes a bucket a genuine equivalence class rather than a guess.

That transitivity is why bucketing is safe here and would not be for a
pairwise-similarity feature. It is also why a bucket explains itself: "these
six applications share a region, a SIEM target and a license tier" is a
sentence a customer can check.

**Pass 2 — greedy growth under license limits.** A bucket is not automatically
one cluster: the arithmetic in `license.py` caps domains, routing rules and
origin servers. So within each bucket, seed on the strongest attractor and
grow while the cluster still fits `license.GROWTH_TIER`, which is Premium —
the outer bound of what any tier allows. `report.py` then says which tiers the
finished cluster actually fits, including the account's own.

Growing against Premium rather than the account's current tier is deliberate.
Growing against the current tier would silently drop every "this would merge
if you upgraded" finding, which is the half of the feature that matters during
a license migration.

Near-miss detection (clusters separated by exactly one reconcilable factor) is
phase 3 and not implemented here.
"""
from __future__ import annotations

from dataclasses import dataclass

from app.consolidation import compat
from app.consolidation.license import (GROWTH_TIER, TIER_UNKNOWN, Demand,
                                       demand, evaluate, evaluate_all)

#: Smallest group worth calling a candidate. One application is not a merge.
MIN_CLUSTER_SIZE = 2


@dataclass(frozen=True)
class MergeKey:
    """The hard-blocker signature two applications must share to merge.

    Every field corresponds to a `HARD_BLOCKER` factor in `compat.py`. If a
    factor is ever added there, it must be added here too — otherwise
    bucketing would group applications a pairwise check would reject, and the
    invariant `clusters are blocker-free` quietly stops holding.
    """
    region_primary: str
    region_secondary: str
    dedicated_ip: bool
    log_servers: frozenset
    tier: str

    def describe(self):
        parts = []
        parts.append(f'region {self.region_primary or "unknown"}')
        if self.region_secondary:
            parts.append(f'secondary {self.region_secondary}')
        if self.dedicated_ip:
            parts.append('dedicated IP')
        if self.log_servers:
            parts.append('SIEM ' + ', '.join(sorted(s.describe() for s in self.log_servers)))
        else:
            parts.append('no SIEM export')
        if self.tier != TIER_UNKNOWN:
            parts.append(f'{self.tier} license')
        return ', '.join(parts)


@dataclass(frozen=True)
class Cluster:
    """A set of applications that could become one."""
    members: tuple
    demand: Demand
    feasibility: dict
    score: int
    merge_key: MergeKey
    #: True when this group was formed *despite* exceeding the growth
    #: envelope, purely so the report can name the binding constraint.
    #: Nothing blocks these applications from sharing one application; the
    #: merged result would just be too large for any license to hold. Saying
    #: "these two are identical twins but their 40 pooled domains exceed
    #: every tier's limit of 30" is more useful than silently returning
    #: nothing, which reads as "no candidates found".
    over_envelope: bool = False

    @property
    def size(self):
        return len(self.members)

    @property
    def tier(self):
        """The licence tier *this* cluster's applications are on.

        Every member shares it, because tier is part of `MergeKey` — so a
        cluster always has one well-defined tier, which the account as a
        whole may not. Feasibility must be judged against this rather than
        against an account-wide tier: an account can mix plans (observed
        live: Developer, Advanced and Premium across one account's 17
        applications), and `facts.account_tier` ignores unknown tiers when
        deciding the account's, so a single Premium application made the
        whole account read as Premium. Classifying a cluster of Developer
        applications against Premium's limits would then claim a merge fits
        a tier none of them are on.
        """
        return self.merge_key.tier

    @property
    def apps_saved(self):
        return self.demand.apps_saved

    @property
    def names(self):
        return tuple(m.name for m in self.members)

    def pairwise(self):
        """Every pair's factor verdicts, so a cluster is never a black box."""
        rows = []
        for i, a in enumerate(self.members):
            for b in self.members[i + 1:]:
                rows.append((a.name, b.name, compat.compare(a, b)))
        return rows

    def reconciliations(self):
        """Distinct reconcilable factors anyone merging this cluster must handle.

        Deduplicated by factor rather than by pair: "TLS differs" is one piece
        of work for the cluster, not one per pair.
        """
        seen = {}
        for _a, _b, verdicts in self.pairwise():
            for verdict in compat.reconcilables(verdicts):
                seen.setdefault(verdict.factor, verdict)
        return tuple(seen[key] for key in sorted(seen))

    def unknowns(self):
        """Factors that could not be read anywhere in this cluster."""
        seen = {}
        for _a, _b, verdicts in self.pairwise():
            for verdict in compat.unknowns(verdicts):
                seen.setdefault(verdict.factor, verdict)
        return tuple(seen[key] for key in sorted(seen))


def merge_key(facts):
    """The bucket this application belongs to."""
    return MergeKey(
        region_primary=facts.region_primary,
        region_secondary=facts.region_secondary,
        dedicated_ip=facts.dedicated_ip,
        log_servers=facts.log_server_key,
        tier=facts.tier,
    )


def bucket(facts_list):
    """Group assessable applications by merge key.

    Unassessable applications are dropped here rather than filtered later, so
    there is no path by which one reaches a cluster. The caller reports them
    separately — see `report.build_report`.
    """
    buckets = {}
    for facts in facts_list:
        if not facts.is_assessable:
            continue
        buckets.setdefault(merge_key(facts), []).append(facts)
    # Stable member order so clustering is deterministic run to run.
    for members in buckets.values():
        members.sort(key=lambda f: f.name)
    return buckets


def _pair_scores(members):
    """Attractor score for every pair in a bucket."""
    scores = {}
    for i, a in enumerate(members):
        for b in members[i + 1:]:
            score = compat.attractor_score(compat.compare(a, b))
            scores[(a.name, b.name)] = score
            scores[(b.name, a.name)] = score
    return scores


def _affinity(candidate, cluster, scores):
    """How strongly one application is drawn to a partly-built cluster."""
    return sum(scores.get((candidate.name, member.name), 0) for member in cluster)


def grow_clusters(members, key, growth_tier=GROWTH_TIER):
    """Carve one bucket into feasible clusters, largest attraction first."""
    scores = _pair_scores(members)
    remaining = list(members)
    clusters = []

    while len(remaining) >= MIN_CLUSTER_SIZE:
        # Seed on the application with the most pull across the bucket, so a
        # cluster forms around a genuine hub rather than around whichever
        # name sorts first. Name is the tie-break, for determinism.
        seed = max(
            remaining,
            key=lambda f: (_affinity(f, [m for m in remaining if m is not f], scores), f.name),
        )
        cluster = [seed]
        pool = [m for m in remaining if m is not seed]

        while pool:
            pool.sort(key=lambda f: (-_affinity(f, cluster, scores), f.name))
            added = False
            for candidate in pool:
                # Defensive: the merge key should already guarantee this.
                if not all(compat.compatible(candidate, member) for member in cluster):
                    continue
                trial = cluster + [candidate]
                if evaluate(demand(trial), growth_tier).fits:
                    cluster.append(candidate)
                    pool.remove(candidate)
                    added = True
                    break
            if not added:
                break

        over_envelope = False
        if len(cluster) < MIN_CLUSTER_SIZE:
            # Nothing could join the seed without breaching the envelope.
            # Every member of this bucket is compatible with it by
            # construction, so the obstacle is size, not suitability — pair
            # the seed with its strongest partner anyway and let the report
            # name the limit that stops them. Without this the section for
            # "compatible but too large" is unreachable and the account
            # reads as having no candidates at all.
            partner = max(
                (m for m in remaining if m is not seed),
                key=lambda f: (_affinity(f, [seed], scores), f.name),
                default=None,
            )
            if partner is None:
                remaining = [m for m in remaining if m is not seed]
                continue
            cluster = [seed, partner]
            over_envelope = True

        cluster.sort(key=lambda f: f.name)
        cluster_demand = demand(cluster)
        total_score = sum(
            scores.get((a.name, b.name), 0)
            for i, a in enumerate(cluster) for b in cluster[i + 1:]
        )
        clusters.append(Cluster(
            members=tuple(cluster),
            demand=cluster_demand,
            feasibility=evaluate_all(cluster_demand),
            score=total_score,
            merge_key=key,
            over_envelope=over_envelope,
        ))
        remaining = [m for m in remaining if m not in cluster]

    return clusters


def build_clusters(facts_list, growth_tier=GROWTH_TIER):
    """Full clustering pass over an account's applications.

    Returns clusters ordered by how much they save, then by how much evidence
    supports them.
    """
    clusters = []
    for key, members in bucket(facts_list).items():
        clusters.extend(grow_clusters(members, key, growth_tier=growth_tier))

    clusters.sort(key=lambda c: (-c.apps_saved, -c.score, c.names))
    return clusters


def clustered_names(clusters):
    """Names of every application that landed in some cluster."""
    names = set()
    for cluster in clusters:
        names.update(cluster.names)
    return names
