"""One application's API responses, normalised into a comparable fact sheet.

`AppFacts` is the only thing the rest of the package looks at. Everything is
hashable and order-independent so that two applications can be compared, and
a cluster counted, without re-deriving anything from raw API shapes.

**The load-bearing rule here is that a failed read is not a default.** Every
field that could silently fall back to an empty tuple is instead gated: if the
call that would have populated it failed, the application records an
unassessed reason and `clustering.py` excludes it from every cluster. An app
whose `log_servers` call 500s has *unknown* export targets, and merging on the
assumption that unknown means none is exactly the mistake that ships a
customer's logs to the wrong SIEM. `app/logpull/report.py` states the same
rule for measurements; this is its configuration equivalent.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone

from app.consolidation.license import (TIER_UNKNOWN, normalise_tier,
                                       plan_is_active, plan_name)

#: Sources whose failure makes an application unassessable. These three carry
#: hard blockers (`export` → region and dedicated IP, `log_servers` → export
#: targets, `security` → the four app-wide sections), so without them we
#: cannot say an app is compatible with anything.
BLOCKING_SOURCES = ('export', 'security', 'log_servers')

#: Sources whose failure degrades the report without blocking it.
#: Certificates are reconcilable under SNI, and traffic rules only inform
#: headroom, so a gap in either weakens ranking rather than correctness.
DEGRADING_SOURCES = ('certificates', 'traffic_rules')

#: Age past which a stored SiteProfile's tech-stack reading is presented as
#: historical rather than current. Stacks change on a deploy cadence, not an
#: hourly one, so this is generous; the point is that the report never
#: implies it looked at the origin today when it did not.
STACK_STALE_AFTER_DAYS = 90

#: The four app-wide security sections. These cannot be scoped per host by
#: `app_profiles`, so a difference in any of them must be reconciled to a
#: single value before a merge. Keys match `WaasClient.get_security_config()`.
APP_WIDE_SECURITY_KEYS = (
    'protection_mode',
    'request_limits',
    'clickjacking_protection',
    'data_theft_protection',
)

#: Frontend TLS fields read off `endpoints.https`. Names match
#: `app/validation_schemas.py:ENDPOINT_TLS_FIELDS`.
TLS_KEYS = (
    'enable_ssl_3',
    'enable_tls_1',
    'enable_tls_1_1',
    'enable_tls_1_2',
    'enable_tls_1_3',
    'enable_pfs',
    'cipher_suite_name',
)


@dataclass(frozen=True, order=True)
class ServerRef:
    """One origin server, identified by where traffic actually goes."""
    host: str
    port: int | None
    protocol: str

    def describe(self):
        port = f':{self.port}' if self.port is not None else ''
        return f'{self.protocol.lower()}://{self.host}{port}'


@dataclass(frozen=True, order=True)
class LogServerRef:
    """One SIEM/log export target, identified by destination.

    Two `SyslogExportServer` entries pointing at the same host and port are
    the same destination even if the operator named them differently, which
    is why the name is not part of the identity.
    """
    kind: str
    destination: str
    protocol: str = ''

    def describe(self):
        if self.protocol:
            return f'{self.destination} ({self.protocol})'
        return self.destination


def as_list(value):
    """Normalise the shapes a v4 list response can take.

    Mirrors `app/overview_dashboard.py:extract_app_list`, which handles the
    same inconsistency for the applications endpoint.
    """
    if isinstance(value, list):
        return value
    if isinstance(value, dict):
        for key in ('results', 'data', 'items'):
            inner = value.get(key)
            if isinstance(inner, list):
                return inner
    return []


def hostname_of(domain):
    """Reduce a configured domain to a bare lowercase hostname.

    Domains arrive sometimes bare and sometimes as URLs; comparing the two
    forms literally would split a cluster that should hold together.
    """
    if not isinstance(domain, str):
        return None
    text = domain.strip().lower()
    if not text:
        return None
    if '://' in text:
        text = text.split('://', 1)[1]
    text = text.split('/', 1)[0]
    text = text.split('@')[-1]
    # Strip a port, but not an IPv6 bracket group.
    if ':' in text and not text.startswith('['):
        text = text.split(':', 1)[0]
    return text or None


def parse_servers(export):
    """Extract origin servers from an application export."""
    servers = []
    for raw in as_list(export.get('servers')):
        if not isinstance(raw, dict):
            continue
        host = (raw.get('host') or raw.get('ip') or '').strip().lower()
        if not host:
            continue
        port = raw.get('port')
        servers.append(ServerRef(
            host=host,
            port=int(port) if isinstance(port, (int, str)) and str(port).isdigit() else None,
            protocol=(raw.get('protocol') or 'HTTP').strip().upper(),
        ))
    return tuple(sorted(set(servers)))


def parse_log_servers(raw_log_servers):
    """Extract export destinations from a `/log_servers/` response.

    Handles both schemas the endpoint can return. An Event Hub target has no
    host or port, so its identity is the service bus plus the hub name.
    """
    targets = []
    for raw in as_list(raw_log_servers):
        if not isinstance(raw, dict):
            continue
        kind = (raw.get('log_server_type') or '').strip().lower()

        if kind in ('azure_event_hub', 'ms_azure_oms'):
            bus = (raw.get('service_bus_name') or '').strip().lower()
            hub = (raw.get('event_hub_name') or '').strip().lower()
            if not (bus or hub):
                continue
            targets.append(LogServerRef(kind=kind, destination=f'{bus}/{hub}'))
            continue

        host = (raw.get('host') or '').strip().lower()
        if not host:
            continue
        port = raw.get('port')
        destination = f'{host}:{port}' if port else host
        targets.append(LogServerRef(
            kind=kind or 'syslog_ng',
            destination=destination,
            protocol=(raw.get('syslog_protocol') or '').strip().lower(),
        ))
    return tuple(sorted(set(targets)))


def parse_tls(export):
    """Read the frontend TLS posture off `endpoints.https`.

    Returns ``None`` when the export carries no https block at all, which is
    meaningfully different from "all TLS versions disabled".
    """
    endpoints = export.get('endpoints') or {}
    https = endpoints.get('https')
    if not isinstance(https, dict) or not https:
        return None
    return tuple(sorted(
        (key, https.get(key)) for key in TLS_KEYS if key in https
    ))


def parse_security(security_config):
    """Normalise the four app-wide security sections into a hashable form."""
    normalised = []
    for key in APP_WIDE_SECURITY_KEYS:
        value = (security_config or {}).get(key)
        if isinstance(value, dict):
            value = tuple(sorted(
                (k, v) for k, v in value.items() if not isinstance(v, (dict, list))
            ))
        normalised.append((key, value))
    return tuple(normalised)


def parse_certificates(raw_certificates):
    """Certificate names configured on the application.

    Identity only — the report never claims two certificates are the *same*
    certificate, just that the merged application would carry this many. SNI
    makes multiple certificates on one application normal, so this feeds the
    inventory rather than a blocker.
    """
    names = set()
    for raw in as_list(raw_certificates):
        if isinstance(raw, dict):
            name = (raw.get('name') or raw.get('common_name') or '').strip()
            if name:
                names.add(name)
        elif isinstance(raw, str) and raw.strip():
            names.add(raw.strip())
    return tuple(sorted(names))


def parse_stack(site_profile):
    """Tech-stack labels from a stored SiteProfile, with their age.

    Returns ``(labels, observed_at)``. The scan never probes an origin
    itself — see `docs/CONSOLIDATION_ADVISOR.md` §4 — so this is whatever the
    profiler last saw, and the timestamp travels with it so the report can
    say "last seen N days ago" rather than implying it is current.
    """
    if not site_profile:
        return (), None

    profile = site_profile.get('profile') or {}
    observed_at = site_profile.get('completed_at')

    labels = set()
    for detection in as_list(profile.get('tech')) or as_list(profile.get('technologies')):
        if isinstance(detection, dict):
            label = (detection.get('label') or detection.get('name') or '').strip()
            if label:
                labels.add(label)
        elif isinstance(detection, str) and detection.strip():
            labels.add(detection.strip())

    return tuple(sorted(labels)), observed_at


@dataclass(frozen=True)
class AppFacts:
    """Everything the advisor knows about one application."""
    name: str
    app_id: str = ''
    license_plan_raw: str = ''
    #: None when the plan says nothing about expiry (e.g. a v4-sourced scan).
    license_plan_active: bool | None = None
    tier: str = TIER_UNKNOWN
    app_group: str = ''

    domains: tuple = ()
    region_primary: str = ''
    region_secondary: str = ''
    dedicated_ip: bool = False

    tls: tuple | None = None
    servers: tuple = ()
    certificates: tuple = ()
    log_servers: tuple = ()
    traffic_rules_count: int = 0
    security: tuple = ()

    stack: tuple = ()
    stack_observed_at: datetime | None = None

    unassessed_reasons: tuple = ()
    degraded_reasons: tuple = ()

    @property
    def is_assessable(self):
        """Whether this app may take part in a cluster at all.

        False whenever a blocking source failed. `clustering.py` must consult
        this before anything else — an unassessable app is reported in its own
        section, never merged into a candidate.
        """
        return not self.unassessed_reasons

    @property
    def server_group_key(self):
        """Identity of this app's back end, for counting distinct back ends.

        Two applications with the same key share a back end and need no
        routing rule to separate them — which is what makes them mergeable on
        Legacy. See `license.Demand.rules_needed`.
        """
        return self.servers

    @property
    def log_server_key(self):
        """Hashable identity of the export destinations, for the merge key."""
        return frozenset(self.log_servers)

    @property
    def stack_age_days(self):
        """Age of the tech-stack reading in whole days, or ``None``."""
        if not self.stack_observed_at:
            return None
        observed = self.stack_observed_at
        if observed.tzinfo is None:
            observed = observed.replace(tzinfo=timezone.utc)
        return max((datetime.now(timezone.utc) - observed).days, 0)

    @property
    def stack_is_stale(self):
        age = self.stack_age_days
        return age is not None and age > STACK_STALE_AFTER_DAYS

    @property
    def has_stack(self):
        return bool(self.stack)


def build_facts(summary, export=None, security=None, certificates=None,
                log_servers=None, traffic_rules=None, site_profile=None,
                errors=None):
    """Normalise one application's API responses into `AppFacts`.

    ``summary`` is the application's entry from `list_applications_v2()` (or
    the v4 list, which carries no ``license_plan``). ``errors`` maps a source
    name to the message explaining why that call failed; any key in
    `BLOCKING_SOURCES` makes the result unassessable.

    Everything else is tolerant of partial data, because a report that
    collapses on one odd application is useless on exactly the accounts worth
    reviewing.
    """
    summary = summary or {}
    errors = errors or {}

    name = (summary.get('name') or '').strip()
    app_id = str(summary.get('id') or summary.get('name') or '').strip()

    unassessed = tuple(
        f'{source}: {errors[source]}'
        for source in BLOCKING_SOURCES if source in errors
    )
    degraded = tuple(
        f'{source}: {errors[source]}'
        for source in DEGRADING_SOURCES if source in errors
    )

    export = export if isinstance(export, dict) else {}
    endpoints = export.get('endpoints') if isinstance(export.get('endpoints'), dict) else {}
    deployment = endpoints.get('deployment') if isinstance(endpoints.get('deployment'), dict) else {}

    domains = tuple(sorted({
        host for host in (hostname_of(d) for d in as_list(endpoints.get('domains'))) if host
    }))

    # `license_plan` is an object on the v2 API, not a string. Go through
    # plan_name() rather than touching it directly — calling .strip() on it
    # here is what crashed a live scan on 2026-12-10.
    raw_plan = summary.get('license_plan')
    license_plan_raw = plan_name(raw_plan)
    stack, stack_observed_at = parse_stack(site_profile)

    return AppFacts(
        name=name,
        app_id=app_id,
        license_plan_raw=license_plan_raw,
        license_plan_active=plan_is_active(raw_plan),
        tier=normalise_tier(raw_plan),
        app_group=str(summary.get('app_group') or '').strip(),
        domains=domains,
        region_primary=str(deployment.get('primary') or '').strip().lower(),
        region_secondary=str(deployment.get('secondary') or '').strip().lower(),
        dedicated_ip=bool(deployment.get('is_dedicated_ip')),
        tls=parse_tls(export),
        # Prefer the export's servers; the v2 summary carries a server list
        # too, but without ports on some plans.
        servers=parse_servers(export) or parse_servers(summary),
        certificates=parse_certificates(certificates),
        log_servers=parse_log_servers(log_servers),
        traffic_rules_count=len(as_list(traffic_rules)),
        security=parse_security(security),
        stack=stack,
        stack_observed_at=stack_observed_at,
        unassessed_reasons=unassessed,
        degraded_reasons=degraded,
    )


def account_tier(facts_list):
    """The tier an account is on, or `TIER_UNKNOWN`.

    Applications on one account normally share a plan. If they do not, the
    report cannot speak about "the account's tier" at all, so this returns
    unknown rather than picking a winner — a mixed account is a finding in
    its own right and `report.py` surfaces it.
    """
    tiers = {f.tier for f in facts_list if f.tier != TIER_UNKNOWN}
    if len(tiers) == 1:
        return tiers.pop()
    return TIER_UNKNOWN
