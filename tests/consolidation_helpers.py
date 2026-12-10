"""Builders for Consolidation Advisor tests.

Tests construct `AppFacts` through `make_facts` rather than through
`build_facts`, so a test about clustering is not also a test about API
response shapes. `test_consolidation_facts.py` covers the parsing path
separately, against raw API-shaped dicts.
"""
from app.consolidation.facts import AppFacts, LogServerRef, ServerRef
from app.consolidation.license import TIER_LEGACY, normalise_tier


def server(host, port=443, protocol='HTTPS'):
    return ServerRef(host=host, port=port, protocol=protocol)


def syslog(host, port=514, protocol='udp'):
    return LogServerRef(kind='syslog_ng', destination=f'{host}:{port}', protocol=protocol)


def make_facts(name, domains=None, servers=None, log_servers=None,
               tier=TIER_LEGACY, region='eastus2', region_secondary='',
               dedicated_ip=False, tls=None, security=None, stack=(),
               stack_observed_at=None, app_group='', certificates=(),
               traffic_rules_count=0, unassessed=(), degraded=()):
    """Build an AppFacts with sane, mutually-compatible defaults.

    Defaults are chosen so that two apps made with only a name and domains
    are compatible and mergeable — tests then introduce exactly the one
    difference they are about.
    """
    if domains is None:
        domains = (f'{name}.example.com',)
    if servers is None:
        servers = (server('origin.example.com'),)
    if tls is None:
        tls = (('enable_tls_1_2', True), ('enable_tls_1_3', True))
    if security is None:
        security = (('protection_mode', 'Active'),)

    return AppFacts(
        name=name,
        app_id=name,
        license_plan_raw=tier,
        tier=normalise_tier(tier) if isinstance(tier, str) else tier,
        app_group=app_group,
        domains=tuple(domains),
        region_primary=region,
        region_secondary=region_secondary,
        dedicated_ip=dedicated_ip,
        tls=tuple(tls) if tls else None,
        servers=tuple(servers),
        certificates=tuple(certificates),
        log_servers=tuple(log_servers or ()),
        traffic_rules_count=traffic_rules_count,
        security=tuple(security),
        stack=tuple(stack),
        stack_observed_at=stack_observed_at,
        unassessed_reasons=tuple(unassessed),
        degraded_reasons=tuple(degraded),
    )
