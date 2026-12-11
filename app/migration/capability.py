"""What each appliance object type means for a move to WaaS.

The curated heart of the feature, and the part that ages. One entry per
appliance object `type`, each carrying a verdict, what to use on the WaaS side,
and **where the verdict came from**. Verdicts asserted from memory are how a
table like this rots, so `source` is not optional decoration — an entry without
provenance is a guess wearing a lab coat, and `tests/test_migration_capability.py`
fails the build if one appears.

Five verdicts. The distinctions that matter are the last three:

- `CARRIED` — WaaS does this, and Barracuda's own Appliance Config Import
  brings it across.
- `RESHAPED` — WaaS does this differently. Migration *work*, not loss. The
  appliance's security policies are global objects shared between services;
  WaaS policy is per-application with per-host scoping. Same outcome, different
  shape.
- `LEARNED` — adaptive profiling output. Not configuration at all: the
  appliance derived it by watching traffic, and WaaS derives its own the same
  way. **Nothing to migrate.** This verdict exists because these objects
  outnumber everything else by an order of magnitude — 13,598 of 17,079 in the
  first real export — and filing them under any other verdict makes a routine
  migration look impossible.
- `NO_EQUIVALENT` — a real gap the customer must hear about before committing.
- `NOT_APPLICABLE` — appliance and network management with no meaning in a
  cloud service. **Never reported as a loss.** Counting VLANs, SNMP and
  firmware update schedules as gaps is the fastest way to make the report
  untrustworthy: it would rate every appliance "complex" on the strength of
  things nobody is migrating.

The WaaS column was settled against the v4 OpenAPI spec, extracted per
`CLAUDE.md`. `confidence` records how firmly: `VERIFIED` means the tag group or
schema was read directly, `INFERRED` means reasoned from the product's
documented behaviour, `UNVERIFIED` means it needs checking against a live
account before anyone quotes it.
"""
from __future__ import annotations

from dataclasses import dataclass

CARRIED = 'carried'
RESHAPED = 'reshaped'
LEARNED = 'learned'
NO_EQUIVALENT = 'no_equivalent'
NOT_APPLICABLE = 'not_applicable'

VERIFIED = 'verified'
INFERRED = 'inferred'
UNVERIFIED = 'unverified'

#: Verdicts that represent work or risk, in the order the report ranks them.
BLOCKING_VERDICTS = (NO_EQUIVALENT,)
WORK_VERDICTS = (RESHAPED,)
ROUTINE_VERDICTS = (CARRIED,)
#: Verdicts that are never a finding: nothing to do, nothing to warn about.
QUIET_VERDICTS = (NOT_APPLICABLE, LEARNED)

VERDICT_LABELS = {
    CARRIED: 'Carried over',
    RESHAPED: 'Needs rework',
    LEARNED: 'Relearned by WaaS',
    NO_EQUIVALENT: 'No WaaS equivalent',
    NOT_APPLICABLE: 'Not applicable to a cloud service',
}

# Provenance shorthands.
_SPEC = 'v4 OpenAPI spec (tag group read directly)'
_SPEC_ABSENT = 'v4 OpenAPI spec: term absent from the whole document'
_APPLIANCE = 'Appliance-only concept; nothing to migrate'
_EXPORT = 'Observed in a real export, 12.3.0.011'


@dataclass(frozen=True)
class Capability:
    """One appliance object type's verdict."""
    appliance_type: str
    label: str
    verdict: str
    waas: str = ''
    note: str = ''
    source: str = ''
    confidence: str = VERIFIED
    native_import: bool = False

    @property
    def is_gap(self):
        return self.verdict == NO_EQUIVALENT

    @property
    def is_quiet(self):
        return self.verdict in QUIET_VERDICTS


def _c(appliance_type, label, verdict, **kw):
    return Capability(appliance_type=appliance_type, label=label,
                      verdict=verdict, **kw)


# --- the table -------------------------------------------------------------
#
# Ordered by theme rather than alphabetically, because reading it in groups is
# the only way to notice a missing entry.

_ENTRIES = (

    # --- Structure: what becomes a WaaS application ---
    _c('services', 'Services (VIP:port listeners)', RESHAPED,
       waas='Applications', native_import=True, source=_SPEC,
       note='An appliance service is an IP and port; a WaaS application is a set '
            'of hostnames. The HTTP and HTTPS services for one site collapse into '
            'one application, and a service fronting several hostnames may split '
            'into more than one. This is what the sizing section counts.'),
    _c('servers', 'Back-end servers', CARRIED,
       waas='App | Servers', native_import=True, source=_SPEC),
    _c('service-groups', 'Service groups', RESHAPED,
       waas='AppGroup | App Groups', source=_SPEC,
       note='Grouping survives, but WaaS app groups also scope attack types and '
            'custom patterns, which appliance service groups do not.'),
    _c('vsites', 'Vsites', NOT_APPLICABLE,
       source=_APPLIANCE,
       note='A network construct binding services to interfaces. WaaS has no '
            'interfaces to bind to.'),
    _c('website-profile', 'Website profile (allowed domains)', RESHAPED,
       waas='App | App Profiles', source=_SPEC,
       note='Carries the hostname list, which is where the WaaS application '
            'names come from. The profile-check behaviour itself maps to app '
            'profiles.'),

    # --- The gaps that decide the project ---
    _c('authentication', 'Authentication (LDAP / Kerberos / SAML / local)',
       NO_EQUIVALENT, source=_SPEC_ABSENT, confidence=VERIFIED,
       note='WaaS has no authentication or access-control surface at all — no '
            'tag group, and radius, saml, kerberos, oauth and access_control '
            'appear nowhere in either API spec. (A grep for "ldap" returns hits, '
            'but every one is ldap_injection, an attack type.) Any site relying '
            'on the appliance to log users in needs that moved to the '
            'application itself or to an identity proxy in front of WaaS. On a '
            'migration this is normally the largest single piece of work.'),
    _c('samlsp-service', 'SAML service provider', NO_EQUIVALENT,
       source=_SPEC_ABSENT,
       note='Part of the same gap as authentication: WaaS cannot act as a SAML '
            'service provider.'),
    _c('ssl-client-authentication', 'SSL client certificate authentication',
       NO_EQUIVALENT, source=_SPEC, confidence=UNVERIFIED,
       note='WaaS exposes client-certificate fields, but every one found is '
            'back-end facing — the certificate WaaS presents to the origin, '
            'beside validate_server_certificate and client_private_key. '
            'Authenticating end users by certificate appears unsupported. '
            'An "App | Trusted CA" tag exists and could not be read from the '
            'spec; verify against a live account before quoting this.'),
    _c('ftp-security', 'FTP service security', NO_EQUIVALENT,
       source=_SPEC, note='WaaS protects HTTP applications only. A non-HTTP '
                          'service has nowhere to go and needs a different answer entirely.'),
    _c('ocsp-stapling', 'OCSP stapling', NO_EQUIVALENT,
       source=_SPEC_ABSENT, note='"ocsp" does not appear in the v4 spec.'),
    _c('ssl-ocsp', 'OCSP certificate validation', NO_EQUIVALENT,
       source=_SPEC_ABSENT),
    _c('instant-ssl', 'Instant SSL', NO_EQUIVALENT,
       source=_SPEC_ABSENT,
       note='The appliance rewrites in-page links to HTTPS. Achievable in WaaS '
            'only by writing response body rewrites by hand.'),
    _c('supply-chain', 'Supply chain protection', NO_EQUIVALENT,
       source=_SPEC_ABSENT),
    _c('websocket-policies', 'WebSocket policies', NO_EQUIVALENT,
       source=_SPEC_ABSENT, confidence=VERIFIED,
       note='"websocket" matches only the Swagger page\'s own telemetry '
            'JavaScript, not the API document.'),

    # --- Security policy: present, but restructured ---
    _c('security-policies', 'Security policies', RESHAPED,
       waas='App | Basic Security + App Profiles', native_import=True,
       source=_SPEC,
       note='Appliance policies are global objects shared across services. WaaS '
            'policy is per-application, with per-host scoping through app '
            'profiles. One shared policy used by several services becomes '
            'several copies that can drift.'),
    _c('action-policies', 'Action policies (per attack type)', RESHAPED,
       waas='App | Violation Responses, AppGroup | Attack Types',
       native_import=True, source=_SPEC,
       note='Scoped per security policy on the appliance; per application and '
            'app group in WaaS.'),
    _c('internal-attack-patterns', 'Attack pattern definitions', CARRIED,
       waas='AppGroup | Internal Patterns', source=_SPEC,
       note='Lives at app-group scope in WaaS rather than globally.'),
    _c('pattern-mode', 'Attack pattern mode', RESHAPED,
       waas='AppGroup | Attackdef Settings', source=_SPEC),
    _c('custom-parameter-classes', 'Custom parameter classes', CARRIED,
       waas='AppGroup | Custom Parameter Classes', source=_SPEC),
    _c('protected-data-types', 'Protected data types', CARRIED,
       waas='AppGroup | Custom Identity Theft Type, App | Data Theft Protection',
       source=_SPEC),
    _c('exception-heuristics', 'Exception heuristics', RESHAPED,
       waas='App | App Profiles', source=_SPEC, confidence=UNVERIFIED),
    _c('exception-profiling', 'Exception profiling', RESHAPED,
       waas='App | App Profiles', source=_SPEC, confidence=UNVERIFIED),

    # --- Learned, not configured ---
    _c('parameter-profiles', 'Parameter profiles', LEARNED,
       waas='App | Parameter Protection', source=_EXPORT,
       note='Named adaptive_parameter_<hash> — derived by the appliance from '
            'observed traffic. WaaS builds its own by observing yours.'),
    _c('url-profiles', 'URL profiles', LEARNED,
       waas='App | Url Protection', source=_EXPORT,
       note='Named adaptive_url_<hash>. Same as parameter profiles: relearned, '
            'not migrated.'),
    _c('adaptive-profiling', 'Adaptive profiling settings', LEARNED,
       waas='App | App Profiles', source=_EXPORT,
       note='The learner\'s own settings. WaaS has its own equivalent; the '
            'learned output does not transfer.'),

    # --- Protections with direct equivalents ---
    _c('basic-security', 'Basic security / protection mode', CARRIED,
       waas='App | Basic Security', native_import=True, source=_SPEC),
    _c('request-limits', 'Request limits', CARRIED,
       waas='App | Request Limits', native_import=True, source=_SPEC),
    _c('url-protection', 'URL protection', CARRIED,
       waas='App | Url Protection', source=_SPEC),
    _c('url-normalization', 'URL normalization', CARRIED,
       waas='App | Url Normalization', source=_SPEC),
    _c('url-encryption', 'URL encryption', CARRIED,
       waas='App | Url Encryption', source=_SPEC),
    _c('parameter-protection', 'Parameter protection', CARRIED,
       waas='App | Parameter Protection', source=_SPEC),
    _c('cookie-security', 'Cookie security', CARRIED,
       waas='App | Cookie Security', source=_SPEC),
    _c('clickjacking', 'Clickjacking protection', CARRIED,
       waas='App | Clickjacking Protection', native_import=True, source=_SPEC),
    _c('cloaking', 'Response cloaking', CARRIED,
       waas='App | Response Cloaking', source=_SPEC),
    _c('ip-reputation', 'IP reputation', CARRIED,
       waas='App | IP Reputation', source=_SPEC),
    _c('ddos-policies', 'DDoS policies', CARRIED,
       waas='App | DDoS', source=_SPEC),
    _c('rate-control-pools', 'Rate control pools', CARRIED,
       waas='App | Rate Control Pools', source=_SPEC),
    _c('slow-client-attack', 'Slow client prevention', CARRIED,
       waas='App | Slow Client Prevention', source=_SPEC),
    _c('tarpit-profile', 'Tarpit profile', CARRIED,
       waas='App | Tarpit Profile', source=_SPEC),
    _c('comment-spam', 'Comment spam', CARRIED,
       waas='App | Comment Spam', source=_SPEC),
    _c('form-spam', 'Form spam', CARRIED,
       waas='App | Form Spam', source=_SPEC),
    _c('referer-spam', 'Referer spam', CARRIED,
       waas='App | Referer Spam', source=_SPEC),
    _c('sensitive-parameter-names', 'Sensitive parameters', CARRIED,
       waas='App | Sensitive Parameters', source=_SPEC),
    _c('whitelisted-bots', 'Allowed bots', CARRIED,
       waas='App | Blocked Bots, Web Scraping allowed_bots', source=_SPEC),
    _c('advanced-client-analysis', 'Advanced client analysis', CARRIED,
       waas='App | Client Evaluation', source=_SPEC),
    _c('rg-captcha-settings', 'CAPTCHA settings', RESHAPED,
       waas='App | Client Evaluation (enforce_captcha, num_captcha_tries)',
       source=_SPEC),
    _c('client-profile', 'Client profile', RESHAPED,
       waas='App | Client Evaluation', source=_SPEC, confidence=UNVERIFIED),
    _c('session-tracking', 'Session tracking', RESHAPED,
       waas='App | Suspicious IPs, Locked Out Client IPs/FPs', source=_SPEC),
    _c('session-identifiers', 'Session identifiers', RESHAPED,
       waas='App | Cookie Security', source=_SPEC, confidence=UNVERIFIED),
    _c('origin-protection', 'Origin protection', RESHAPED,
       waas='App | Trusted Hosts', source=_SPEC, confidence=UNVERIFIED),
    _c('protocol-security', 'HTTP protocol security', RESHAPED,
       waas='App | Request Limits, Url Normalization', source=_SPEC,
       confidence=INFERRED),
    _c('advanced-configuration', 'Advanced policy configuration', RESHAPED,
       waas='App | App Profiles', source=_SPEC, confidence=UNVERIFIED,
       note='A catch-all on the appliance; its settings land in different '
            'places in WaaS and need checking individually.'),

    # --- Content: JSON, XML, ACLs, rewrites ---
    _c('json-profiles', 'JSON profiles', CARRIED,
       waas='App | Json Security', source=_SPEC),
    _c('json-key-profiles', 'JSON key profiles', CARRIED,
       waas='App | Json Security (json_keys)', source=_SPEC),
    _c('json-security-policies', 'JSON security policies', CARRIED,
       waas='App | Json Security', source=_SPEC),
    _c('message-security', 'XML / SOAP message security', RESHAPED,
       waas='App | XML Protection, Account | SOAP Validations', source=_SPEC),
    _c('global-acls', 'Global ACLs', CARRIED,
       waas='App | Url Access and Redirects', native_import=True, source=_SPEC),
    _c('header-acls', 'Header ACLs', CARRIED,
       waas='App | Header Allow Deny', source=_SPEC),
    _c('url-policies', 'URL policies', RESHAPED,
       waas='App | Url Protection, Url Access and Redirects, Rate Control Pools',
       source=_SPEC,
       note='One appliance object carries rate limiting, CORS, credential '
            'protection and data-theft settings together; in WaaS these are '
            'separate sections.'),
    _c('http-request-rewrite-rules', 'Request rewrite rules', CARRIED,
       waas='App | Request Rewrite', native_import=True, source=_SPEC),
    _c('http-response-rewrite-rules', 'Response rewrite rules', CARRIED,
       waas='App | Response Rewrite', native_import=True, source=_SPEC),
    _c('custom-headers', 'Custom headers', RESHAPED,
       waas='App | Request Rewrite', source=_SPEC, confidence=INFERRED),
    _c('response-pages', 'Response pages', CARRIED,
       waas='App | Response Pages', native_import=True, source=_SPEC),
    _c('cookies-and-parameters', 'Global cookie and parameter settings', RESHAPED,
       waas='App | Cookie Security, Parameter Protection', source=_SPEC,
       confidence=INFERRED),

    # --- Delivery: TLS, load balancing, caching ---
    _c('certificates', 'Certificates', CARRIED,
       waas='App | SNI Certificate', native_import=True, source=_SPEC,
       note='The public certificate is in the export and transfers. Whether the '
            'private key does is a separate question — see the certificates '
            'section.'),
    _c('ssl-policy', 'SSL policy (ciphers, protocols)', RESHAPED,
       waas='App | Endpoints', source=_SPEC, confidence=INFERRED),
    _c('ssl-security', 'SSL security', RESHAPED,
       waas='App | Endpoints', source=_SPEC, confidence=INFERRED),
    _c('self-signed-management-certificate', 'Management interface certificate',
       NOT_APPLICABLE, source=_APPLIANCE),
    _c('load-balancing', 'Load balancing', CARRIED,
       waas='App | Load Balancing', native_import=True, source=_SPEC,
       note='WaaS offers Round Robin, Weighted Round Robin, Least Requests and '
            'Geo Load Balanced, with source-IP and cookie persistence. An '
            'algorithm outside that set needs a decision.'),
    _c('geo-pools', 'Geo pools', RESHAPED,
       waas='App | Load Balancing (Geo Load Balanced)', source=_SPEC,
       confidence=UNVERIFIED,
       note='"geo_pool" is absent from the spec, but a Geo Load Balanced '
            'algorithm exists. The grouping may not survive intact.'),
    _c('in-band-health-checks', 'In-band health checks', RESHAPED,
       waas='App | Servers, Backend Connectivity Test', source=_SPEC,
       confidence=UNVERIFIED),
    _c('out-of-band-health-checks', 'Out-of-band health checks', RESHAPED,
       waas='App | Servers, Backend Connectivity Test', source=_SPEC,
       confidence=UNVERIFIED),
    _c('application-layer-health-checks', 'Application-layer health checks',
       RESHAPED, waas='App | Backend Connectivity Test', source=_SPEC,
       confidence=UNVERIFIED),
    _c('connection-pooling', 'Back-end connection pooling', CARRIED,
       waas='Datapath Options (connection_pooling)', source=_SPEC),
    _c('caching', 'Caching', CARRIED,
       waas='App | Caching and Compression', source=_SPEC),
    _c('compression', 'Compression', CARRIED,
       waas='App | Caching and Compression', source=_SPEC),

    # --- Logging and reporting ---
    _c('syslog-servers', 'Syslog servers', CARRIED,
       waas='App | Log Servers', source=_SPEC),
    _c('syslog-settings', 'Syslog settings', RESHAPED,
       waas='App | Log Servers', source=_SPEC),
    _c('export-log-settings', 'Log export settings', RESHAPED,
       waas='App | Log Servers', source=_SPEC),
    _c('export-log-filters', 'Log export filters', RESHAPED,
       waas='App | Log Servers (wf/tr/event log format flags)', source=_SPEC),
    _c('logs-format', 'Log format', RESHAPED,
       waas='App | Log Servers (*_logs_format)', source=_SPEC),
    _c('ftp-access-logs', 'FTP access logs', NOT_APPLICABLE,
       source=_SPEC, note='No FTP service exists in WaaS to log.'),
    _c('reports', 'Scheduled reports', NOT_APPLICABLE,
       source=_APPLIANCE,
       note='WaaS and this portal each have their own reporting; appliance '
            'report definitions do not transfer.'),
    _c('gdpr-compliance', 'GDPR log masking', NO_EQUIVALENT,
       source=_SPEC_ABSENT, confidence=UNVERIFIED,
       note='No log-masking surface found in the v4 spec. Worth confirming '
            'against a live account if the customer relies on it.'),

    # --- Appliance and network management: never a loss ---
    _c('network-configuration', 'Network configuration', NOT_APPLICABLE, source=_APPLIANCE),
    _c('ng-firewall', 'NextGen Firewall integration', NOT_APPLICABLE, source=_APPLIANCE),
    _c('proxy-server', 'Outbound proxy server', NOT_APPLICABLE, source=_APPLIANCE),
    _c('snmp', 'SNMP', NOT_APPLICABLE, source=_APPLIANCE),
    _c('trap-receivers', 'SNMP trap receivers', NOT_APPLICABLE, source=_APPLIANCE),
    _c('system', 'System settings', NOT_APPLICABLE, source=_APPLIANCE),
    _c('advanced-settings', 'Advanced system settings', NOT_APPLICABLE, source=_APPLIANCE),
    _c('location', 'Appliance location', NOT_APPLICABLE, source=_APPLIANCE),
    _c('backup', 'Backup schedule', NOT_APPLICABLE, source=_APPLIANCE),
    _c('energize-updates', 'Energize Updates', NOT_APPLICABLE, source=_APPLIANCE,
       note='Definition updates are Barracuda\'s responsibility in WaaS.'),
    _c('administrator-roles', 'Administrator roles', NOT_APPLICABLE,
       waas='Account | Roles', source=_APPLIANCE,
       note='WaaS has its own account roles, but they govern the WaaS tenant, '
            'not this appliance. Nothing transfers.'),
    _c('account-lockout-settings', 'Admin account lockout', NOT_APPLICABLE, source=_APPLIANCE),
    _c('password-policy', 'Admin password policy', NOT_APPLICABLE, source=_APPLIANCE),
    _c('two-factor-auth', 'Admin two-factor authentication', NOT_APPLICABLE,
       source=_APPLIANCE,
       note='Protects the appliance UI, not the protected applications. Not to '
            'be confused with the authentication gap.'),
    _c('secure-administration', 'Secure administration', NOT_APPLICABLE, source=_APPLIANCE),
    _c('web-interface', 'Web interface settings', NOT_APPLICABLE, source=_APPLIANCE),
    _c('appearance', 'UI appearance', NOT_APPLICABLE, source=_APPLIANCE),
    _c('intercom', 'Support chat widget', NOT_APPLICABLE, source=_APPLIANCE),
    _c('email-notifications', 'Email notifications', NOT_APPLICABLE, source=_APPLIANCE),
    _c('slack-notifications', 'Slack notifications', NOT_APPLICABLE, source=_APPLIANCE),
    _c('encryption-key', 'Internal encryption key', NOT_APPLICABLE, source=_APPLIANCE),
    _c('azure-config', 'Azure deployment configuration', NOT_APPLICABLE, source=_APPLIANCE),
    _c('waas-account', 'Linked WaaS account', NOT_APPLICABLE, source=_APPLIANCE,
       note='The appliance\'s own link to WaaS, not configuration to migrate.'),
)

#: `type` → `Capability`.
CAPABILITIES = {c.appliance_type: c for c in _ENTRIES}


def lookup(appliance_type):
    """The verdict for one appliance type, or None if the table has no entry.

    Returning None rather than a default is deliberate: an unmapped type is a
    hole in *this table*, not a finding about the customer's appliance, and the
    report says so in those words.
    """
    return CAPABILITIES.get(str(appliance_type))


def unmapped_types(inventory_types):
    """Types present in an export that the table has no entry for."""
    return sorted(t['type'] for t in inventory_types
                  if t['type'] not in CAPABILITIES and t['type'] != '(untyped)')
