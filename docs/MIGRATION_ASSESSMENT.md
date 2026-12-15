# Migration Assessment — appliance config → WaaS readiness report

An SA asked "how hard will this migration be?" has no instrument today. This
feature takes a Barracuda WAF appliance's exported configuration and answers the
four questions that decide the project: how many WaaS applications it becomes,
what the caveats are, what the TLS situation is, and what the appliance is doing
that WaaS has no equivalent for.

**It is not an importer.** WaaS already ships `Resources → Appliance Config
Import`, which takes the same JSON export and creates the applications. That
path is supported and this feature does not compete with it. What is missing is
everything *before* you commit: sizing, caveats, certificate readiness, and a
named list of what the native importer will leave behind. This is a scoping
instrument for the conversation that happens before a WaaS account exists.

Read-only at every phase. No WaaS writes, no application creation, no
certificate upload. See the development plan for the full design.

---

## 0. Status

| Phase | Scope | State |
|-------|-------|-------|
| 1 | Upload, parser, scrubber, object inventory report | **done** |
| 0 | Format study against real exports (§1, §1a, §1b) | **done** — five exports, 10.0.1 → 12.3.0 |
| 2 | Capability table, sizing, TLS section, headline (§2–§4) | **done** |
| 3 | Origin reachability (§5), tier fit (§6), live check (§7), customer view (§8) | **done** |

Decisions taken with the user for phase 2: the capability table covers **all
107 types** with per-entry provenance rather than a subset; sizing reports a
**range** rather than a single figure; the headline is **counted blockers /
decisions / routine** rather than a difficulty adjective; and the report is
written for an **internal SA**, so backend IPs and service names are shown in
full and gap language is direct. A customer-shareable view stays phase 3.

Phase 1 was built before phase 0 deliberately, inverting the plan's order. The
format study needs a real export in hand, and the natural way to hand one over
is the feature itself — so phase 1 is written to *describe* an unfamiliar file
rather than validate a guessed schema. Upload an export at `/migration/` and
its report is the raw material §1 gets written from. `GET
/migration/<id>/inventory.json` returns the same inventory as data.

What phase 1 does **not** do is judge anything: no application count, no
caveats, no effort rating. Those need the capability table, and the capability
table needs §1.

---

## 1. What the export actually contains

Written against a real export: a **16.4 MB Complete Configuration from a test
unit on firmware 12.3.0.011**, filename
`BAR-WAF_894080_12.3.0.011_2026-12-11_08-22-52_-C-Full_Export.json`. One file
is one data point — treat anything below marked *(single sample)* as provisional
until a second export confirms it.

### 1.1 Envelope — confirmed

```json
{"Metadata": {...}, "config": [{"type": ..., "operation": ..., "payload": {...}}, ...]}
```

17,079 entries, all well-formed: no untyped and no unreadable entries. The
documented shape holds. `Metadata` sits beside `config` and is where the
appliance records its own provenance — the parser reads the firmware version
from there, having found nothing version-like at the top level:

```json
{"Firmware Version": "12.3.0.011", "Hostname": "...", "Serial Number": "894080",
 "System IP Address": "...", "Generation Time": "2026-12-11_08-22-52",
 "Number of Objects": 17079}
```

Note the spelling: **title case with a space**. The key normaliser folded
dashes but not spaces, so `"Firmware Version"` never matched `firmware_version`
and every appliance was reported as version-unknown. Fixed, and pinned by a
test over all four spellings.

Operations are **not** all `CREATE`:

| Operation | Count |
|---|---|
| `CREATE` | 14,004 |
| `EDIT` | 3,075 |

`EDIT` is worth more than it looks. An export records factory-default objects
as `CREATE` and operator-modified ones as `EDIT`, which makes `EDIT` a direct
signal for *"a human changed this"* — exactly the evidence-weighting §2 needs,
without having to diff against a base config.

### 1.2 `type` is a path, not a type

The single most consequential finding. Entries carry values like:

```
action-policies/DOCTYPE-element
internal-attack-patterns/log4j-rce-vulnerability
```

The segment after the `/` names the **object**, not a kind of object. Read
naively, this export holds 441 types; split on `/`, it holds **107**, and
`action-policies` alone accounts for 242 of the phantom ones. Since §2's
capability table is keyed on these strings, getting it wrong would have meant
242 table entries for a single concept. `split_type_path` in `parse.py` handles
this; `tests/test_migration_parse.py::TestTypePathSplit` pins it.

### 1.3 Most of the file is machine-learned, not configured

| | Objects |
|---|---|
| `parameter-profiles` | 11,666 |
| `url-profiles` | 1,932 |
| Everything else | ~3,500 |

Those two types are named `adaptive_parameter_<hash>` and
`adaptive_url_<hash>` — output of the appliance's adaptive profiling, learned
by watching traffic rather than configured by anyone.

**This reframes the whole feature.** "17,079 objects to migrate" describes a
terrifying project; the number that represents decisions a human made is an
order of magnitude smaller, and WaaS rebuilds learned profiles by observing
traffic rather than importing them. The parser counts `adaptive` and
`configured` separately per type, and the report leads with the split.

### 1.4 The shape of this unit *(single sample)*

| Type | Count | What it anchors |
|---|---|---|
| `services` | 5 | VIP:port listeners — the sizing input |
| `servers` | 6 | back-end origins |
| `security-policies` | 11 | named policies, shared across services |
| `certificates` | 5 | with the public cert inline |
| `vsites` | 1 | `default` |
| `service-groups` | 2 | |

Counts cluster tellingly: types appearing **5×** are per-service
(`authentication`, `basic-security`, `caching`, `url-policies`,
`website-profile`, `ssl-client-authentication`…), **11×** are per-security-policy
(`client-profile`, `cloaking`, `cookie-security`, `request-limits`,
`url-protection`…), and **6×** are per-server (`in-band-health-checks`,
`connection-pooling`, `ssl-policy`).

**Every config entry carries a `parent`**, and it states the relationship that
cardinality only hints at. The entry keys observed are
`['operation', 'parent', 'payload', 'type']`. This was an open question through
phase 1, and the answer was in the file all along: the parser recorded that the
key existed but discarded its value, so the export had to be read twice before
anything could use it.

It matters because a `website-profile` payload has **no `name` of its own** —
`parent` is the only thing tying the hostnames it holds to a service. Without
it the report can list every hostname on the appliance but cannot say which
application each belongs to. The same is true of `servers`: `parent` is what
puts a back-end address behind the service it serves, which is what turns the
reachability table in §5 from a flat list of addresses into a per-application
answer.

Barracuda writes it as a REST path (`/services/WEB-P-01-443`), but that is one
export's worth of evidence, so `sizing.parent_target()` matches on the **last
path segment** only: a bare name, a leading or trailing slash, a longer path
and a different case all resolve the same way. A parent naming something absent
from the export leaves the object unattributed rather than guessed at — a
hostname filed under the wrong application is worse than one filed under none.
File order (`position`) is retained as the fallback, and `positional_attribution`
in the sizing result marks a report that had to rely on it.

A `services` payload carries no hostname — it is `ip-address` + `port` +
`certificate` + `group` + `vsite`:

```json
{"name": "WEB-P-02-443-Sandbox", "ip-address": "172.30.1.8", "port": "443",
 "type": "HTTPS", "certificate": "sb_enxt_ex20270102", "group": "Sandbox",
 "vsite": "default", "status": "On"}
```

**Hostnames live in `website-profile.allowed-domains`** (and again in
`url-policies.host` and `url-profiles.referrers-for-the-url-profile`):

```json
{"allowed-domains": ["centene.sb.evolvenxt.com",
                     "centeneazure.sb.evolvenxt.com", "*sb.evolvenxt.com"]}
```

That is the join the sizing model in §3 needs: service → website-profile →
hostnames → WaaS application.

### 1.5 Certificates — the public half is fully present

`certificates.signed_certificate` is **base64-wrapped PEM** and decodes
cleanly, so CN, SANs and expiry are all derivable without contacting anything.
`allow_private_key_export` is a `"Yes"`/`"No"` string on the same object, which
answers the §4 question directly rather than by inference.

### 1.6 Secrets

Eight values arrived in Barracuda's `{"encrypted": "true", "value": "c:…"}`
wrapper. Genuine secret-bearing field names in this export are few:
`password`, `secret-key`, `policy-sas-key`, `cloud-syslog-token`, and `key`
(30 occurrences, certificate material).

The first scrubber redacted **111 values, of which roughly a hundred were
ordinary settings** — `credential-spraying-blocking-threshold`,
`csrf-token-validity`, `password-expired-url`, `cors-allow-credentials`,
`number-of-passwords-to-lookup` — because it matched `pass`, `token` and
`credential` as substrings. Worst of all it ate `allow_private_key_export`,
the one field §4 turns on. It now matches whole names and suffixes, never
redacts booleans or numbers, and carries a short allowlist of settings observed
being wrongly caught. `tests/test_migration_scrub.py` pins every one of those
names in both directions.

This is the designed failure mode working: because redaction keeps the field
*name*, the over-redaction was visible in the first report rather than silent.

---

## 1a. What three 10.x exports changed

The first three months of this feature were built against **one** export, from
firmware 12.3.0.011. Three more arrived from 10.0.1.011, 10.1.0.007 and
10.1.1.015 — a six-year span backwards — and between them carried **18 types
the capability table had never seen**.

The envelope itself held perfectly: same `{Metadata, config}`, same entry keys
including `parent`, zero untyped and zero unreadable entries across all four.
The `type`-is-a-path rule held. The format is stable.

What did not hold was every assumption about *where things live*. Each of these
made the report state something false rather than merely incomplete, which is
the distinction that matters:

**`ip-address` is `bwaf::SYSTEM_IP`.** Not an address — a macro the appliance
resolves at runtime, and the value of `ip-address` on every 10.x service seen.
Read literally it gave every service on an appliance the same "VIP", so
`_merge_key` collapsed four distinct services into one application. The export
does record the real value, in `Metadata.System IP Address`, so the macro
resolves; where it cannot, services no longer merge at all, because
over-merging understates the application count a customer is billed on.

**Hostnames are in `content-rules.host-match`.** `website-profile.allowed-domains`
is `[]` on every 10.x export seen. Reading only that one, the report said these
appliances served *no hostnames* — and licensing then cheerfully concluded that
every application fit every tier, because zero domains breaches no limit.
`content-rules` is the structure the original development plan predicted and
12.3 happened not to use.

**Back ends can be `content-rule-servers`.** One export has these and no
`servers` type at all, so origin reachability — the most consequential finding
in the report — printed "No back-end servers found in this export" for an
appliance that has one. They also carry an `identifier` field saying whether
the operator configured a name or an address; one points at an AWS NLB by
hostname.

**Server certificates are not in `certificates` on 10.x.** That type holds the
**trusted CA store** — one export has 25 of them — while server certificates
live under `signed-certificate` and `self-signed-certificate`, described as
fields rather than stored as PEM. The report said "25 certificates, 0 bound to
a service", which is alarming and wrong in both halves. `category` is the
discriminator and 12.3 carries it too (`signed` there).

**The same field is spelled two ways.** 12.3 writes
`allow_private_key_export`; 10.x writes `allow-private-key-export`. A literal
lookup does not fail on the other spelling — it reads `None` and carries on, so
the single most consequential field in the TLS section silently became "not
recorded" on every pre-12 export. All payload access now goes through
`app/migration/fields.py`; **a literal `payload.get()` on an appliance payload
is a latent firmware bug.**

These exports also produced the first live example of a certificate with
`allow-private-key-export: No` — the headline TLS risk this feature was built
around, never actually seen until now.

---

## 1b. What a 12.0 export changed: presence is not enablement

A fifth export arrived from firmware 12.0.0.006 — 80 services, 22,851 objects —
and exposed a flaw that had been in every report since the first one, hidden
until an appliance big enough to make it obvious showed up.

The report's nine "blockers" were counted **by object**. The appliance writes
one `ftp-security`, one `authentication`, one `ocsp-stapling` and one
`ssl-client-authentication` object **per service, whether or not the feature is
used**. So the report said:

> Authentication (LDAP / Kerberos / SAML / local) — 80 objects — no WaaS
> equivalent. *On a migration this is normally the largest single piece of
> work.*

while the export said `status: "Off"` on all 80, `authentication-service:
"internal"` on all 80. Same for FTP security (`attack-prevention-status: "No"`
×80) and client certificate authentication (`client-authentication: "Disable"`
×80). The headline led with *"OCSP stapling is configured on 98 objects"* when
the sampled value was `"No"`.

**`operation: EDIT` does not rescue this.** All 98 OCSP objects are `EDIT` and
all read `No` — §1's "a human changed this" signal is about the object, not the
setting.

### The gate

Each such type carries its own on/off field, and they do not agree on
vocabulary: `Yes`/`No` for FTP attack prevention, `On`/`Off` for Instant SSL,
`Enable`/`Disable` for client authentication. `Capability.gate` names the field
per type; `capability.gate_is_on()` owns the vocabulary.

Two deliberate asymmetries, both in the same direction:

- A gate value in neither vocabulary counts as **on**.
- A payload that does not mention the gate at all counts as **on**.

A gap reported on a service that turns out not to use the feature costs a
conversation. A gap suppressed because the appliance spelled its flag a way
this table has not seen costs the customer a surprise after signing.

### Where the count comes from

`parse.py` tallies the distinct values of every string field, capped at
`MAX_FIELD_VALUES` (past the cap the tally is dropped entirely, not truncated —
a partial tally reads like a complete one). So an inventory parsed today
answers "how many objects set this to No" directly.

Inventories saved before that existed cannot be re-parsed: **the uploaded file
is never stored**. For those, enablement falls back to the retained structural
payloads, which covers the types in `STRUCTURAL_TYPES` and no others. Where
neither is available the finding keeps its object count and `build_limitations`
says so in those words, naming the affected findings — the one outcome worse
than an object count is an object count that looks like a corrected one.

A type gated off on every object does not vanish: it moves to `not_enabled` and
renders under "Present but switched off", with the field that was read and the
evidence it came from. "We looked and it is off" and "we did not look" are
different answers, and silence reads as the second.

**Do not set a `gate` on a type whose every object is something somebody
created** — a security policy, a rewrite rule, a certificate. There the object
count *is* the answer.

### The replay

`scripts/migration_replay.py` re-runs every stored assessment through the
current table (`--commit` to persist; the per-assessment route is
`POST /migration/<id>/rebuild`). Across the six assessments on file it removed
**12 blockers and 5 decisions** that were features nobody had switched on. It
also sharpened a true positive the object count had buried: on the Finxera
export, authentication is enabled on **1** of 4 services, not 4.

---

## 2. The WaaS side of the capability table

The capability table maps each appliance object type to a verdict: `CARRIED`
(WaaS does this, the native importer brings it), `RESHAPED` (WaaS does this
differently — migration work, not loss), `NO_EQUIVALENT` (a real gap), or
`NOT_APPLICABLE` (meaningless in a cloud service, and must never be reported as
a loss — counting VLANs and HA pairs as gaps would score every appliance
"complex" and make the report worthless).

The left-hand column needs §1. The right-hand column does not, so it was
settled first, against the v4 OpenAPI spec extracted per `CLAUDE.md`:

```bash
curl -s "https://api.waas.barracudanetworks.com/v4/swagger/?format=openapi" -o v4sw.html
grep -o '"tags": \["[^"]*"\]' v4sw.html | sed 's/"tags": \["//;s/"\]//' | sort -u
```

### 2.0 Shape of the table as built

`app/migration/capability.py`, 107 entries, every one carrying a `source`
(a test fails the build if one does not):

| Verdict | Entries | Reported as |
|---|---|---|
| `CARRIED` | 38 | Routine carry-over |
| `RESHAPED` | 29 | Decisions needed |
| `NOT_APPLICABLE` | 27 | *nothing* |
| `NO_EQUIVALENT` | 10 | Blockers |
| `LEARNED` | 3 | *nothing* |

`LEARNED` is a fifth verdict the original plan did not have. It exists because
of §1.3: adaptive profiling output is neither carried, reshaped, nor lost, and
filing 13,598 objects under any of those three makes a routine migration look
impossible.

The ten blockers: `authentication`, `samlsp-service`,
`ssl-client-authentication`, `ftp-security`, `ocsp-stapling`, `ssl-ocsp`,
`instant-ssl`, `supply-chain`, `websocket-policies`, `gdpr-compliance`.

Two of those were settled late and are worth recording. **`websocket`** appears
four times in the Swagger page and none of them are in the API document — they
are in the page's own New Relic telemetry JavaScript (`WS:"WebSocket"`). And
**`connection_pooling`** turned out to be real, in the datapath options schema,
so back-end connection pooling moved from a provisional gap to `CARRIED`.

### 2.1 Corrections to the provisional gap list

Three features assumed to be gaps are not. Recording the corrections because
each was a plausible guess, and plausible guesses are how a table like this
rots:

| Assumed | Actually | Evidence |
|---|---|---|
| Caching/compression profiles have no equivalent | **CARRIED** | `App \| Caching and Compression`; `CachingCompressionSchema` carries `file_extensions`, `caching_max_size`/`min_size`, `expiry_age`, header-ignore flags |
| LB algorithms and health checks have no equivalent | **CARRIED**, with a mapping caveat | `App \| Load Balancing`; `LoadBalancing.algorithm` enum is `Round Robin`, `Weighted Round Robin`, `Least Requests`, `Geo Load Balanced`, plus failover and cookie/source-IP persistence |
| Custom attack definitions and patterns have no equivalent | **RESHAPED** | `AppGroup \| Attack Types`, `Internal Patterns`, `Custom Parameter Classes`, `Input Types`, `Custom Identity Theft Type` — present, but scoped to the **app group**, not the application |

Load balancing is the model for how this table should behave: do not emit
"WaaS supports load balancing" or "WaaS doesn't". Map the appliance's configured
algorithm against that four-value enum and emit a finding **only** for a service
whose algorithm has no counterpart. Evidence-weighted, per object, with the
service named.

### 2.1a Corrected: client certificate authentication is not a blocker

`App | Trusted CA` was flagged in the first pass as "exists and could not be
read from the spec; verify before quoting this", and `ssl-client-authentication`
was marked `NO_EQUIVALENT / UNVERIFIED` around it. It has now been read:

```
/applications/{appName}/trusted-ca/
  { "ca_certificates": [CACertificate], "enabled": bool }
```

A per-application CA list with an enable flag. In a reverse proxy that exists
for one purpose — validating client certificates. So the trust anchors **do**
carry, and the entry is now `RESHAPED / VERIFIED`. What does not carry is the
appliance's enforcement detail (which URLs demand a certificate) and
revocation: no CRL or OCSP endpoint appears anywhere in the v4 spec, so
`client-certificate-crls` stays `NO_EQUIVALENT` and a revoked client
certificate would still be accepted.

That single correction removes a blocker from every export using client
certificates — three of the four on file. It is also the clearest argument for
the table's design: `lookup()` returning `None` for an unmapped type, and
`UNVERIFIED` being visible rather than hidden, is what made this findable
instead of quietly wrong forever.

Two more provisional gaps from the development plan fell the same way. Custom
attack definitions are **not** a gap —
`/app_groups/{name}/attack_types/groups/{group}/patterns/{pattern}/` takes the
regex, scoped to an app group rather than globally. Nor are trusted hosts
(`/applications/{appName}/trusted_hosts/hosts/`) or URL ACLs
(`App | Url Access and Redirects`).

### 2.2 The confirmed gap: end-user authentication

WaaS v4 has **no authentication or access-control surface**. There is no tag for
it, and `radius`, `saml`, `kerberos`, `oauth` and `access_control` do not appear
anywhere in either spec.

> **A grep for `ldap` returns 7 hits in v4 and will mislead you.** Every one of
> them is `ldap_injection` — an attack type within security policy, alongside
> `remote_file_inclusion` and `python_php_attacks`. It is protection *against*
> LDAP injection, not authentication *via* LDAP.

Likewise `client_certificate` (3 hits) is about the **back-end** connection —
it sits beside `validate_server_certificate`, `ca_certificate`,
`client_private_key` and `key_passphrase`, i.e. the certificate WaaS presents to
the origin. It is not client-certificate authentication of end users.

So an appliance using LDAP/RADIUS/SAML/Kerberos access control, or client-
certificate authentication of users, is doing something WaaS cannot do. For
affected services this is the single largest migration finding, and it needs to
surface in the headline rather than in a table a reader might scroll past.

`App | Trusted CA` exists and has not yet been examined; it may cover part of
the client-certificate story. **Unverified — do not write a verdict for client
certificate authentication until it has been read.**

### 2.3 The WaaS v4 surface, for reference

The tag groups the capability table's right-hand column draws on:

**Per application** — App Profiles, Applications, Backend Connectivity Test,
Basic Security, Blocked Bots, CDN, Caching and Compression, Clickjacking
Protection, Client Evaluation, Comment Spam, Cookie Security, DDoS, Data Theft
Protection, Endpoints, Form Spam, Header Allow Deny, IP Reputation, JWT
Validation, Json Security, LLM Security, Load Balancing, Locked Out Client
IPs/FPs, Log Servers, Logs, Parameter Protection, Rate Control Pools, Referer
Spam, Request Limits, Request Rewrite, Response Body Rewrite, Response Cloaking,
Response Pages, Response Rewrite, SNI Certificate, Sensitive Parameters,
Servers, Slow Client Prevention, Snapshot, Suspicious IPs, Tarpit Profile,
Traffic Rules, Troubleshooting Tools, Trusted CA, Trusted Hosts, Url Access and
Redirects, Url Encryption, Url Normalization, Url Protection, Url Translation,
Violation Responses, Web Scraping, XML Protection.

**Per app group** — App Groups, Attack Types, Attackdef Settings, Custom
Identity Theft Type, Custom Parameter Classes, Datapath Options, Import and
Export, Input Types, Internal Patterns, Snapshots, XML Validation.

**Per account** — API Keys, Account Settings, Audit Logs, Containers, Datapath
Options, FUP Usage, Roles, SOAP Validations, Session Recording, Users, WSI
Profile, XML Validation. Plus DNS Zones.

Note `/app_groups/{app_group_name}/import/` and `/export/` — an app-group-level
config transfer, distinct from the appliance import in the WaaS UI. Not yet
examined; may be relevant to phase 3.

---

## 3. Sizing — why the answer is a range

The app count is the number the customer gets quoted on, so a single confident
figure would be a lie. The report gives a floor and a ceiling with the reason
for each grouping decision.

The mapping is not one-service-to-one-application:

- An appliance **Service** is a VIP:port listener. The HTTP service and the
  HTTPS service for one hostname are two services and **one** WaaS application.
- A Service can carry multiple **content/rule groups**, each host- or URL-matched
  with its own server pool. Those are separate applications unless they share a
  backend.
- A WaaS application is, in practice, a set of hostnames sharing a backend pool
  and an app-wide policy.

This is the Consolidation Advisor's clustering run in reverse: that feature asks
"which of these applications could be one?", this asks "how few applications can
express this appliance?". The four app-wide sections in
`app/consolidation/facts.py:APP_WIDE_SECURITY_KEYS` are the same ones that block
grouping here, and that constant is directly reusable.

---

## 4. TLS — the private key is the headline

Barracuda omits private keys from the export unless *Allow Private Key Export*
was set to Yes on the appliance. The common case is therefore an export that
looks complete and carries no usable key material at all. Finding that out on
migration day is the most expensive surprise this feature exists to prevent, so
it belongs above the fold rather than in the certificate table.

Per hostname the report resolves to one of: key present (upload PEM/PFX), key
absent (re-export with private keys enabled, or reissue), self-signed (replace),
or no certificate (candidate for a WaaS-managed certificate).

---

## 4a. What the first real assessment corrected

Running the finished report against the export it was designed from found
three defects in the report, not the appliance. All three had the same shape:
a number that looked precise and overstated the work.

**Barracuda's wildcard is a dropped dot, not a suffix.** `covers()` read
`*sb.example.com` as "anything ending `sb.example.com`", so it matched
`foosb.example.com` and *failed* to match the `*.sb.example.com` certificate
sitting in the same file. The export settles it: `*sb.evolvenxt.com` appears in
one `allowed-domains` list beside `centene.sb.evolvenxt.com` and
`centeneazure.sb.evolvenxt.com`, with `*.sb.evolvenxt.com` bound to that very
service. `normalise_configured_name()` now inserts the dot. The strict reading
is also the safe one — a real X.509 `*sb.example.com` has a wildcard that is
not the whole leftmost label, which RFC 6125 does not match, so the suffix
reading claimed coverage no client would honour.

A configured name may itself be a wildcard, because `allowed-domains` holds
patterns. Only an identical wildcard covers a wildcard: `*.example.com` does
not cover `*.sb.example.com`.

**`allowed-domains` holds IP addresses as well as names.** Three of them here,
one of them public. They were being counted as hostnames needing a certificate,
which is both wrong and unactionable. `is_address_literal()` splits them into
their own finding — a WaaS application is addressed by hostname, so an address
in that list is a question about what reaches the site today, not a certificate
to buy.

**Certificates not bound to a service are not migration work.** Three of five
here are unbound, including the one expired certificate. Reporting "5
certificates" more than doubled the apparent job. The count stays, but
`in_use_count` and `unused` sit beside it, and expiry notes now say which
expiring certificates are actually in the datapath — an unbound expired
certificate is housekeeping, a bound one expiring in 21 days is a deadline that
exists whether or not anyone migrates.

The same correction applies in §5: six server objects resolve to **three
distinct addresses**, and three is the number of machines someone has to make
reachable.

---

## 5. Origin reachability — the prerequisite nobody writes down

`app/migration/reachability.py`. This was the first phase-3 item built, ahead of
the live DNS probe it was meant to follow, because the real export made the
finding available *offline*: the test unit's services listen on `172.30.1.8` and
its backends are `172.30.3.7`. Both are RFC1918.

A cloud WAF cannot reach a private origin. Nothing in the capability table says
so — every security feature on that appliance maps across fine — and the sizing
section happily reports an application count for an appliance that, as
configured, cannot be fronted by WaaS at all. Until a public address, a tunnel
or a NAT exists, the migration does not start. It is the sort of thing that is
obvious in a room and invisible in a report, which is exactly what this feature
is for.

The classification is deliberately plain:

| Kind | Meaning |
|------|---------|
| `PUBLIC` | `ipaddress.is_global` — routable from a cloud service |
| `PRIVATE` | RFC1918, CGNAT, documentation and other reserved ranges |
| `LOOPBACK` | loopback, link-local, unspecified |
| `HOSTNAME` | not an address at all — a name, unresolved |
| `UNKNOWN` | absent or unparseable |

Two decisions worth keeping:

- **`is_global`, not `not is_private`.** `is_private` calls CGNAT
  (`100.64.0.0/10`) public and documentation ranges (`203.0.113.0/24`) private —
  both backwards for this question. The predicate we want is "can a machine on
  the internet route to this", and that is `is_global`.
- **Hostnames are not resolved.** A backend named by hostname is reported as
  such and left there. Resolving it would mean issuing a DNS query for a
  customer's internal name from this host, during what is a pre-sales
  conversation, for an answer the SA can get in one command. The live probe in
  phase 3 is an opt-in action against hostnames the *customer* has published,
  which is a different thing.

The finding is **not counted among the capability blockers**. It is a
prerequisite, not a parity gap, and mixing the two would make the blocker count
mean two incompatible things. It gets its own card and, when it blocks, its own
headline line above the capability counts.

`POST /migration/<id>/rebuild` replays the whole assessment against the stored
inventory. That is the payoff for keeping `inventory_data` and `result_data` in
separate columns: reachability was added after a real export was already on
file, and the existing assessment picked it up without the export being handed
over again.

---

## 5a. Upload limits

A real export is tens of megabytes, which trips two separate ceilings. Both
must be raised together, and they are easy to confuse because only one of them
produces an error the app can explain.

| Limit | Where | Value |
|---|---|---|
| `client_max_body_size` | `deploy/nginx/v2.ssportal.waaslab.com`, server level | `128m` |
| `MIGRATION_MAX_UPLOAD_BYTES` | `config.py`, applied per-request | 128 MB |
| `MAX_CONTENT_LENGTH` | `config.py`, every other endpoint | 16 MB, unchanged |

nginx's default is **1m**, which is what rejected the first real export — with
nginx's own 413 page, before the request reached Flask at all. If uploads fail
with a 413 that carries no portal styling, that is the half to check.

The Flask side is raised **per blueprint, not globally**: `/migration/` lifts
its own ceiling in a `before_request` hook (Flask 3.1 makes
`request.max_content_length` settable), so no other endpoint inherits a limit
it has no use for. The hook has one fragility worth knowing about — it must run
before anything parses the form, and app-level `before_request` hooks run
*before* blueprint ones. There is no global `CSRFProtect` today; adding one
would silently reintroduce the 16MB cap here.

**The binding constraint is wall clock, not bytes.** Gunicorn runs a single
gevent worker (`workers = 1`), so parsing blocks the entire portal. Measured on
this host:

| Export size | `json.loads` | Full `parse_export` |
|---|---|---|
| 21 MB | 0.33 s | 1.2 s |
| 62 MB | 0.97 s | 3.5 s |

So 128 MB is roughly a seven-second stall. That is tolerable for a deliberate,
rate-limited action and is the reason not to set the ceiling much higher. Note
the scrub-and-inventory walk costs about three times the JSON decode, so the
figure to watch when tuning is the right-hand column.

---

## 6. License tier fit

`app/migration/licensing.py`. A migration is quoted before the account exists,
so the useful question is not "does this fit the tier we have" but "which tier
do we have to buy" — and that is pure arithmetic over the appliance's own shape
against the published per-tier limits. No account, no network call.

The limits and the arithmetic are `app/consolidation/license.py`, reused rather
than restated: that module is already the one place those numbers live, it is
pure, and a second copy would drift. Only the input differs — a `Demand` built
from appliance objects instead of from `AppFacts`.

**The finding it exists for, on the first real export:** one service carries 11
hostnames. Advanced caps domains per application at **10**; Legacy and Premium
allow 30. So Advanced does not fit this appliance and the two tiers either side
of it do. Barracuda's tiers are not nested — Advanced also allows 3 origin
servers where Legacy allows 10 — so an upgrade can *reduce* what an application
is permitted to hold. Nobody finds that by reading the appliance config, and
finding it after the tier is in a quote is expensive.

SIEM log export targets are counted as **zero demand**. The appliance records
its syslog servers, but whether they survive a migration is a decision rather
than a fact in the file, and counting them would manufacture breaches out of an
assumption.

---

## 7. The live check — the one thing here that is not free

`app/migration/liveness.py`, reached only through `POST /migration/<id>/probe`.

Everything else in this feature is arithmetic over an uploaded file and
contacts nobody, which is precisely what makes it safe to run on a customer's
config before any engagement exists. This is the exception, so it is a button
rather than part of the upload, rate-limited to 3/min, bounded by
`MAX_HOSTNAMES`, and audited with the hosts it contacted.

It answers what a config cannot: whether each hostname resolves, whether it
resolves anywhere public, and **who terminates TLS**. That last one is the
reason it exists. When the certificate a client is served does not match any
issuer in the export, the appliance is not the public entry point — something
sits in front of it, the cutover happens there instead, and the appliance's
certificate inventory may be irrelevant. On the first real export this is a
live question: two certificates are issued by `YR1`, which is not a public CA,
while an Azure address sits in `allowed-domains`.

Deliberately not done: **no HTTP request** — DNS and a handshake answer all
three questions without sending a path, a cookie or a body, and an unsolicited
GET against a customer's production site during a pre-sales conversation is a
different kind of act. One port, 443. No retries; a timeout is reported as a
timeout rather than doubling the traffic to make the report prettier.

Wildcards and address literals are skipped rather than reported as "does not
resolve" — true, and useless, and it would bury the names that really are dead.
Dead names matter: they are the cheapest thing to drop from a migration, and
the only free way to make an application fit a domain limit.

The result lives in `liveness_data`, **not** `result_data`. `rebuild`
regenerates `result_data` from the inventory, and a probe is not derivable from
a file — merging them would mean every re-run either silently discarded the
probe or silently re-contacted a customer's hosts.

---

## 8. The customer-facing view

`app/migration/shareable.py`, at `GET /migration/<id>/share`.

A **projection, not a second report**: it takes the finished result and removes,
rather than recomputing. A parallel report would drift, and the first time the
two disagreed nobody would know which was right.

Out: back-end addresses, service names, certificate names and issuers, the
object inventory. In: every finding, every count, the sizing range, the tier
answer — and the analyser's own limitations, which stay because trimming the
caveats out of the copy that gets forwarded is the one edit here that would be
dishonest rather than tidy.

Hostnames stay by default, since they are public by definition and a sizing
conversation without them is unreadable; `?hostnames=0` drops them. That was
the one judgement call, and it came with a trap: `allowed-domains` holds IP
addresses as well as names, so the first version carried `172.30.1.9` into the
customer copy through the one field assumed safe.

That trap is why `internal_values()` exists. It enumerates every internal
string the full report holds, and a test asserts none survive the projection —
in both directions, so a new section carrying back-end addresses fails the test
instead of slipping through because nobody remembered to look.

---

## 9. Out of scope, at every phase

Creating WaaS applications, uploading certificates, or any write to a customer
account. The native Appliance Config Import is the supported execution path.
This feature's job is to make the decision to use it an informed one.
