"""What is actually serving these hostnames today?

Everything else in this package is derived from the export. This module is the
exception: it asks the internet. That makes it the one part of a migration
assessment that is **not** free, not repeatable and not private, so it is
opt-in, per assessment, and never runs as part of parsing an upload.

It answers the questions an appliance config cannot:

- **Does this hostname resolve, and to what?** A name in `allowed-domains`
  that resolves nowhere is dead config, and dead config is the cheapest thing
  to drop from a migration. A name resolving to a private address is served
  only from inside the network today.
- **Who terminates TLS?** The certificate the appliance holds and the
  certificate a client is actually served can differ, and when they do, the
  appliance is not the public entry point — something sits in front. That
  changes the migration completely: the cutover is at the thing in front, not
  at the appliance, and the appliance's certificate inventory may be
  irrelevant.
- **Is the appliance even reachable from here?** If not, the assessment is
  working from a config whose live counterpart nobody can verify.

Deliberately not done:

- **No HTTP request is made.** DNS and a TLS handshake are enough for all
  three questions and neither sends a path, a cookie or a body. An HTTP GET
  against a customer's production site, unsolicited, during a pre-sales
  conversation, is a different kind of act. `app/profiler/` does make HTTP
  requests, but only against a target the user typed in themselves.
- **No port scanning, one port per name.** 443, because that is where the
  question is.
- **Nothing is retried.** A timeout is reported as a timeout. Retrying would
  double the traffic to make the report marginally prettier.

Pure: no Flask, no ORM. The caller supplies `user_agent` even though nothing
here sends one yet — see `app/probe_identity.py` for why that is resolved at
an app-context boundary and passed down as a value, and so that adding any
request later cannot reintroduce the bug.
"""
from __future__ import annotations

import datetime
import ipaddress
import socket
import ssl

#: One name's verdict.
LIVE = 'live'                 #: resolves, TLS completes
NO_DNS = 'no_dns'             #: does not resolve
PRIVATE_ONLY = 'private'      #: resolves only to addresses not routable publicly
NO_TLS = 'no_tls'             #: resolves, but the handshake failed
SKIPPED = 'skipped'           #: a wildcard or an address literal, nothing to ask

STATUS_LABELS = {
    LIVE: 'Resolves, TLS completes',
    NO_DNS: 'Does not resolve',
    PRIVATE_ONLY: 'Resolves only to private addresses',
    NO_TLS: 'Resolves, TLS handshake failed',
    SKIPPED: 'Not a resolvable name',
}

#: Per-name ceilings. The whole check runs inside one request on a single
#: gevent worker, so the total has to stay bounded by construction rather
#: than by hope: see `MAX_HOSTNAMES`.
DNS_TIMEOUT = 3.0
TLS_TIMEOUT = 5.0

#: Hard cap on names probed in one run. An appliance can carry hundreds of
#: hostnames and this runs in-request; the report says when it has truncated.
MAX_HOSTNAMES = 40


def is_probeable(name):
    """Is this `allowed-domains` entry something that can be looked up?

    Wildcards and address literals are not. Reporting them as "does not
    resolve" would be true and useless, and would bury the names that really
    are dead among entries that were never names.
    """
    text = str(name or '').strip().lower()
    if not text or '*' in text:
        return False
    try:
        ipaddress.ip_address(text)
    except ValueError:
        return True
    return False


def _is_public(address):
    try:
        addr = ipaddress.ip_address(address)
    except ValueError:
        return False
    if addr.is_loopback or addr.is_link_local or addr.is_unspecified:
        return False
    # `is_global`, for the same reason as in `reachability.py`: is_private
    # misfiles CGNAT and documentation ranges.
    return bool(addr.is_global)


def _resolve(hostname, timeout=DNS_TIMEOUT):
    """Every A/AAAA address for `hostname`, or `[]`."""
    original = socket.getdefaulttimeout()
    socket.setdefaulttimeout(timeout)
    try:
        infos = socket.getaddrinfo(hostname, None)
    except (OSError, UnicodeError):
        return []
    finally:
        socket.setdefaulttimeout(original)

    addresses = []
    for family, _t, _p, _c, sockaddr in infos:
        if family in (socket.AF_INET, socket.AF_INET6):
            if sockaddr[0] not in addresses:
                addresses.append(sockaddr[0])
    return addresses


def _flatten(name_tuples):
    if not name_tuples:
        return ''
    parts = [f'{k}={v}' for rdn in name_tuples for k, v in rdn]
    return ', '.join(parts)


def _common_name(flattened):
    for part in str(flattened or '').split(','):
        key, _, value = part.strip().partition('=')
        if key.strip().upper() == 'CN':
            return value.strip()
    return ''


def _tls(hostname, port=443, timeout=TLS_TIMEOUT):
    """Handshake and read the certificate the server actually presents."""
    result = {'ok': False, 'error': '', 'issuer': '', 'subject': '',
              'common_name': '', 'sans': [], 'not_after': '', 'version': ''}
    context = ssl.create_default_context()
    try:
        with socket.create_connection((hostname, port), timeout=timeout) as raw:
            with context.wrap_socket(raw, server_hostname=hostname) as tls:
                cert = tls.getpeercert() or {}
                result['ok'] = True
                result['version'] = tls.version() or ''
                result['issuer'] = _flatten(cert.get('issuer'))
                result['subject'] = _flatten(cert.get('subject'))
                result['common_name'] = _common_name(result['subject'])
                result['sans'] = [v for k, v in cert.get('subjectAltName', ())
                                  if k == 'DNS']
                result['not_after'] = cert.get('notAfter') or ''
    except ssl.SSLCertVerificationError as exc:
        # Kept distinct: a name served by a certificate that does not verify
        # is a finding, not a failure to measure.
        result['error'] = f'certificate did not verify: {exc.verify_message or exc}'
    except ssl.SSLError as exc:
        result['error'] = f'TLS error: {exc}'
    except (socket.timeout, TimeoutError):
        result['error'] = 'timed out'
    except OSError as exc:
        result['error'] = f'connection failed: {exc}'
    return result


def check_hostname(hostname, resolve=_resolve, tls=_tls):
    """DNS plus a TLS handshake for one name. Never raises."""
    addresses = resolve(hostname)
    entry = {'hostname': hostname, 'addresses': addresses,
             'public_addresses': [a for a in addresses if _is_public(a)],
             'status': NO_DNS, 'tls': None}

    if not addresses:
        return entry
    if not entry['public_addresses']:
        entry['status'] = PRIVATE_ONLY
        return entry

    entry['tls'] = tls(hostname)
    entry['status'] = LIVE if entry['tls']['ok'] else NO_TLS
    return entry


def _issuer_cn(entry):
    return _common_name(entry['tls'].get('issuer')) if entry.get('tls') else ''


def build_liveness(sizing, tls_result, now=None, resolve=_resolve, tls=_tls,
                   user_agent=None, max_hostnames=MAX_HOSTNAMES):
    """Probe the hostnames this appliance serves. Opt-in; makes network calls.

    `tls_result` is the export's own certificate inventory, used only to
    compare what the appliance holds against what is actually served.
    """
    now = now or datetime.datetime.now(datetime.timezone.utc)
    all_names = list(sizing.get('hostnames') or [])
    probeable = [h for h in all_names if is_probeable(h)]
    skipped = [h for h in all_names if not is_probeable(h)]

    truncated = len(probeable) > max_hostnames
    targets = probeable[:max_hostnames]

    results = [check_hostname(h, resolve=resolve, tls=tls) for h in targets]

    export_issuers = {_common_name(c.get('issuer'))
                      for c in tls_result.get('certificates', [])
                      if c.get('issuer')}
    export_issuers.discard('')

    for entry in results:
        issuer = _issuer_cn(entry)
        entry['issuer_cn'] = issuer
        # True only when we have both halves to compare. `None` means no
        # claim, which is not the same as "they match".
        entry['issuer_matches_export'] = (
            issuer in export_issuers if issuer and export_issuers else None)

    return {
        'ran_at': now.isoformat(),
        'user_agent': user_agent or '',
        'checked': results,
        'skipped': skipped,
        'truncated': truncated,
        'total_names': len(all_names),
        'live': [e['hostname'] for e in results if e['status'] == LIVE],
        'dead': [e['hostname'] for e in results if e['status'] == NO_DNS],
        'private_only': [e['hostname'] for e in results
                         if e['status'] == PRIVATE_ONLY],
        'tls_failed': [e['hostname'] for e in results if e['status'] == NO_TLS],
        'foreign_issuers': sorted({e['issuer_cn'] for e in results
                                   if e.get('issuer_matches_export') is False}),
        'notes': _notes(results, skipped, truncated, export_issuers),
    }


def _notes(results, skipped, truncated, export_issuers):
    notes = []
    if not results:
        notes.append('No resolvable hostnames to check.')
        return notes

    dead = [e for e in results if e['status'] == NO_DNS]
    private = [e for e in results if e['status'] == PRIVATE_ONLY]
    failed = [e for e in results if e['status'] == NO_TLS]
    live = [e for e in results if e['status'] == LIVE]

    notes.append(f'{len(live)} of {len(results)} hostnames resolve publicly '
                 f'and complete a TLS handshake.')

    if dead:
        notes.append(
            f'{len(dead)} hostname(s) do not resolve at all '
            f'({", ".join(e["hostname"] for e in dead[:4])}). Confirm these '
            f'are retired before carrying them into WaaS — dead names are the '
            f'cheapest thing to drop from a migration, and the only free way '
            f'to make an application fit a domain limit.')

    if private:
        notes.append(
            f'{len(private)} hostname(s) resolve only to private addresses '
            f'({", ".join(e["hostname"] for e in private[:4])}), so they are '
            f'served from inside the network today. Public DNS has to exist '
            f'before WaaS can serve them.')

    if failed:
        notes.append(
            f'{len(failed)} hostname(s) resolve but the TLS handshake failed: '
            + '; '.join(f'{e["hostname"]} ({e["tls"]["error"]})'
                        for e in failed[:3]) + '.')

    foreign = sorted({e['issuer_cn'] for e in results
                      if e.get('issuer_matches_export') is False})
    if foreign:
        notes.append(
            f'{len(foreign)} certificate issuer(s) are serving these names '
            f'that do not appear in the export: {", ".join(foreign[:3])}. '
            f'Something other than this appliance is terminating TLS for '
            f'them — a CDN, a load balancer or a cloud front end. Find out '
            f'what it is: the cutover happens there, not at the appliance, '
            f'and the appliance\'s certificate inventory may not be the one '
            f'that matters.')
    elif export_issuers and live:
        notes.append('Every certificate served matches an issuer from the '
                     'export, so this appliance does appear to be the public '
                     'entry point for the names checked.')

    if truncated:
        notes.append(f'Only the first {len(results)} hostnames were checked.')

    notes.append('DNS and TLS only — no HTTP request was made to any of these '
                 'hosts, and nothing was retried.')
    return notes
