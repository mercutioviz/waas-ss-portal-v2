"""Which certificates can actually come across, and which cannot.

The headline risk of a WAF migration, and the one most likely to be found out
on the day: **Barracuda omits private keys from the export unless *Allow
Private Key Export* was set to Yes on the appliance.** The common case is an
export that looks complete, carries every public certificate in full, and has
no usable key material at all. The public half transfers; the half you need to
serve traffic may not exist in the file.

The appliance records the answer per certificate in `allow_private_key_export`
— a plain "Yes"/"No" — so this does not have to be inferred. (The first
version of the scrubber redacted that field as a secret, which is how it came
to be allowlisted by name in `scrub.py`.)

`certificates.signed_certificate` is base64-wrapped PEM, so subject, SANs and
expiry are all readable here without contacting anything. That matters: it
means the coverage check below — do the configured hostnames actually have a
certificate? — runs offline, before anyone has WaaS credentials.
"""
from __future__ import annotations

import base64
import datetime
import ipaddress

from app.migration.fields import field, is_recorded, text, truthy

#: Per-certificate outcomes, worst first.
ACTION_REISSUE = 'reissue'
ACTION_REPLACE = 'replace'
ACTION_UPLOAD = 'upload'
ACTION_UNKNOWN = 'unknown'

ACTION_LABELS = {
    ACTION_REISSUE: 'Private key not in the export',
    ACTION_REPLACE: 'Self-signed — replace',
    ACTION_UPLOAD: 'Ready to upload',
    ACTION_UNKNOWN: 'Could not be read',
}


def _decode_certificate(blob):
    """`signed_certificate` → an x509 object, or None.

    The field is base64 wrapping PEM text, so it is decoded twice: once from
    the transport base64, then by the PEM loader.
    """
    if not blob or not isinstance(blob, str):
        return None
    try:
        from cryptography import x509
    except ImportError:          # pragma: no cover - cryptography ships with the app
        return None
    try:
        pem = base64.b64decode(blob, validate=False)
    except Exception:
        return None
    try:
        return x509.load_pem_x509_certificate(pem)
    except Exception:
        try:
            return x509.load_der_x509_certificate(pem)
        except Exception:
            return None


def _common_name(name):
    from cryptography.x509.oid import NameOID
    try:
        values = name.get_attributes_for_oid(NameOID.COMMON_NAME)
    except Exception:
        return ''
    return str(values[0].value) if values else ''


def _sans(cert):
    from cryptography import x509
    try:
        ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
    except Exception:
        return []
    try:
        return [str(n) for n in ext.value.get_values_for_type(x509.DNSName)]
    except Exception:
        return []


def _expiry(cert):
    """Expiry as an aware UTC datetime, across cryptography versions."""
    value = getattr(cert, 'not_valid_after_utc', None)
    if value is None:
        value = cert.not_valid_after
        if value.tzinfo is None:
            value = value.replace(tzinfo=datetime.timezone.utc)
    return value


#: Where a certificate came from in the export. 12.3 keeps server
#: certificates under `certificates`; 10.x keeps them under
#: `signed-certificate` / `self-signed-certificate` and uses `certificates`
#: for the trusted CA store instead. Reporting a CA bundle as 25 server
#: certificates awaiting migration is both wrong and alarming.
SOURCE_CERTIFICATES = 'certificates'
SOURCE_SIGNED = 'signed-certificate'
SOURCE_SELF_SIGNED = 'self-signed-certificate'

#: `category` on a `certificates` entry. Observed: `signed` (a server
#: certificate, with a PEM blob) and `trusted` (a CA in the trust store).
CATEGORY_TRUSTED = 'trusted'


def normalise_configured_name(name):
    """A configured `allowed-domains` entry in the form TLS would write it.

    Barracuda writes a wildcard without the dot — `*evolvenxt.com`,
    `*sb.evolvenxt.com` — where a certificate writes `*.evolvenxt.com`. The
    two spellings mean the same family, and comparing them verbatim reported
    a wildcard as uncovered while the matching wildcard certificate sat right
    there in the same export.
    """
    text = str(name or '').strip().lower().rstrip('.')
    if text.startswith('*') and not text.startswith('*.'):
        return '*.' + text[1:]
    return text


def is_address_literal(name):
    """Is this `allowed-domains` entry an IP address rather than a name?

    Real configs contain both. An address is not a hostname, cannot appear on
    a WaaS application, and must not be counted as a hostname needing a
    certificate — it needs a different conversation entirely.
    """
    text = str(name or '').strip()
    try:
        ipaddress.ip_address(text)
    except ValueError:
        return False
    return True


def covers(pattern, hostname):
    """Does a certificate name cover this hostname?

    Wildcards are matched the way TLS actually treats them — one label only,
    so `*.example.com` covers `www.example.com` but not `a.b.example.com` and
    not the bare apex. Being strict here is the point: a coverage check that
    waves wildcards through would report every hostname as covered and find
    nothing.

    A *configured name* may itself be a wildcard, because `allowed-domains`
    holds patterns and not just hostnames. `*.example.com` covers
    `*.example.com` and nothing broader: a wildcard certificate does not cover
    a more specific wildcard, so `*.example.com` does not cover
    `*.sb.example.com`.
    """
    pattern = normalise_configured_name(pattern)
    hostname = normalise_configured_name(hostname)
    if not pattern or not hostname:
        return False
    if pattern == hostname:
        return True
    if hostname.startswith('*.'):
        # Only an identical wildcard covers a wildcard; equality above is the
        # whole of it. Anything else would overstate coverage.
        return False
    if not pattern.startswith('*'):
        return False
    # Barracuda configs contain both `*.example.com` and the sloppier
    # `*example.com`; treat the second as the suffix match it plainly means.
    suffix = pattern[2:] if pattern.startswith('*.') else pattern[1:]
    if not suffix:
        return False
    if pattern.startswith('*.'):
        if not hostname.endswith('.' + suffix):
            return False
        label = hostname[:-(len(suffix) + 1)]
        return bool(label) and '.' not in label
    return hostname.endswith(suffix)


def _declared_expiry(payload, now):
    """Expiry as the appliance states it, for certificates with no blob.

    10.x stores server certificates as described fields rather than as PEM —
    `expiry` reads `Apr 30 19:15:03 2021 GMT`, OpenSSL's own format. Parsing
    it is the only way to get an expiry date out of those exports, and expiry
    is half of what the TLS section is for.
    """
    raw = text(payload, 'expiry', 'not_after', 'valid_until')
    if not raw:
        return None
    for fmt in ('%b %d %H:%M:%S %Y %Z', '%b %d %H:%M:%S %Y'):
        try:
            parsed = datetime.datetime.strptime(raw, fmt)
        except ValueError:
            continue
        return parsed.replace(tzinfo=datetime.timezone.utc)
    return None


def _declared_names(payload):
    """CN and SANs as stated, for certificates with no blob.

    10.x writes SANs as `["DNS:staging.example.com"]`, so the prefix comes
    off. A SAN of another type (`IP:`, `email:`) is dropped rather than
    mangled into a hostname.
    """
    names = []
    for raw in field(payload, 'san_certificate', 'sans', default=()) or ():
        value = str(raw).strip()
        if ':' in value:
            kind, _, rest = value.partition(':')
            if kind.strip().upper() != 'DNS':
                continue
            value = rest.strip()
        if value:
            names.append(value.lower())
    return names


def _analyse_one(obj, services, now, source=''):
    payload = obj.get('payload', {})
    name = text(payload, 'name') or str(obj.get('name') or '').strip()
    # `field`, not a literal lookup: 12.3 writes `allow_private_key_export`
    # and 10.x writes `allow-private-key-export`. Reading one spelling made
    # the other generation's certificates all report "not recorded", which is
    # the single most consequential field in this section.
    exportable_recorded = is_recorded(payload, 'allow_private_key_export')
    exportable = truthy(payload, 'allow_private_key_export')

    cert = _decode_certificate(field(payload, 'signed_certificate', 'content'))
    cert_name = name.lower()
    used_by = sorted(s['name'] for s in services
                     if s.get('certificate')
                     and s['certificate'].strip().lower() == cert_name)

    info = {
        'name': name,
        'source': source,
        'used_by': used_by,
        'key_exportable': exportable,
        'key_exportable_recorded': exportable_recorded,
        'readable': cert is not None,
        'common_name': '', 'sans': [], 'issuer': '', 'self_signed': None,
        'expires': None, 'days_remaining': None, 'expired': None,
    }

    if cert is None:
        # No PEM blob: fall back to what the appliance states about it. This
        # is the normal case on 10.x, not a degraded one, so the fields it
        # does give are read rather than the certificate being written off as
        # unreadable.
        declared_cn = text(payload, 'common_name')
        declared_sans = _declared_names(payload)
        expires = _declared_expiry(payload, now)
        info.update({
            'common_name': declared_cn,
            'sans': declared_sans,
            'self_signed': True if source == SOURCE_SELF_SIGNED else None,
            'declared': bool(declared_cn or declared_sans or expires),
        })
        if expires is not None:
            info.update({
                'expires': expires.date().isoformat(),
                'days_remaining': (expires - now).days,
                'expired': expires <= now,
            })

    if cert is not None:
        subject = _common_name(cert.subject)
        issuer = _common_name(cert.issuer)
        expires = _expiry(cert)
        info.update({
            'common_name': subject,
            'sans': _sans(cert),
            'issuer': issuer,
            'self_signed': subject == issuer and bool(subject),
            'expires': expires.date().isoformat(),
            'days_remaining': (expires - now).days,
            'expired': expires <= now,
        })

    info['action'] = _action(info)
    info['action_label'] = ACTION_LABELS[info['action']]
    info['names'] = sorted(set(filter(None, [info['common_name']] + info['sans'])))
    return info


def _action(info):
    """Worst actionable truth first.

    The key question outranks the parse question deliberately: whether the
    private key is in the file is both more consequential and answered by a
    field that reads fine even when the certificate blob does not. Checking
    readability first would file a cert with `allow_private_key_export: No`
    and an unusable blob under "could not be read", losing the finding that
    actually matters.
    """
    if info['key_exportable_recorded'] and not info['key_exportable']:
        return ACTION_REISSUE
    # A certificate the appliance describes in fields rather than storing as
    # PEM is not unreadable — 10.x stores every server certificate that way,
    # and treating the normal case as a parse failure would file an entire
    # firmware generation under "could not be read".
    if not (info['readable'] or info.get('declared')):
        return ACTION_UNKNOWN
    if not info['key_exportable_recorded']:
        return ACTION_UNKNOWN
    if info['self_signed']:
        return ACTION_REPLACE
    return ACTION_UPLOAD


def _certificate_objects(structural):
    """Server certificates, wherever this firmware keeps them.

    Returns `(server_certs, trusted_ca_count)`. On 12.3 everything is under
    `certificates` with `category: signed`. On 10.x that type holds the
    trusted CA store — 25 of them on one export — and the server
    certificates live under `signed-certificate` and
    `self-signed-certificate`.
    """
    objects, trusted = [], 0
    for obj in structural.get('certificates', []) or []:
        if text(obj.get('payload', {}), 'category').lower() == CATEGORY_TRUSTED:
            trusted += 1
            continue
        objects.append((obj, SOURCE_CERTIFICATES))
    for obj in structural.get('signed-certificate', []) or []:
        objects.append((obj, SOURCE_SIGNED))
    for obj in structural.get('self-signed-certificate', []) or []:
        objects.append((obj, SOURCE_SELF_SIGNED))
    return objects, trusted


def build_tls(inventory, sizing, now=None):
    """Certificate inventory plus a hostname coverage check."""
    now = now or datetime.datetime.now(datetime.timezone.utc)
    structural = inventory.get('structural') or {}
    raw, trusted_ca_count = _certificate_objects(structural)
    services = sizing.get('services', [])
    hostnames = sizing.get('hostnames', [])

    certs = [_analyse_one(o, services, now, source=source) for o, source in raw]
    certs.sort(key=lambda c: (c['action'] != ACTION_REISSUE,
                              c['action'] != ACTION_UNKNOWN,
                              c['name']))

    all_names = [n for c in certs for n in c['names']]
    # `allowed-domains` holds address literals as well as names. They are not
    # hostnames, cannot be put on a WaaS application and do not need a
    # certificate, so they are reported separately rather than padding the
    # uncovered list with four entries nobody can act on.
    addresses = [h for h in hostnames if is_address_literal(h)]
    names_only = [h for h in hostnames if not is_address_literal(h)]
    uncovered = [h for h in names_only
                 if not any(covers(n, h) for n in all_names)]

    # Only a certificate bound to a service is migration work. An appliance
    # accumulates superseded certificates, and counting them makes the job
    # look bigger than it is.
    in_use = [c for c in certs if c['used_by']]
    unused = [c['name'] for c in certs if not c['used_by']]

    no_key = [c['name'] for c in certs if c['action'] == ACTION_REISSUE]
    self_signed = [c['name'] for c in certs if c['self_signed']]
    expiring = [c['name'] for c in certs
                if c['days_remaining'] is not None and 0 <= c['days_remaining'] <= 60]
    expired = [c['name'] for c in certs if c['expired']]

    return {
        'certificates': certs,
        'count': len(certs),
        'trusted_ca_count': trusted_ca_count,
        'in_use_count': len(in_use),
        'unused': unused,
        'no_private_key': no_key,
        'self_signed': self_signed,
        'expiring_soon': expiring,
        'expired': expired,
        'uncovered_hostnames': uncovered,
        'address_literals': addresses,
        'notes': _notes(certs, no_key, self_signed, expired, expiring, uncovered,
                        names_only, unused, addresses, trusted_ca_count),
    }


def _notes(certs, no_key, self_signed, expired, expiring, uncovered, hostnames,
           unused, addresses, trusted_ca_count=0):
    notes = []
    ca_note = None
    if trusted_ca_count:
        # Said plainly because the count is large and alarming otherwise: one
        # 10.x export carries 25 of these and none are migration work.
        ca_note = (f'{trusted_ca_count} trusted CA certificate(s) are in the '
                   f'appliance trust store. These are not server certificates '
                   f'and are not migration work — they matter only if client '
                   f'certificate authentication is in use, which WaaS has no '
                   f'equivalent for in any case.')
    if not certs:
        notes.append('No server certificates in this export.')
        if ca_note:
            notes.append(ca_note)
        return notes
    if ca_note:
        notes.append(ca_note)

    if unused:
        notes.append(
            f'{len(certs) - len(unused)} of {len(certs)} certificates are '
            f'bound to a service; the other {len(unused)} are not in use '
            f'({", ".join(unused[:3])}). Only the bound ones are migration '
            f'work — check the rest are superseded rather than pending before '
            f'leaving them behind.')

    unrecorded = [c for c in certs if not c['key_exportable_recorded']]
    if no_key:
        notes.append(
            f'{len(no_key)} of {len(certs)} certificates have '
            f'allow_private_key_export set to No, so their private keys are '
            f'not in this file. Re-export with private key export enabled on '
            f'the appliance, or plan to reissue them. Finding this out on '
            f'migration day is the single most expensive surprise here.')
    elif not unrecorded:
        notes.append(
            f'All {len(certs)} certificates allow private key export, so the '
            f'key material should be available to move.')

    if unrecorded:
        notes.append(
            f'{len(unrecorded)} certificate(s) do not record '
            f'allow_private_key_export at all; treat their key availability '
            f'as unknown rather than assuming either way.')

    # Expiry only has consequences for a certificate a service is using. An
    # expired one sitting unbound is housekeeping; an expiring one in the
    # datapath is a deadline that exists whether or not anyone migrates.
    bound = {c['name'] for c in certs if c['used_by']}
    for label, names, tail in (
            ('have already expired', expired,
             'Renew before migrating, or the new application starts broken.'),
            ('expire within 60 days', expiring,
             'Decide whether to migrate or renew first.')):
        if not names:
            continue
        live = [n for n in names if n in bound]
        idle = [n for n in names if n not in bound]
        text = f'{len(names)} certificate(s) {label}: {", ".join(names[:3])}.'
        if live:
            text += (f' {len(live)} of them bound to a service '
                     f'({", ".join(live[:3])}). {tail}')
        if idle and not live:
            text += ' None are bound to a service, so this is housekeeping.'
        notes.append(text)
    if self_signed:
        notes.append(f'{len(self_signed)} certificate(s) are self-signed and '
                     f'will need replacing for public use.')
    if uncovered:
        notes.append(
            f'{len(uncovered)} configured hostname(s) are not covered by any '
            f'certificate in this export: {", ".join(uncovered[:5])}'
            f'{"…" if len(uncovered) > 5 else ""}. Each needs a certificate in '
            f'WaaS, which may be a managed one.')
    elif hostnames:
        notes.append('Every configured hostname is covered by a certificate in '
                     'this export.')
    if addresses:
        notes.append(
            f'{len(addresses)} allowed-domains '
            f'{"entry is an IP address" if len(addresses) == 1 else "entries are IP addresses"} '
            f'rather than hostnames ({", ".join(addresses[:4])}). A WaaS '
            f'application is addressed by hostname, so find out what reaches '
            f'the site by address today and whether it still needs to.')
    return notes
