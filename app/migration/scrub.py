"""What never reaches the database.

An appliance configuration export is the most credential-dense file a customer
will ever hand us: back-end service passwords, LDAP bind credentials, syslog
shared keys, certificate passphrases, and — when *Allow Private Key Export* was
enabled on the appliance — private keys in the clear.

The assessment needs to know **that** a secret is configured. It never needs the
value. So scrubbing happens at the parser boundary, before anything is
persisted, rather than at render time: a redaction you can forget to apply at
the template is not a redaction.

Two rules:

- A key whose *name* looks like a secret loses its value.
- Barracuda's own encrypted-value wrapper, ``{"encrypted": "true", "value": ...}``,
  loses its value whatever the key is called. The wrapper is itself the
  appliance telling us this field is sensitive.

The **key name survives** in both cases. That is deliberate and load-bearing for
the format study in `docs/MIGRATION_ASSESSMENT.md` §1 — "this object type has a
`bind_password` field" is exactly the finding we want, and it costs nothing to
keep once the value is gone. It also makes over-redaction self-correcting: the
inventory reports every key it redacted, so a pattern that is too greedy shows
up as a field that mysteriously has no examples rather than as silent data loss.

Over-redaction is the intended failure mode. `_SECRET_KEY_RE` is deliberately
broad — `_key$` catches `ssl_key` and `license_key` alike — because a false
positive costs one example value in a report, and a false negative writes a
customer's private key into our SQLite file.
"""
from __future__ import annotations

import re

#: What a redacted value is replaced with. Chosen to be obvious in a report and
#: impossible to mistake for real configuration.
REDACTED = '<redacted>'

#: Key names that are secrets outright. Plurals are listed explicitly rather
#: than stemmed: a field called `passwords` holds a list of them, and stemming
#: would also drag in unrelated names that merely end in `s`.
_SECRET_EXACT = frozenset((
    'password', 'passwd', 'passphrase', 'secret', 'token', 'key',
    'apikey', 'api_key', 'secret_key', 'private_key', 'privatekey',
    'shared_key', 'sas_key', 'auth_key', 'client_secret', 'bind_password',
    'credential', 'credentials',
    'passwords', 'passphrases', 'secrets', 'tokens', 'keys',
))

#: Key names *ending* in one of these hold a secret: `policy_sas_key`,
#: `cloud_syslog_token`, `bind_password`.
_SECRET_SUFFIX = (
    '_password', '_passwd', '_passphrase', '_secret', '_token', '_key',
    '_apikey',
)

#: Settings whose names end like a secret but whose values are configuration.
#: Each one here was observed being wrongly redacted in a real export; the
#: list is short on purpose, and anything added to it needs that provenance.
_NOT_SECRET = frozenset((
    # Barracuda certificate settings: "Yes"/"No", not key material. The first
    # is load-bearing for the TLS section — it decides whether a private key
    # could have been exported at all.
    'allow_private_key_export',
    'assign_associated_key',
))


def _normalise(key):
    """Barracuda mixes `-` and `_` in field names; treat them alike."""
    return str(key).strip().lower().replace('-', '_')

#: Barracuda's wrapper for a value the appliance itself considers sensitive.
#: Observed as ``{"encrypted": "true", "value": "c:..."}`` — note the string
#: "true", not a JSON boolean, so both are accepted.
_ENCRYPTED_FLAG = 'encrypted'
_ENCRYPTED_VALUE = 'value'


def is_secret_key(key):
    """Does this key name mark a value we must not store?

    Matched on whole names and suffixes rather than substrings. The first
    version of this searched for `pass`, `token` and `credential` anywhere in
    the name, and on a real 16MB export that redacted 111 values of which
    roughly a hundred were ordinary settings — `credential-spraying-blocking-
    threshold`, `csrf-token-validity`, `password-expired-url`,
    `number-of-passwords-to-lookup`, `cors-allow-credentials`. Losing those
    costs real findings, and `allow_private_key_export` in particular decides
    the whole certificate story.
    """
    name = _normalise(key)
    if name in _NOT_SECRET:
        return False
    if name in _SECRET_EXACT:
        return True
    return name.endswith(_SECRET_SUFFIX)


def _is_redactable_value(value):
    """A secret is never a boolean or a number.

    A second guard behind the name rules: `enable-x-key` style flags and
    numeric thresholds keep their values whatever their names look like.
    """
    return not isinstance(value, (bool, int, float))


def is_encrypted_wrapper(value):
    """Is this Barracuda's ``{"encrypted": ..., "value": ...}`` envelope?"""
    if not isinstance(value, dict):
        return False
    if _ENCRYPTED_FLAG not in value or _ENCRYPTED_VALUE not in value:
        return False
    flag = value[_ENCRYPTED_FLAG]
    return flag is True or str(flag).strip().lower() == 'true'


class ScrubReport:
    """What the scrubber did, so the inventory can report it.

    Counts rather than values, and key *names* rather than paths: a path would
    carry the service name it appeared under, which is more identifying than
    this needs to be.
    """

    def __init__(self):
        self.redacted_keys = {}      # key name -> how many times redacted
        self.encrypted_wrappers = 0  # Barracuda-flagged values seen

    @property
    def total_redacted(self):
        return sum(self.redacted_keys.values()) + self.encrypted_wrappers

    def _note(self, key):
        self.redacted_keys[key] = self.redacted_keys.get(key, 0) + 1

    def to_dict(self):
        return {
            'total_redacted': self.total_redacted,
            'encrypted_wrappers': self.encrypted_wrappers,
            # Sorted by frequency so the report leads with the fields that
            # actually pervade the config.
            'redacted_keys': sorted(
                ({'key': k, 'count': v} for k, v in self.redacted_keys.items()),
                key=lambda e: (-e['count'], e['key']),
            ),
        }


def scrub(value, report=None):
    """Return ``value`` with every secret replaced by `REDACTED`.

    Recurses through dicts and lists. The structure is preserved exactly —
    only leaf values change — because the format study needs the shape intact.

    `report` is an optional `ScrubReport` that accumulates what was removed.
    """
    if report is None:
        report = ScrubReport()

    if is_encrypted_wrapper(value):
        report.encrypted_wrappers += 1
        # Keep the flag so the report can say "the appliance encrypted this",
        # which is a different fact from "we redacted it".
        return {_ENCRYPTED_FLAG: value[_ENCRYPTED_FLAG], _ENCRYPTED_VALUE: REDACTED}

    if isinstance(value, dict):
        out = {}
        for k, v in value.items():
            if not is_secret_key(k) or not _is_redactable_value(v):
                out[k] = scrub(v, report)
            elif is_encrypted_wrapper(v):
                # Already sensitive by the appliance's own reckoning; let the
                # wrapper branch handle it so it is counted as what it is.
                out[k] = scrub(v, report)
            else:
                # Redact whatever the type. Recursing here instead would walk
                # into a list or dict under a secret-named key and copy its
                # leaves out intact — e.g. {"passwords": ["a", "b"]}.
                report._note(str(k))
                out[k] = REDACTED
        return out

    if isinstance(value, list):
        return [scrub(v, report) for v in value]

    return value
