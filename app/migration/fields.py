"""Reading a payload field when the appliance cannot agree on its own spelling.

Barracuda writes the same field two ways across firmware generations. On 12.3
a certificate carries `allow_private_key_export`; on 10.x the identical field
is `allow-private-key-export`. Code that reads one spelling literally does not
fail on the other — it reads `None` and carries on, which is how the single
most consequential field in the TLS section quietly became "not recorded" on
every pre-12 export.

So payload access goes through `field()`, which matches on the normalised name
and therefore does not care which generation wrote the file. Normalisation is
the same one the scrubber uses for secret detection, where getting this wrong
has the opposite and worse failure: a key whose spelling is not recognised is
a secret that does not get redacted.

The rule is: **never `payload.get('some_name')` on an appliance payload.** Use
`field(payload, 'some_name')`. A literal lookup is a latent firmware bug.
"""
from __future__ import annotations


def normalise_key(key):
    """Field names as written, flattened to one spelling.

    Dashes, underscores and spaces all collapse: `Firmware Version`,
    `firmware-version` and `firmware_version` are one name. The space case is
    not hypothetical — the export's `Metadata` block uses title case with
    spaces while every payload under it uses dashes or underscores.
    """
    return str(key).strip().lower().replace('-', '_').replace(' ', '_')


def field(payload, *names, default=None):
    """First present value among `names`, matched regardless of spelling.

    Several names may be given where generations renamed a field outright
    rather than merely re-punctuating it; the first match wins, so list them
    newest-first. A key present with an empty value still counts as present —
    `''` and "absent" are different answers and the caller decides which it
    cares about.
    """
    if not isinstance(payload, dict):
        return default
    lowered = {normalise_key(k): v for k, v in payload.items()}
    for name in names:
        key = normalise_key(name)
        if key in lowered:
            return lowered[key]
    return default


def text(payload, *names, default=''):
    """`field()` as a stripped string. The common case for identifiers."""
    value = field(payload, *names)
    if value is None:
        return default
    if isinstance(value, (list, tuple, dict)):
        return default
    return str(value).strip()


def truthy(payload, *names):
    """A Barracuda yes/no field as a bool.

    The appliance writes `Yes`/`No`, and occasionally `On`/`Off` for the same
    kind of flag. Anything unrecognised is False rather than an error: these
    are read to decide what to report, and a report is better off saying
    nothing than guessing.
    """
    value = field(payload, *names)
    if isinstance(value, bool):
        return value
    return str(value or '').strip().lower() in ('yes', 'true', 'on', '1')


def is_recorded(payload, *names):
    """Whether the appliance actually states a value for this field.

    Kept distinct from `truthy` because "set to No" and "not stated" are
    different findings — see `tls.py`, where conflating them would file a
    certificate whose key is genuinely absent under "could not be read".

    **An empty value is not a statement.** A key present as `''` says nothing
    about the setting, so it reads as unrecorded; the alternative would turn
    every blank field into a confident `No`. `False` and `0` *are*
    statements and are reported as recorded, which is why this tests for
    emptiness rather than falsiness.
    """
    value = field(payload, *names)
    if value is None:
        return False
    if isinstance(value, str):
        return bool(value.strip())
    if isinstance(value, (list, tuple, dict)):
        return bool(value)
    return True
