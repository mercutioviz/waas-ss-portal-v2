"""Cached read/write access to the administered settings.

`SystemSettings.get_setting` is an uncached query per call, and several of
these values are read on every request, so this module keeps the effective
values in a per-app dictionary. The cache lives in
`app.extensions['settings_cache']` rather than in a module global so that two
apps in one process — every test, and nothing else — stay isolated.

Resolution order for a key is cache, then the stored row, then the registry
default. A stored value that cannot be read as its declared type, or that
falls outside the registered bounds, is logged and treated as absent: a
hand-edited row or a bound tightened in a later release must not be able to
propagate a `ValueError` into `app.config` on every request.

Unknown keys raise `KeyError` on both read and write. A typo should fail
loudly rather than return `None` forever.
"""
import logging
from datetime import timedelta
from typing import Any

from flask import current_app

from app import db
from app.models import REDACTED, SystemSettings
from app.settings_registry import REGISTRY, Setting

logger = logging.getLogger(__name__)

#: Keys whose effective value is stored in human units but whose config_key
#: needs a `timedelta`, and the unit to build it with. Flask reads a bare int
#: `PERMANENT_SESSION_LIFETIME` as *seconds* (pushing 480 would silently give
#: an eight-minute session instead of eight hours), and Flask-Login raises on
#: a bare int `REMEMBER_COOKIE_DURATION`. See `Setting.config_key`'s
#: docstring in `app.settings_registry` for the full explanation. Every other
#: config_key-backed setting is pushed as-is.
_TIMEDELTA_UNITS = {
    'session_lifetime_minutes': 'minutes',
    'remember_cookie_days': 'days',
}

_CACHE_EXTENSION = 'settings_cache'

#: Distinguishes "no row stored" from a stored `None`.
_UNSET = object()

_TRUE = {'true', '1', 'yes', 'on'}
_FALSE = {'false', '0', 'no', 'off'}

#: The six `mail_*` keys' Flask-Mail config names. None of them carry a
#: `config_key` in the registry — they need `apply_mail_config` below, not a
#: plain `app.config` push, because Flask-Mail 0.10.0 snapshots its config at
#: `init_app` time and writing `app.config` alone does not change what
#: `mail.send` uses.
_MAIL_CONFIG_KEYS = {
    'mail_server': 'MAIL_SERVER',
    'mail_port': 'MAIL_PORT',
    'mail_use_tls': 'MAIL_USE_TLS',
    'mail_username': 'MAIL_USERNAME',
    'mail_password': 'MAIL_PASSWORD',
    'mail_default_sender': 'MAIL_DEFAULT_SENDER',
}


def _resolve_app(app=None):
    """Return a real app object, defaulting to the one in context."""
    if app is None:
        return current_app._get_current_object()
    return app


def _cache(app=None) -> dict:
    return _resolve_app(app).extensions.setdefault(_CACHE_EXTENSION, {})


def get(key: str) -> Any:
    """Return the effective value of a registered setting.

    Raises:
        KeyError: if `key` is not in the registry.
    """
    setting = REGISTRY[key]
    cache = _cache()
    if key not in cache:
        cache[key] = _effective(setting)
    return cache[key]


def set(key: str, value: Any, user_id: int | None = None) -> None:
    """Store a new value for a registered setting and drop the cache.

    Runs the setting's group apply hook, if any, after the cache is cleared
    so the hook reads the new value rather than a stale cached one. Today
    only the `mail` group has one — see `apply_mail_config`.

    Raises:
        KeyError: if `key` is not in the registry.
    """
    setting = REGISTRY[key]
    SystemSettings.set_setting(
        key,
        value,
        value_type=setting.value_type,
        description=setting.label,
        user_id=user_id,
    )
    clear_cache()
    hook = _GROUP_APPLY_HOOKS.get(setting.group)
    if hook is not None:
        hook(_resolve_app())


def unset(key: str) -> bool:
    """Delete the stored row for a registered setting, reverting it to the
    registry default.

    The inverse of `set()`, and deliberately the same shape: the cache is
    dropped and the setting's group apply hook runs afterwards, so reverting
    `mail_server` rebuilds `app.extensions['mail']` exactly as saving it
    does. Without the hook a reset would be invisible to Flask-Mail until
    the next restart (see `apply_mail_config`), which is the same bug in the
    opposite direction.

    Deleting the row rather than writing the default into it is what makes
    the revert durable: a stored default would stop tracking the registry,
    so a later release that changed the default would leave this deployment
    pinned to the old one with nothing to show for it.

    Returns:
        True if a stored row was removed, False if the setting was already
        unstored (in which case nothing changed and there is nothing to
        audit).

    Raises:
        KeyError: if `key` is not in the registry.
    """
    setting = REGISTRY[key]
    row = SystemSettings.query.filter_by(key=key).first()
    if row is None:
        return False

    db.session.delete(row)
    db.session.commit()
    clear_cache()
    hook = _GROUP_APPLY_HOOKS.get(setting.group)
    if hook is not None:
        hook(_resolve_app())
    return True


def clear_cache(app=None) -> None:
    """Forget every cached value for `app` (the app in context by default)."""
    _resolve_app(app).extensions.pop(_CACHE_EXTENSION, None)


def sync_to_config(app) -> None:
    """Push every `config_key`-backed setting's effective value into `app.config`.

    Must be called inside an app context for `app` — it goes through `get`,
    which reads `current_app`. Called once at the end of `create_app` (so a
    `WaasClient` built outside a request, e.g. a scheduler job, sees
    administered values) and again on every request via a `before_request`
    hook, so a change saved on the settings page takes effect on the next
    request rather than waiting for a restart.
    """
    for key, setting in REGISTRY.items():
        if setting.config_key is None:
            continue
        value = get(key)
        unit = _TIMEDELTA_UNITS.get(key)
        if unit is not None:
            value = timedelta(**{unit: value})
        app.config[setting.config_key] = value


def all_effective() -> dict[str, Any]:
    """Every registered key's effective value, with encrypted ones redacted.

    Keys stored but no longer registered are not included: an orphan row left
    by a later release must not reach the settings page or the config sync.
    """
    return {
        key: REDACTED if setting.value_type == 'encrypted' else get(key)
        for key, setting in REGISTRY.items()
    }


def _effective(setting: Setting) -> Any:
    """Read one setting from storage, falling back to its registered default."""
    try:
        stored = SystemSettings.get_setting(setting.key, default=_UNSET)
    except (ValueError, TypeError):
        # The row's own value_type disagrees with what it holds.
        logger.warning('Setting %r is unreadable as %s; using the default %r',
                       setting.key, setting.value_type, setting.default)
        return setting.default

    if stored is _UNSET or stored is None:
        return setting.default

    try:
        value = _coerce(setting, stored)
    except (ValueError, TypeError):
        logger.warning('Setting %r holds %r, which is not a valid %s; using the default %r',
                       setting.key, stored, setting.value_type, setting.default)
        return setting.default

    if setting.minimum is not None and value < setting.minimum:
        logger.warning('Setting %r is %r, below its minimum of %r; using the default %r',
                       setting.key, value, setting.minimum, setting.default)
        return setting.default
    if setting.maximum is not None and value > setting.maximum:
        logger.warning('Setting %r is %r, above its maximum of %r; using the default %r',
                       setting.key, value, setting.maximum, setting.default)
        return setting.default

    return value


def _coerce(setting: Setting, stored: Any) -> Any:
    """Convert a stored value to the setting's declared type.

    `SystemSettings.get_setting` already converts according to the *row's*
    value_type, which a hand-edited row can disagree with. The registry is the
    authority, so convert again here.
    """
    if setting.value_type == 'int':
        return int(stored)
    if setting.value_type == 'bool':
        if isinstance(stored, bool):
            return stored
        text = str(stored).strip().lower()
        if text in _TRUE:
            return True
        if text in _FALSE:
            return False
        raise ValueError(f'{stored!r} is not a boolean')
    if setting.value_type in ('string', 'encrypted'):
        return str(stored)
    return stored


def apply_mail_config(app) -> None:
    """Push the six `mail_*` settings into `app.config` and rebuild Flask-Mail.

    Flask-Mail 0.10.0's `Mail.init_app` reads `app.config['MAIL_*']` once and
    snapshots the result into `app.extensions['mail']`; nothing re-reads
    `app.config` after that. So a saved SMTP setting only takes effect if
    something re-runs `init_app` — which is safe to do, because `init_app` is
    idempotent: it just rebuilds and overwrites that extensions entry. This is
    the supported way to apply a mail config change without a restart.

    Called directly for a one-off apply (e.g. at startup, alongside
    `sync_to_config`) and automatically by `set()` whenever a `mail_*` key is
    saved, via `_GROUP_APPLY_HOOKS`.
    """
    for key, config_key in _MAIL_CONFIG_KEYS.items():
        app.config[config_key] = get(key)

    from app import mail
    mail.init_app(app)


#: Per-group save-time apply hook, run by `set()` for state that a plain
#: `app.config` push cannot express. Keyed by `Setting.group`; only `mail`
#: needs one today.
_GROUP_APPLY_HOOKS = {
    'mail': apply_mail_config,
}
