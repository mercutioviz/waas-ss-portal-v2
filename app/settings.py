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
