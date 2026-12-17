"""Declarative definitions of every administered setting.

This module is the single source of truth for what the admin settings page
offers, what each value means, what it defaults to and what range it may take.
It is data only: no I/O, no database, no Flask. `app.settings` reads it to
resolve an effective value; the settings form builds its fields from it.

Defaults *reference* the constant they replace rather than copying the number,
so the registry and the code that still carries a literal cannot drift. The
retention constants in `app.background_tasks` and the `Config` attributes stay
where they are — the registry names them as its declared defaults, while the
live value comes from the database through `app.settings`.

Importing `app.background_tasks` here is deliberate and safe: it does not
import this module or `app.settings`. The matching constraint is on the other
side — `app/__init__.py` must import `app.settings` *inside* `create_app()`,
never at module scope.
"""
from dataclasses import dataclass
from typing import Any, Callable
from urllib.parse import urlsplit

from app.background_tasks import (
    COMPARISON_RAW_RETENTION_DAYS,
    LOG_PULL_RAW_RETENTION_DAYS,
    LOG_PULL_RESULT_RETENTION_DAYS,
    SECURITY_METRIC_RETENTION_DAYS,
    SITE_PROFILE_RETENTION_DAYS,
    TRAFFIC_HINT_RETENTION_DAYS,
)
from config import Config


@dataclass(frozen=True)
class Setting:
    """One administered setting.

    Attributes:
        key: Storage key, also the form field name.
        value_type: One of `SystemSettings`' types — 'string', 'int', 'bool'
            or 'encrypted'.
        default: Value used when nothing is stored, or when what is stored
            cannot be read as this type or falls outside the bounds.
        label: Field label on the settings page.
        help_text: One or two sentences saying what the value does.
        group: Which card the field renders in; a key from `GROUPS`.
        config_key: Flask config key this setting backs, if any. Every entry
            carrying one is pushed into `app.config` by `settings.sync_to_config`,
            which is also responsible for converting the value to the unit the
            config key expects. Two of them are not direct pushes:
            `session_lifetime_minutes` and `remember_cookie_days` are stored as
            minutes and days but `PERMANENT_SESSION_LIFETIME` and
            `REMEMBER_COOKIE_DURATION` need a `timedelta`. Flask turns a bare
            int lifetime into *seconds* — pushing 480 would silently give an
            eight-minute session — and Flask-Login raises on a bare int
            duration. The remaining three (`WAAS_API_TIMEOUT`,
            `WAAS_API_RETRY_TOTAL`, `PUBLIC_BASE_URL`) are pushed as they are.
        minimum: Inclusive lower bound for numeric settings.
        maximum: Inclusive upper bound for numeric settings.
        apply_mode: How a change takes effect — 'live' (the new value is read
            on the next use), 'reinit' (an apply hook rebuilds extension state
            at save time) or 'restart' (the service must be restarted).
            Nothing in Tier A is 'restart'; the `mail_*` settings are 'reinit'
            because Flask-Mail snapshots its config at `init_app`, so saving
            them has to rebuild `app.extensions['mail']`.
        validator: Optional value-level check beyond type coercion and the
            `minimum`/`maximum` bounds above. Takes the candidate value and
            raises `ValueError` if it is unacceptable; returns `None`
            otherwise. Not called by `settings.set` or `settings.get` --
            those only coerce and bounds-check. It is here for a consumer
            that validates a submitted value before it is stored, such as
            the settings form.
        allow_empty: Only meaningful for `value_type == 'string'`. `False`
            (the default) means the settings form attaches `DataRequired()`
            to the field -- a blank submission silently blanking a value
            something else depends on (the navbar's `app_name`, the SMTP
            relay a password reset depends on) is a worse failure than a
            visible form error. Set `True` for the two settings where an
            empty value is legitimate on its own terms: `mail_username`
            (a relay that does not authenticate has none) and
            `mail_password` (the form never renders the real password back,
            so a blank submission means "leave it alone", not "clear it" --
            see Review Focus 5 in `tests/test_settings_admin.py`).
    """

    key: str
    value_type: str
    default: Any
    label: str
    help_text: str
    group: str
    config_key: str | None = None
    minimum: int | None = None
    maximum: int | None = None
    apply_mode: str = 'live'
    validator: Callable[[Any], None] | None = None
    allow_empty: bool = False


def validate_public_base_url(value: str) -> None:
    """Raise `ValueError` unless `value` is an absolute `https` URL naming
    only a host -- an optional trailing slash is the one exception, no other
    path, no query, no fragment.

    This backs the one setting in the registry where a wrong value is a
    silent security downgrade rather than a visible error (see "Hostnames"
    in `CLAUDE.md`): a URL built from the wrong name routes a recipient
    around the WaaS edge entirely, with nothing failing loudly. `http` is
    rejected outright -- there is no deployment of this portal where the
    public base URL is legitimately plain HTTP. A path (beyond a bare
    trailing slash, which `join_public()` already strips with `.rstrip('/')`
    before appending its own path) or a query or fragment is rejected
    because none of those can be part of a bare host name -- their presence
    means the value is not what it claims to be.

    Two more checks exist because each one is a way the stored string can
    "look right" while a browser goes somewhere else:

    - Surrounding whitespace is rejected. `urlsplit` discards it, so
      validation would pass, but `_coerce` in `app.settings` stores
      `str(stored)` verbatim and `join_public` only strips slashes, not
      whitespace -- a leading/trailing space or newline would survive into
      the password-reset link this setting exists for and quietly break it.
    - Userinfo (an `@` in the authority, as in `https://host@evil.example`)
      is rejected, and so is any other whitespace inside the authority
      (`https://ho st`). `urlsplit` puts the whole `host@evil.example` in
      `netloc`, so the string reads as the intended host on the settings
      page while a browser resolves it as a login to `evil.example` -- the
      exact "looks right, routes somewhere else" failure this validator
      exists to catch. (`urlsplit().hostname` would not catch either case:
      it only lowercases, it does not strip userinfo or spaces out of what
      it returns for a malformed authority, so comparing it to `netloc`
      reports them equal.)
    """
    if not isinstance(value, str):
        raise ValueError(f'{value!r} must be a string')
    if value != value.strip():
        raise ValueError(f'{value!r} must not have leading or trailing whitespace')
    parts = urlsplit(value)
    if parts.scheme != 'https':
        raise ValueError(f'{value!r} must be an absolute https:// URL')
    if not parts.netloc:
        raise ValueError(f'{value!r} must include a host')
    if '@' in parts.netloc:
        raise ValueError(f'{value!r} must not include userinfo (an "@" before the host)')
    if any(ch.isspace() for ch in parts.netloc):
        raise ValueError(f'{value!r} must not have whitespace in the host')
    if parts.path not in ('', '/') or parts.query or parts.fragment:
        raise ValueError(f'{value!r} must not have a path beyond a trailing slash, a query or a fragment')


#: Group key and display label, in the order the settings page renders them.
GROUPS: list[tuple[str, str]] = [
    ('session', 'Session and authentication'),
    ('retention', 'Data retention'),
    ('mail', 'Email (SMTP)'),
    ('branding', 'Branding'),
    ('waas_api', 'WaaS API client'),
]


_SETTINGS: list[Setting] = [
    # --- Session and authentication ---------------------------------------
    Setting(
        key='session_lifetime_minutes',
        value_type='int',
        default=480,
        label='Session lifetime (minutes)',
        help_text=(
            'How long a session survives without activity. The browser derives '
            'its own warning and logout timers from this value, so the two '
            'cannot disagree. Activity in an open tab extends the session.'
        ),
        group='session',
        config_key='PERMANENT_SESSION_LIFETIME',  # sync converts: timedelta(minutes=value)
        minimum=5,
        maximum=10080,
    ),
    Setting(
        key='session_warning_minutes',
        value_type='int',
        default=2,
        label='Expiry warning (minutes before)',
        help_text=(
            'How long before expiry the "session about to end" dialog appears. '
            'Must be less than the session lifetime.'
        ),
        group='session',
        minimum=1,
        maximum=60,
    ),
    Setting(
        key='remember_cookie_days',
        value_type='int',
        default=14,
        label='"Remember me" duration (days)',
        help_text=(
            'How long the "Remember me" cookie keeps a user signed in across '
            'browser restarts. Previously the Flask-Login default of 365 days.'
        ),
        group='session',
        config_key='REMEMBER_COOKIE_DURATION',  # sync converts: timedelta(days=value)
        minimum=1,
        maximum=90,
    ),
    Setting(
        key='lockout_threshold',
        value_type='int',
        default=5,
        label='Failed logins before lockout',
        help_text='Consecutive failed sign-ins that lock an account.',
        group='session',
        minimum=3,
        maximum=20,
    ),
    Setting(
        key='lockout_duration_minutes',
        value_type='int',
        default=15,
        label='Lockout duration (minutes)',
        help_text='How long a locked account stays locked.',
        group='session',
        minimum=1,
        maximum=1440,
    ),
    Setting(
        key='password_min_length',
        value_type='int',
        default=8,
        label='Minimum password length',
        help_text=(
            'Applies to new and changed passwords only; existing passwords are '
            'not invalidated. The policy can be strengthened but not weakened '
            'below eight characters.'
        ),
        group='session',
        minimum=8,
        maximum=128,
    ),

    # --- Data retention ----------------------------------------------------
    Setting(
        key='site_profile_retention_days',
        value_type='int',
        default=SITE_PROFILE_RETENTION_DAYS,
        label='Site profiles (days)',
        help_text='How long profiler runs are kept before the nightly sweep deletes them.',
        group='retention',
        minimum=1,
        maximum=365,
    ),
    Setting(
        key='security_metric_retention_days',
        value_type='int',
        default=SECURITY_METRIC_RETENTION_DAYS,
        label='Security metric snapshots (days)',
        help_text='How long the per-app security dashboard keeps its captured counters.',
        group='retention',
        minimum=1,
        maximum=365,
    ),
    Setting(
        key='traffic_hint_retention_days',
        value_type='int',
        default=TRAFFIC_HINT_RETENTION_DAYS,
        label='Traffic hints (days)',
        help_text=(
            'How long an unvisited traffic hint row is kept. Hints go stale long '
            'before this; the sweep only reclaims space.'
        ),
        group='retention',
        minimum=1,
        maximum=90,
    ),
    Setting(
        key='log_pull_raw_retention_days',
        value_type='int',
        default=LOG_PULL_RAW_RETENTION_DAYS,
        label='Log pull raw rows (days)',
        help_text=(
            'How long the raw log rows behind a pull are kept. These dominate '
            'database size. Must be shorter than the analysis retention below.'
        ),
        group='retention',
        minimum=1,
        maximum=30,
    ),
    Setting(
        key='log_pull_result_retention_days',
        value_type='int',
        default=LOG_PULL_RESULT_RETENTION_DAYS,
        label='Log pull analyses (days)',
        help_text='How long a pull\'s computed analysis is kept after its raw rows go.',
        group='retention',
        minimum=1,
        maximum=365,
    ),
    Setting(
        key='comparison_raw_retention_days',
        value_type='int',
        default=COMPARISON_RAW_RETENTION_DAYS,
        label='Comparison raw rows (days)',
        help_text=(
            'Before/after comparison windows keep their rows longer than an '
            'ad-hoc pull: a comparison is a baseline you come back to.'
        ),
        group='retention',
        minimum=1,
        maximum=90,
    ),

    # --- Email (SMTP) ------------------------------------------------------
    Setting(
        key='mail_server',
        value_type='string',
        default=Config.MAIL_SERVER,
        label='SMTP server',
        help_text='Hostname of the relay used for password resets and scheduled reports.',
        group='mail',
        apply_mode='reinit',
    ),
    Setting(
        key='mail_port',
        value_type='int',
        default=Config.MAIL_PORT,
        label='SMTP port',
        help_text='Usually 587 for STARTTLS or 25 for an unauthenticated local relay.',
        group='mail',
        apply_mode='reinit',
        minimum=1,
        maximum=65535,
    ),
    Setting(
        key='mail_use_tls',
        value_type='bool',
        default=Config.MAIL_USE_TLS,
        label='Use STARTTLS',
        help_text='Negotiate TLS on the SMTP connection.',
        group='mail',
        apply_mode='reinit',
    ),
    Setting(
        key='mail_username',
        value_type='string',
        default=Config.MAIL_USERNAME or '',
        label='SMTP username',
        help_text='Leave empty for a relay that does not authenticate.',
        group='mail',
        apply_mode='reinit',
        allow_empty=True,
    ),
    Setting(
        key='mail_password',
        value_type='encrypted',
        default=Config.MAIL_PASSWORD or '',
        label='SMTP password',
        help_text=(
            'Stored encrypted, like every other credential this portal holds. '
            'Leave the field empty to keep the current password. Rotating '
            'SECRET_KEY makes it undecryptable, as it does stored API keys.'
        ),
        group='mail',
        apply_mode='reinit',
        allow_empty=True,
    ),
    Setting(
        key='mail_default_sender',
        value_type='string',
        default=Config.MAIL_DEFAULT_SENDER,
        label='From address',
        help_text='Envelope sender on every message the portal sends.',
        group='mail',
        apply_mode='reinit',
    ),

    # --- Branding ----------------------------------------------------------
    Setting(
        key='app_name',
        value_type='string',
        default='WaaS Self-Service Portal',
        label='Application name',
        help_text='Shown in the navbar, the page footer and scheduled report emails.',
        group='branding',
    ),
    Setting(
        key='public_base_url',
        value_type='string',
        default=Config.PUBLIC_BASE_URL,
        label='Public base URL',
        help_text=(
            'The name the portal calls itself by in anything that outlives the '
            'request — today, password-reset links. It cannot be derived from '
            'the request, because the WaaS edge rewrites Host and the rewritten '
            'name resolves straight to this origin. Set it to the edge-fronted '
            'name the certificate covers: a wrong value sends recipients around '
            'WaaS protection, with nothing visibly failing.'
        ),
        group='branding',
        config_key='PUBLIC_BASE_URL',
        validator=validate_public_base_url,
    ),

    # --- WaaS API client ---------------------------------------------------
    Setting(
        key='waas_api_timeout',
        value_type='int',
        default=Config.WAAS_API_TIMEOUT,
        label='Request timeout (seconds)',
        help_text=(
            'How long to wait for an upstream WaaS API response. Capped at 120 '
            'to match the gunicorn worker timeout — a longer wait cannot be '
            'honoured, because the worker is killed first.'
        ),
        group='waas_api',
        config_key='WAAS_API_TIMEOUT',
        minimum=5,
        maximum=120,
    ),
    Setting(
        key='waas_api_retry_total',
        value_type='int',
        default=Config.WAAS_API_RETRY_TOTAL,
        label='Retries per request',
        help_text='How many times a failed WaaS API call is retried. Zero disables retries.',
        group='waas_api',
        config_key='WAAS_API_RETRY_TOTAL',
        minimum=0,
        maximum=5,
    ),
]

#: Every administered setting, keyed by storage key.
REGISTRY: dict[str, Setting] = {setting.key: setting for setting in _SETTINGS}
