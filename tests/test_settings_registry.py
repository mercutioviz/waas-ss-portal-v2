"""Tests for the declarative settings registry.

The registry is the single source of truth for what is administered and what
its default is. Eight later pieces of the settings feature read it, so these
tests pin the shape of an entry as much as the values.
"""
import pytest

from app.settings_registry import GROUPS, REGISTRY, Setting


def test_registry_defaults_match_the_constants_they_replace():
    from app import background_tasks as bt
    assert REGISTRY['log_pull_raw_retention_days'].default == bt.LOG_PULL_RAW_RETENTION_DAYS
    assert REGISTRY['comparison_raw_retention_days'].default == bt.COMPARISON_RAW_RETENTION_DAYS
    assert REGISTRY['site_profile_retention_days'].default == bt.SITE_PROFILE_RETENTION_DAYS
    assert REGISTRY['security_metric_retention_days'].default == bt.SECURITY_METRIC_RETENTION_DAYS
    assert REGISTRY['traffic_hint_retention_days'].default == bt.TRAFFIC_HINT_RETENTION_DAYS
    assert REGISTRY['log_pull_result_retention_days'].default == bt.LOG_PULL_RESULT_RETENTION_DAYS


def test_registry_defaults_match_the_config_values_they_replace():
    from config import Config
    assert REGISTRY['waas_api_timeout'].default == Config.WAAS_API_TIMEOUT
    assert REGISTRY['waas_api_retry_total'].default == Config.WAAS_API_RETRY_TOTAL
    assert REGISTRY['public_base_url'].default == Config.PUBLIC_BASE_URL
    assert REGISTRY['mail_server'].default == Config.MAIL_SERVER
    assert REGISTRY['mail_port'].default == Config.MAIL_PORT
    assert REGISTRY['mail_use_tls'].default == Config.MAIL_USE_TLS
    assert REGISTRY['mail_default_sender'].default == Config.MAIL_DEFAULT_SENDER


def test_registry_session_defaults_are_the_spec_values():
    assert REGISTRY['session_lifetime_minutes'].default == 480
    assert REGISTRY['remember_cookie_days'].default == 14
    assert REGISTRY['password_min_length'].minimum == 8
    assert REGISTRY['waas_api_timeout'].maximum == 120


# The fourteen numeric settings and their exact defaults, from the plan's
# Global Constraints.
SPEC_DEFAULTS = {
    'session_lifetime_minutes': 480,
    'session_warning_minutes': 2,
    'remember_cookie_days': 14,
    'lockout_threshold': 5,
    'lockout_duration_minutes': 15,
    'password_min_length': 8,
    'site_profile_retention_days': 30,
    'security_metric_retention_days': 90,
    'traffic_hint_retention_days': 7,
    'log_pull_raw_retention_days': 3,
    'log_pull_result_retention_days': 30,
    'comparison_raw_retention_days': 14,
    'waas_api_timeout': 30,
    'waas_api_retry_total': 1,
}

# The spec's "Validation bounds" table.
SPEC_BOUNDS = {
    'session_lifetime_minutes': (5, 10080),
    'session_warning_minutes': (1, 60),
    'remember_cookie_days': (1, 90),
    'lockout_threshold': (3, 20),
    'lockout_duration_minutes': (1, 1440),
    'password_min_length': (8, 128),
    'site_profile_retention_days': (1, 365),
    'security_metric_retention_days': (1, 365),
    'traffic_hint_retention_days': (1, 90),
    'log_pull_raw_retention_days': (1, 30),
    'log_pull_result_retention_days': (1, 365),
    'comparison_raw_retention_days': (1, 90),
    'waas_api_timeout': (5, 120),
    'waas_api_retry_total': (0, 5),
}


@pytest.mark.parametrize('key,default', sorted(SPEC_DEFAULTS.items()))
def test_numeric_default_is_the_spec_value(key, default):
    assert REGISTRY[key].default == default


@pytest.mark.parametrize('key,bounds', sorted(SPEC_BOUNDS.items()))
def test_numeric_bounds_are_the_spec_values(key, bounds):
    minimum, maximum = bounds
    assert (REGISTRY[key].minimum, REGISTRY[key].maximum) == (minimum, maximum)


def test_every_numeric_setting_is_bounded():
    unbounded = [s.key for s in REGISTRY.values()
                 if s.value_type == 'int' and (s.minimum is None or s.maximum is None)]
    assert unbounded == []


# The settings that back a Flask config key, split by what the sync owes them.
# `settings.sync_to_config` converts these two: they are stored in human units,
# but Flask reads a bare int `PERMANENT_SESSION_LIFETIME` as *seconds* (so
# pushing 480 gives an eight-minute session, not eight hours, and nothing
# errors), and Flask-Login raises on a bare int `REMEMBER_COOKIE_DURATION`.
CONFIG_KEYS_NEEDING_TIMEDELTA = {
    'session_lifetime_minutes': 'PERMANENT_SESSION_LIFETIME',
    'remember_cookie_days': 'REMEMBER_COOKIE_DURATION',
}

# These are pushed into app.config unchanged.
CONFIG_KEYS_PUSHED_DIRECTLY = {
    'waas_api_timeout': 'WAAS_API_TIMEOUT',
    'waas_api_retry_total': 'WAAS_API_RETRY_TOTAL',
    'public_base_url': 'PUBLIC_BASE_URL',
}


def test_config_key_assignments():
    config_keys = {s.key: s.config_key for s in REGISTRY.values() if s.config_key}
    assert config_keys == CONFIG_KEYS_NEEDING_TIMEDELTA | CONFIG_KEYS_PUSHED_DIRECTLY


def test_the_converted_config_keys_are_the_ones_stored_in_human_units():
    # A new config-backed setting must be classified above, not just added:
    # an unconverted time value fails silently rather than loudly.
    assert all(REGISTRY[key].value_type == 'int' and key.rsplit('_', 1)[-1] in ('minutes', 'days')
               for key in CONFIG_KEYS_NEEDING_TIMEDELTA)
    assert not CONFIG_KEYS_NEEDING_TIMEDELTA.keys() & CONFIG_KEYS_PUSHED_DIRECTLY.keys()


def test_the_mail_password_is_the_only_encrypted_setting():
    encrypted = [s.key for s in REGISTRY.values() if s.value_type == 'encrypted']
    assert encrypted == ['mail_password']


def test_groups_are_the_five_in_render_order():
    assert [key for key, _label in GROUPS] == [
        'session', 'retention', 'mail', 'branding', 'waas_api']
    assert all(label for _key, label in GROUPS)


def test_every_setting_belongs_to_a_declared_group():
    declared = {key for key, _label in GROUPS}
    assert {s.group for s in REGISTRY.values()} == declared


def test_every_entry_is_a_setting_filed_under_its_own_key():
    for key, setting in REGISTRY.items():
        assert isinstance(setting, Setting)
        assert setting.key == key


def test_every_setting_is_labelled_and_explained():
    for setting in REGISTRY.values():
        assert setting.label.strip()
        assert setting.help_text.strip()


def test_nothing_in_tier_a_requires_a_restart():
    # The spec's actual constraint. 'live' and 'reinit' both take effect
    # without one; only 'restart' would not, and Tier A has none.
    assert {s.apply_mode for s in REGISTRY.values()} <= {'live', 'reinit'}


def test_the_mail_settings_reinitialise_rather_than_apply_live():
    # Flask-Mail snapshots server/port/credentials into app.extensions['mail']
    # at init_app, so a config change alone never reaches mail.send(). Saving
    # one has to rebuild that state, which is what 'reinit' means.
    by_mode = {key: s.apply_mode for key, s in REGISTRY.items()}
    assert {key for key, mode in by_mode.items() if mode == 'reinit'} == {
        s.key for s in REGISTRY.values() if s.group == 'mail'}
