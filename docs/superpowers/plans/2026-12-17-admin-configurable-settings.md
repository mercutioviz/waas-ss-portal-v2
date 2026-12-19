# Admin-configurable settings (Tier A) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make session/auth policy, data retention, SMTP, branding and WaaS API client tuning editable from the admin dashboard, and fix the two defects that cause unexplained logouts.

**Architecture:** A declarative registry (`app/settings_registry.py`) names every administered setting with its type, default, bounds and optional `config_key`. A cached accessor (`app/settings.py`) reads through `SystemSettings` to that default. One `before_request` loop pushes every `config_key`-backed setting into `app.config`; only SMTP needs a save-time apply hook. The browser derives its session timers from the same administered value instead of holding its own copy.

**Tech Stack:** Python 3.13, Flask 3.1, Flask-SQLAlchemy, Flask-Mail 0.10.0, WTForms, Bootstrap 5.3.3, pytest, plain-node JS tests with a DOM stub.

**Spec:** `docs/superpowers/specs/2026-12-17-admin-configurable-settings-design.md`

## Global Constraints

- Build on the existing `SystemSettings` model (`app/models.py:406-481`). No second store.
- No Alembic migration: `value_type='encrypted'` reuses the existing `value` and `value_type` columns.
- Encryption goes through `app/encryption.py` (`encrypt_value` / `decrypt_value`) and lives in the model, so redaction holds for callers that bypass the accessor.
- One generic `config_key` sync, not a hook per group. Save-time apply hooks only for state `app.config` cannot express — in Tier A, SMTP alone.
- Retention constants in `app/background_tasks.py:15-20,882-890` are **kept** as the registry's declared defaults. `tests/test_traffic_comparison.py:178`, `tests/test_logpull.py:20-21`, `tests/test_security_metric_snapshot.py:10` and `tests/test_traffic_hints.py:13` import them by name and must keep passing untouched.
- Nothing in Tier A requires a restart.
- Extend the existing suite in `tests/`. Do not bootstrap a second one. Python tests: `python -m pytest -q`. JS tests: `node tests/js/test_<name>.js`.
- **Test fixtures are per-file, not shared.** `tests/conftest.py` provides only `app` and `db`. Every test file defines its own `client`, `user` and `logged_in_client` fixtures locally — follow the pattern at `tests/test_account_scope_and_search.py:30-70` (log in by setting `sess['_user_id']` and `sess['_fresh']` via `client.session_transaction()`). Where a task's tests say `logged_in_admin`, that is a locally defined fixture building a `User` with `role='admin'` and logging it in the same way; `admin_required` (`app/routes/admin.py:13-21`) checks `current_user.role != 'admin'`.
- Defaults, exactly: `session_lifetime_minutes` 480, `session_warning_minutes` 2, `remember_cookie_days` 14, `lockout_threshold` 5, `lockout_duration_minutes` 15, `password_min_length` 8, `site_profile_retention_days` 30, `security_metric_retention_days` 90, `traffic_hint_retention_days` 7, `log_pull_raw_retention_days` 3, `log_pull_result_retention_days` 30, `comparison_raw_retention_days` 14, `waas_api_timeout` 30, `waas_api_retry_total` 1.
- Bounds, exactly: see the spec's "Validation bounds" table. `password_min_length` floors at 8. `waas_api_timeout` caps at 120.
- Commit style matches the repo: imperative subject, no conventional-commit prefix. End each commit message with `Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>`.

## Review Focus

Five failure modes the spec implies but that no task's happy-path tests exercise. Each has a test assigned to the task that owns the code.

1. **An encrypted value that no longer decrypts** (SECRET_KEY rotated). The sync hook runs on every request — a raised `InvalidToken` there would take the whole portal down. Must fall back to the registry default and log. *(Task 1)*
2. **A stored value that is out of bounds or the wrong type** (hand-edited DB, or a bound tightened in a later release). Must fall back to the default rather than propagate a `ValueError` into `app.config`. *(Task 2)*
3. **A test email against an unreachable relay.** Must flash the failure and re-render, not return a 500. *(Task 7)*
4. **An orphan row** whose key is no longer in the registry. The settings page must render and the sync must ignore it. *(Task 2)*
5. **An empty SMTP password field on submit.** Must mean "leave unchanged", not "store an empty value" — `encrypt_value('')` returns `None`, which would otherwise silently wipe a working password. *(Task 9)*

---

## File Structure

**Create**
- `app/settings_registry.py` — declarative definitions; no I/O, no Flask imports beyond lazy ones.
- `app/settings.py` — cached accessor, `get` / `set` / `sync_to_config` / `apply_hooks`.
- `app/templates/admin/settings.html` — grouped settings form.
- `tests/test_settings_registry.py`, `tests/test_settings_accessor.py`, `tests/test_settings_admin.py`, `tests/test_session_policy.py`
- `tests/js/test_session_timers.js`

**Modify**
- `app/models.py` — `value_type='encrypted'` in `SystemSettings`.
- `app/__init__.py` — sync hook, branding context processor.
- `app/static/js/app.js:213-262` — derive timers from injected values, throttled keepalive.
- `app/templates/base.html:18` — inject session values; nav entry; command-palette entry.
- `app/routes/auth.py:24-36` — lockout reads settings.
- `app/forms.py` — password minimum moves to `__init__`.
- `app/background_tasks.py` — cleanup functions read settings.
- `app/routes/admin.py` — settings route, test-email route.
- `app/templates/admin/storage.html:67` — display administered retention.

---

### Task 1: Encrypted value type on `SystemSettings`

**Files:**
- Modify: `app/models.py:406-481`
- Test: `tests/test_settings_accessor.py`

**Interfaces:**
- Produces: `SystemSettings.set_setting(key, value, value_type='encrypted', ...)` stores ciphertext; `SystemSettings.get_setting(key, default=None)` returns plaintext; `SystemSettings.get_all_settings()` returns the string `'********'` for encrypted entries. A value that fails to decrypt causes `get_setting` to return `default`.
- Consumes: `app.encryption.encrypt_value` / `decrypt_value`.

- [ ] **Step 1: Write the failing tests**

```python
def test_encrypted_setting_round_trips(app, db):
    with app.app_context():
        SystemSettings.set_setting('mail_password', 's3cret', value_type='encrypted')
        assert SystemSettings.get_setting('mail_password') == 's3cret'

def test_encrypted_value_is_not_stored_in_plaintext(app, db):
    with app.app_context():
        SystemSettings.set_setting('mail_password', 's3cret', value_type='encrypted')
        row = SystemSettings.query.filter_by(key='mail_password').first()
        assert 's3cret' not in row.value

def test_get_all_settings_redacts_encrypted(app, db):
    with app.app_context():
        SystemSettings.set_setting('mail_password', 's3cret', value_type='encrypted')
        assert SystemSettings.get_all_settings()['mail_password'] == '********'

def test_undecryptable_value_returns_default(app, db):
    # Review Focus 1: SECRET_KEY rotated out from under a stored secret.
    with app.app_context():
        SystemSettings.set_setting('mail_password', 's3cret', value_type='encrypted')
        app.config['SECRET_KEY'] = 'a-different-key'
        assert SystemSettings.get_setting('mail_password', default='fallback') == 'fallback'
```

- [ ] **Step 2: Run them to verify they fail**

Run: `python -m pytest tests/test_settings_accessor.py -q`
Expected: FAIL — encrypted values stored and returned verbatim.

- [ ] **Step 3: Add the `encrypted` branch to the three static methods in `app/models.py`**

`set_setting` encrypts before storing; `get_setting` decrypts, catching `cryptography.fernet.InvalidToken` and returning `default` after `logger.warning`; `get_all_settings` returns `'********'` without decrypting. Define the sentinel as a module-level constant `REDACTED = '********'` so tests and templates share it.

- [ ] **Step 4: Run the tests to verify they pass**

Run: `python -m pytest tests/test_settings_accessor.py -q`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add app/models.py tests/test_settings_accessor.py
git commit -m "Add an encrypted value type to SystemSettings"
```

---

### Task 2: Settings registry and cached accessor

**Files:**
- Create: `app/settings_registry.py`, `app/settings.py`
- Test: `tests/test_settings_registry.py`, `tests/test_settings_accessor.py`

**Interfaces:**
- Produces:
  - `settings_registry.Setting` — dataclass with fields `key: str`, `value_type: str`, `default: Any`, `label: str`, `help_text: str`, `group: str`, `config_key: str | None = None`, `minimum: int | None = None`, `maximum: int | None = None`, `apply_mode: str = 'live'`.
  - `settings_registry.REGISTRY: dict[str, Setting]` — all 14 settings from Global Constraints, in five groups: `session`, `retention`, `mail`, `branding`, `waas_api`.
  - `settings_registry.GROUPS: list[tuple[str, str]]` — group key and display label, in render order.
  - `settings.get(key) -> Any` — raises `KeyError` for an unregistered key.
  - `settings.set(key, value, user_id=None) -> None` — writes, clears cache, returns nothing.
  - `settings.clear_cache(app=None) -> None`.
- Consumes: Task 1's `SystemSettings` methods.

Registry defaults reference the existing constants rather than copying the numbers: import `SITE_PROFILE_RETENTION_DAYS`, `SECURITY_METRIC_RETENTION_DAYS`, `TRAFFIC_HINT_RETENTION_DAYS`, `LOG_PULL_RAW_RETENTION_DAYS`, `LOG_PULL_RESULT_RETENTION_DAYS`, `COMPARISON_RAW_RETENTION_DAYS` from `app.background_tasks`, and the `MAIL_*` / `WAAS_API_*` / `PUBLIC_BASE_URL` defaults from `config.Config`. Import them lazily inside a function if a module-level import would be circular.

- [ ] **Step 1: Write the failing tests**

```python
def test_registry_defaults_match_the_constants_they_replace():
    from app import background_tasks as bt
    assert REGISTRY['log_pull_raw_retention_days'].default == bt.LOG_PULL_RAW_RETENTION_DAYS
    assert REGISTRY['comparison_raw_retention_days'].default == bt.COMPARISON_RAW_RETENTION_DAYS

def test_registry_session_defaults_are_the_spec_values():
    assert REGISTRY['session_lifetime_minutes'].default == 480
    assert REGISTRY['remember_cookie_days'].default == 14
    assert REGISTRY['password_min_length'].minimum == 8
    assert REGISTRY['waas_api_timeout'].maximum == 120

def test_get_returns_default_when_unset(app):
    with app.app_context():
        assert settings.get('session_lifetime_minutes') == 480

def test_set_then_get_returns_new_value(app, db):
    with app.app_context():
        settings.set('session_lifetime_minutes', 120)
        assert settings.get('session_lifetime_minutes') == 120

def test_get_rejects_an_unregistered_key(app):
    with app.app_context():
        with pytest.raises(KeyError):
            settings.get('not_a_setting')

def test_out_of_bounds_stored_value_falls_back_to_default(app, db):
    # Review Focus 2: hand-edited DB, or a bound tightened in a later release.
    with app.app_context():
        SystemSettings.set_setting('session_lifetime_minutes', 999999, value_type='int')
        settings.clear_cache(app)
        assert settings.get('session_lifetime_minutes') == 480

def test_non_numeric_stored_value_falls_back_to_default(app, db):
    with app.app_context():
        SystemSettings.set_setting('waas_api_timeout', 'abc', value_type='string')
        settings.clear_cache(app)
        assert settings.get('waas_api_timeout') == 30

def test_orphan_row_is_ignored(app, db):
    # Review Focus 4: a key removed from the registry in a later release.
    with app.app_context():
        SystemSettings.set_setting('retired_setting', 'x', value_type='string')
        assert 'retired_setting' not in settings.all_effective()

def test_cache_is_isolated_between_app_instances(app, db):
    ...  # set in `app`, assert a second create_app('testing') sees the default
```

- [ ] **Step 2: Run them to verify they fail**

Run: `python -m pytest tests/test_settings_registry.py tests/test_settings_accessor.py -q`
Expected: FAIL — `app.settings_registry` does not exist.

- [ ] **Step 3: Implement the registry and accessor**

Cache lives in `app.extensions['settings_cache']` (a plain dict), so each test app is isolated. `get` resolves cache → `SystemSettings.get_setting` → registry default, coercing to the registry's type and validating against `minimum`/`maximum`; on `ValueError`/`TypeError` or an out-of-range value it logs a warning and returns the default. Add `settings.all_effective() -> dict[str, Any]` returning every registered key's effective value, encrypted ones redacted — the settings page and the orphan test both use it.

- [ ] **Step 4: Run the tests to verify they pass**

Run: `python -m pytest tests/test_settings_registry.py tests/test_settings_accessor.py -q`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add app/settings_registry.py app/settings.py tests/test_settings_registry.py tests/test_settings_accessor.py
git commit -m "Add the settings registry and its cached accessor"
```

---

### Task 3: Generic `config_key` sync

**Files:**
- Modify: `app/__init__.py` (new `before_request`, registered beside `resolve_current_account` at `:283`)
- Test: `tests/test_settings_accessor.py`

**Interfaces:**
- Produces: `settings.sync_to_config(app) -> None` — for every registry entry with a `config_key`, writes the effective value into `app.config`. `session_lifetime_minutes` and `remember_cookie_days` are converted to `timedelta` on the way in.
- Consumes: Task 2's `settings.get`.

`config_key` assignments: `session_lifetime_minutes` → `PERMANENT_SESSION_LIFETIME`, `remember_cookie_days` → `REMEMBER_COOKIE_DURATION`, `waas_api_timeout` → `WAAS_API_TIMEOUT`, `waas_api_retry_total` → `WAAS_API_RETRY_TOTAL`, `public_base_url` → `PUBLIC_BASE_URL`.

- [ ] **Step 1: Write the failing tests**

```python
def test_sync_applies_session_lifetime_as_timedelta(app, db):
    with app.app_context():
        settings.set('session_lifetime_minutes', 90)
        settings.sync_to_config(app)
        assert app.config['PERMANENT_SESSION_LIFETIME'] == timedelta(minutes=90)

def test_sync_applies_remember_cookie_duration(app, db):
    ...  # settings.set('remember_cookie_days', 3) -> timedelta(days=3)

def test_waas_client_picks_up_the_administered_timeout(app, db, monkeypatch):
    # The case an earlier draft got wrong: written to the DB, never read.
    with app.app_context():
        settings.set('waas_api_timeout', 55)
        settings.sync_to_config(app)
        client = WaasClient(api_key='k')
        assert client.default_timeout == 55

def test_hook_runs_on_a_request(client, db):
    # Drive it through a real request rather than calling sync directly.
    ...  # set lifetime, GET '/auth/login', assert app.config reflects it
```

- [ ] **Step 2: Run them to verify they fail**

Run: `python -m pytest tests/test_settings_accessor.py -q -k sync or waas_client`
Expected: FAIL — `sync_to_config` not defined.

- [ ] **Step 3: Implement `sync_to_config(app)` and register the hook**

Register as `@app.before_request` next to `resolve_current_account` (`app/__init__.py:283`), returning early for `request.endpoint == 'static'` as that hook does. Call `sync_to_config` once at the end of `create_app()` too, so a `WaasClient` built outside a request (scheduler jobs) sees administered values — that call must be wrapped in `with app.app_context():`, since `settings.get` needs one. Import `app.settings` *inside* `create_app()`, never at module scope: `app.settings_registry` imports `app.background_tasks`, which does `from app import db`.

- [ ] **Step 4: Run the tests to verify they pass**

Run: `python -m pytest tests/test_settings_accessor.py -q`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add app/__init__.py app/settings.py tests/test_settings_accessor.py
git commit -m "Push config-backed settings into app.config each request"
```

---

### Task 4: Session timers derive from the administered values

**Files:**
- Modify: `app/templates/base.html:18`, `app/static/js/app.js:213-262`
- Test: `tests/test_session_policy.py`, `tests/js/test_session_timers.js`

**Interfaces:**
- Produces: `<body>` carries `data-session-lifetime-minutes` and `data-session-warning-minutes` when authenticated. `app.js` reads both; no `WARNING_MS` / `LOGOUT_MS` literals remain.
- Produces: the existing `inject_version` context processor (`app/__init__.py:262-268`) also returns `session_lifetime_minutes` and `session_warning_minutes`. Task 8 extends the same dict with `app_name` rather than adding a second processor.
- Consumes: Task 2's `settings.get`.

Behaviour changes in `app.js`: timers computed from the attributes; the activity listener calls a keepalive throttled to at most once per 60 seconds (currently it only resets local timers); the "Continue Session" button keeps its existing unthrottled `keepAlive`.

- [ ] **Step 1: Write the failing tests**

```python
def test_body_carries_the_administered_session_values(logged_in_client, db):
    settings.set('session_lifetime_minutes', 123)
    html = client.get('/').get_data(as_text=True)
    assert 'data-session-lifetime-minutes="123"' in html

def test_session_attributes_absent_when_anonymous(client, db):
    html = client.get('/auth/login').get_data(as_text=True)
    assert 'data-session-lifetime-minutes' not in html

def test_app_js_has_no_hardcoded_timeout_literals():
    src = Path('app/static/js/app.js').read_text()
    assert 'WARNING_MS = 28' not in src and 'LOGOUT_MS = 30' not in src
```

```javascript
// tests/js/test_session_timers.js, following tests/js/test_filter_select.js
test('timers come from the body data attributes', ...)        // 480/2 -> 478min, 480min
test('activity sends at most one keepalive per 60s', ...)     // many mousemoves -> 1 fetch
test('activity still resets the local warning timer', ...)
test('missing attributes fall back to 30 and 2', ...)         // anonymous or stale cache
```

- [ ] **Step 2: Run them to verify they fail**

Run: `python -m pytest tests/test_session_policy.py -q` and `node tests/js/test_session_timers.js`
Expected: FAIL — attributes absent, literals present.

- [ ] **Step 3: Implement the injection and the JS changes**

Extend `inject_version` (`app/__init__.py:262-268`) to add the two values to the dict it already returns. In `base.html:18`, add the two attributes inside the existing `{% if current_user.is_authenticated %}` block. In `app.js`, replace the two constants with values parsed from `document.body.dataset`, and add the 60-second throttle around a `keepAlive()` call in the activity listener.

- [ ] **Step 4: Run both suites to verify they pass**

Run: `python -m pytest tests/test_session_policy.py -q` and `node tests/js/test_session_timers.js`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add app/templates/base.html app/static/js/app.js tests/test_session_policy.py tests/js/test_session_timers.js
git commit -m "Derive the session timers from the administered lifetime

The browser held its own copy of the 30-minute timeout, so changing the
server value silently left the two disagreeing. Activity also reset the
local timer without telling the server, which let a session die with the
warning modal never shown."
```

---

### Task 5: Lockout and password policy read settings

**Files:**
- Modify: `app/routes/auth.py:24-36`, `app/forms.py:51,106,216,267`
- Test: `tests/test_session_policy.py`

**Interfaces:**
- Produces: `RegistrationForm`, `ChangePasswordForm`, `UserCreateForm`, `UserEditForm` each enforce `settings.get('password_min_length')`.
- Consumes: Task 2's `settings.get`.

The four `Length(min=8, ...)` validators bind at class-definition time, so each form's `__init__` must append the length validator to the field's `validators` list after `super().__init__()`. Keep the existing user-facing message, parameterised on the configured minimum.

- [ ] **Step 1: Write the failing tests**

```python
def test_lockout_threshold_is_administered(client, db, user):
    settings.set('lockout_threshold', 3)   # 3 is the registered minimum; 2 would fall back to the default
    ...  # three bad passwords, assert the fourth attempt is refused as locked

def test_lockout_duration_is_administered(client, db, user):
    settings.set('lockout_duration_minutes', 1)
    ...  # assert a lockout older than a minute lets the user in again

def test_password_minimum_is_administered(app, db):
    settings.set('password_min_length', 12)
    with app.test_request_context(method='POST', data={...'password': 'short1234'...}):
        form = ChangePasswordForm()
        assert not form.validate()

def test_password_minimum_cannot_be_set_below_eight():
    assert REGISTRY['password_min_length'].minimum == 8
```

- [ ] **Step 2: Run them to verify they fail**

Run: `python -m pytest tests/test_session_policy.py -q`
Expected: FAIL — literals still in force.

- [ ] **Step 3: Replace the literals**

`auth.py:25-26` reads `settings.get('lockout_threshold')` and `settings.get('lockout_duration_minutes')`. Each of the four forms gains an `__init__` that appends `Length(min=settings.get('password_min_length'), message=...)`.

- [ ] **Step 4: Run the tests and the full auth suite**

Run: `python -m pytest tests/test_session_policy.py tests/test_auth.py -q`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add app/routes/auth.py app/forms.py tests/test_session_policy.py
git commit -m "Read the lockout and password policy from settings"
```

---

### Task 6: Retention sweeps read settings

**Files:**
- Modify: `app/background_tasks.py` (five cleanup functions and the `raw_expires_at` write at `:930`), `app/templates/admin/storage.html:67`, `app/routes/admin.py:225-249`
- Test: `tests/test_settings_admin.py`

**Interfaces:**
- Consumes: Task 2's `settings.get`.
- The six module constants stay exactly where they are. Only the *readers* change.

- [ ] **Step 1: Write the failing tests**

```python
def test_site_profile_cleanup_honours_the_setting(app, db):
    settings.set('site_profile_retention_days', 1)
    ...  # a 2-day-old SiteProfile is deleted, a 12-hour-old one is not

def test_log_pull_raw_expiry_honours_the_setting(app, db):
    settings.set('log_pull_raw_retention_days', 9)
    ...  # assert raw_expires_at lands ~9 days out

def test_storage_page_shows_administered_retention(client, db, logged_in_admin):
    settings.set('log_pull_result_retention_days', 45)
    assert '45' in client.get('/admin/storage').get_data(as_text=True)
```

- [ ] **Step 2: Run them to verify they fail**

Run: `python -m pytest tests/test_settings_admin.py -q`
Expected: FAIL — constants still read directly.

- [ ] **Step 3: Swap the five cleanup functions and the storage view to `settings.get`**

Each cleanup function already opens `with app.app_context():`, so `settings.get` is safe inside. Keep the log lines, interpolating the administered value.

- [ ] **Step 4: Run the new tests and the four suites that import the constants**

Run: `python -m pytest tests/test_settings_admin.py tests/test_logpull.py tests/test_traffic_hints.py tests/test_security_metric_snapshot.py tests/test_traffic_comparison.py -q`
Expected: PASS — the four existing files unchanged.

- [ ] **Step 5: Commit**

```bash
git add app/background_tasks.py app/routes/admin.py app/templates/admin/storage.html tests/test_settings_admin.py
git commit -m "Read retention windows from settings"
```

---

### Task 7: SMTP settings, apply hook and test email

**Files:**
- Modify: `app/settings.py` (apply hook), `app/routes/admin.py` (test-email route)
- Test: `tests/test_settings_admin.py`

**Interfaces:**
- Produces: `settings.apply_mail_config(app) -> None` — copies the six `mail_*` settings into `app.config['MAIL_*']` and calls `mail.init_app(app)` to rebuild `app.extensions['mail']`. Registered as the `mail` group's apply hook, invoked by `settings.set`.
- Produces: `POST /admin/settings/test-email` — sends to `current_user.email`, flashes success or the exception text, redirects to `/admin/settings`.

Flask-Mail 0.10.0 snapshots config at `init_app` into `app.extensions['mail']`; re-calling it is idempotent (it overwrites the entry), so this is the supported way to apply a change live.

- [ ] **Step 1: Write the failing tests**

```python
def test_saving_mail_settings_rebuilds_the_mail_state(app, db):
    with app.app_context():
        settings.set('mail_server', 'smtp.example.net')
        assert app.extensions['mail'].server == 'smtp.example.net'

def test_mail_password_is_stored_encrypted(app, db):
    with app.app_context():
        settings.set('mail_password', 'hunter2')
        row = SystemSettings.query.filter_by(key='mail_password').first()
        assert 'hunter2' not in row.value

def test_test_email_reports_failure_without_a_500(client, db, logged_in_admin, monkeypatch):
    # Review Focus 3: unreachable relay.
    monkeypatch.setattr('app.mail.send', raises_oserror)
    resp = client.post('/admin/settings/test-email', follow_redirects=True)
    assert resp.status_code == 200
    assert 'Could not send' in resp.get_data(as_text=True)

def test_test_email_requires_admin(client, db, logged_in_client):
    ...  # role='user' POST redirects, no send attempted

def test_test_email_rejects_get(client, db, logged_in_admin):
    assert client.get('/admin/settings/test-email').status_code == 405
```

- [ ] **Step 2: Run them to verify they fail**

Run: `python -m pytest tests/test_settings_admin.py -q`
Expected: FAIL — no apply hook, no route.

- [ ] **Step 3: Implement the apply hook and the route**

Wrap the send in `try/except Exception` and flash `str(exc)`; a relay failure is operational, not a bug. Write an `AuditLog` entry with action `settings_test_email` recording the recipient.

- [ ] **Step 4: Run the tests to verify they pass**

Run: `python -m pytest tests/test_settings_admin.py -q`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add app/settings.py app/routes/admin.py tests/test_settings_admin.py
git commit -m "Administer SMTP settings, with an encrypted password and a test send"
```

---

### Task 8: Branding and `public_base_url`

**Files:**
- Modify: `app/__init__.py:262-268` (context processor), `app/settings_registry.py` (validator reference)
- Test: `tests/test_settings_admin.py`

**Interfaces:**
- Produces: `settings_registry.validate_public_base_url(value) -> None` — raises `ValueError` unless the value parses as an absolute `https` URL with a host and no path, query or fragment.
- Produces: templates receive `app_name` from settings via the existing `inject_version` context processor (extend it rather than adding a second one).

- [ ] **Step 1: Write the failing tests**

```python
@pytest.mark.parametrize('bad', [
    'http://portal.waaslab.com',        # not https
    'portal.waaslab.com',               # not absolute
    'https://portal.waaslab.com/x',     # has a path
    '', 'https://',
])
def test_public_base_url_rejects(bad):
    with pytest.raises(ValueError):
        validate_public_base_url(bad)

def test_public_base_url_accepts_the_current_default():
    validate_public_base_url('https://v2.ssportal.waaslab.com')

def test_app_name_renders_from_settings(logged_in_client, db):
    settings.set('app_name', 'Lab Portal')
    assert 'Lab Portal' in logged_in_client.get('/').get_data(as_text=True)
```

- [ ] **Step 2: Run them to verify they fail**

Run: `python -m pytest tests/test_settings_admin.py -q -k public_base_url or app_name`
Expected: FAIL — validator and injection absent.

- [ ] **Step 3: Implement the validator and extend `inject_version`**

Use `urllib.parse.urlsplit`. `app_name` joins the dict `inject_version` already returns.

- [ ] **Step 4: Run the tests to verify they pass**

Run: `python -m pytest tests/test_settings_admin.py -q`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add app/__init__.py app/settings_registry.py tests/test_settings_admin.py
git commit -m "Administer the app name and public base URL"
```

---

### Task 9: Settings form with bounds and cross-field rules

**Files:**
- Modify: `app/forms.py`
- Test: `tests/test_settings_admin.py`

**Interfaces:**
- Produces: `SystemSettingsForm(FlaskForm)` — fields built from `REGISTRY` at `__init__` time, one per setting, typed by `value_type`. Exposes `changed_values() -> dict[str, Any]` returning only fields whose submitted value differs from the current effective value.
- Consumes: Tasks 2 and 8.

Validation: each numeric field gets `NumberRange(min=setting.minimum, max=setting.maximum)`; `public_base_url` gets `validate_public_base_url`; two cross-field rules in `validate()` — `session_warning_minutes < session_lifetime_minutes`, and `log_pull_raw_retention_days < log_pull_result_retention_days`. The `mail_password` field renders empty and an empty submission means "unchanged".

- [ ] **Step 1: Write the failing tests**

```python
def test_rejects_warning_not_less_than_lifetime(app):
    ...  # lifetime=30, warning=30 -> validate() False, error on session_warning_minutes

def test_rejects_raw_retention_not_less_than_result_retention(app):
    ...  # raw=30, result=30 -> validate() False

def test_rejects_out_of_range_values(app):
    ...  # session_lifetime_minutes=99999 and waas_api_timeout=500 both rejected

def test_rejects_password_minimum_below_eight(app):
    ...  # password_min_length=4 rejected

def test_empty_mail_password_means_unchanged(app, db):
    # Review Focus 5: an empty submit must not wipe a working password.
    settings.set('mail_password', 'hunter2')
    ...  # submit the form with mail_password='' -> 'mail_password' not in changed_values()

def test_changed_values_returns_only_what_changed(app, db):
    ...  # submit all defaults but one -> exactly one key returned
```

- [ ] **Step 2: Run them to verify they fail**

Run: `python -m pytest tests/test_settings_admin.py -q -k SystemSettingsForm or changed_values`
Expected: FAIL — form does not exist.

- [ ] **Step 3: Implement `SystemSettingsForm`**

Build fields dynamically in `__init__` by iterating `REGISTRY`, since the set is data-driven. Map `value_type` to field class: `int` → `IntegerField`, `bool` → `BooleanField`, `encrypted` → `PasswordField`, otherwise `StringField`.

- [ ] **Step 4: Run the tests to verify they pass**

Run: `python -m pytest tests/test_settings_admin.py -q`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add app/forms.py tests/test_settings_admin.py
git commit -m "Add the settings form, with bounds and cross-field rules"
```

---

### Task 10: Admin settings page

**Files:**
- Create: `app/templates/admin/settings.html`
- Modify: `app/routes/admin.py`, `app/templates/base.html:255-257,402-405`
- Test: `tests/test_settings_admin.py`

**Interfaces:**
- Produces: `GET`/`POST /admin/settings`, `@login_required` + `@admin_required`, mirroring the existing routes in `app/routes/admin.py`.
- Consumes: Tasks 2, 7, 8 and 9.

On POST: validate, write each key from `changed_values()` through `settings.set`, and write one `AuditLog` per changed key with action `settings_update`, `resource_type='setting'`, and details naming the key and old → new value. For encrypted settings the details record that the key changed without either value. Template follows the card conventions of `admin/storage.html`, one card per group, each field showing its default and an apply-mode badge, with a per-setting reset-to-default control.

- [ ] **Step 1: Write the failing tests**

```python
def test_settings_page_requires_admin(client, db, logged_in_client):
    assert client.get('/admin/settings').status_code in (302, 403)

def test_post_persists_a_changed_value(client, db, logged_in_admin):
    client.post('/admin/settings', data={...'session_lifetime_minutes': '120'...})
    assert settings.get('session_lifetime_minutes') == 120

def test_post_writes_one_audit_entry_per_changed_key(client, db, logged_in_admin):
    ...  # change two settings, assert exactly two settings_update rows

def test_audit_entry_redacts_encrypted_values(client, db, logged_in_admin):
    ...  # change mail_password, assert the plaintext appears in no AuditLog.details

def test_page_renders_with_an_orphan_row_present(client, db, logged_in_admin):
    # Review Focus 4, at the page level.
    SystemSettings.set_setting('retired_setting', 'x', value_type='string')
    assert client.get('/admin/settings').status_code == 200

def test_invalid_submission_rerenders_without_persisting(client, db, logged_in_admin):
    ...  # warning >= lifetime -> 200, settings unchanged
```

- [ ] **Step 2: Run them to verify they fail**

Run: `python -m pytest tests/test_settings_admin.py -q`
Expected: FAIL — route does not exist.

- [ ] **Step 3: Implement the route, template and navigation**

Add the dropdown entry in `base.html` beside Storage (`:255-257`) and the command-palette entry beside the others (`:402-405`).

- [ ] **Step 4: Run the whole suite**

Run: `python -m pytest -q` (about three and a half minutes) and `node tests/js/test_session_timers.js`
Expected: PASS, no regressions.

- [ ] **Step 5: Commit**

```bash
git add app/routes/admin.py app/templates/admin/settings.html app/templates/base.html tests/test_settings_admin.py
git commit -m "Add the admin settings page"
```

---

### Task 11: Documentation

**Files:**
- Modify: `CLAUDE.md`, `CHANGELOG.md`

- [ ] **Step 1: Update both**

`CLAUDE.md` gains a short "Administered settings" note under Architecture: the registry is the source of truth, values live in `system_settings`, the SMTP password is Fernet-encrypted and so joins the credentials that a `SECRET_KEY` rotation would orphan. Add that last point to the existing `SECRET_KEY` warning in the Paths & names table. `CHANGELOG.md` gains an entry covering the settings page, the eight-hour default, the remember-cookie change from 365 to 14 days, and the two session defects fixed.

- [ ] **Step 2: Commit**

```bash
git add CLAUDE.md CHANGELOG.md
git commit -m "Document the administered settings"
```
