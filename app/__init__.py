import os
import logging
from flask import Flask, render_template, request, session, g
from flask_sqlalchemy import SQLAlchemy
from flask_migrate import Migrate
from flask_login import LoginManager, current_user
from flask_babel import Babel
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_mail import Mail
from flask_apscheduler import APScheduler
from flask_socketio import SocketIO
from werkzeug.middleware.proxy_fix import ProxyFix
from app.public_url import relative_location
from config import config
from datetime import datetime, timezone as dt_timezone

# Initialize extensions
db = SQLAlchemy()
migrate = Migrate()
login_manager = LoginManager()
babel = Babel()
limiter = Limiter(key_func=get_remote_address, default_limits=["60 per minute"], storage_uri="memory://")
mail = Mail()
scheduler = APScheduler()
socketio = SocketIO()

# Set by gunicorn.conf.py, which the arbiter loads before it preloads the app.
SCHEDULER_DEFER_ENV = 'WAAS_SCHEDULER_DEFERRED'

#: The administered settings `inject_version` puts in every template context.
#: Named here rather than inline so the degrade path below cannot fall out of
#: step with the read path above it.
_TEMPLATE_SETTING_KEYS = (
    'session_lifetime_minutes',
    'session_warning_minutes',
    'app_name',
)


def scheduler_start_is_deferred():
    """True when this process must register jobs but not start the scheduler.

    Under gunicorn, ``preload_app = True`` means ``create_app()`` runs in the
    *arbiter*, before fork. The gevent worker class monkey-patches threading
    before that, so APScheduler's background thread is really a greenlet --
    and greenlets live in process memory, so ``fork()`` hands the worker a
    live copy. Starting here would leave a running scheduler in both
    processes and fire every job twice.

    Only an explicit "1" defers: a stray value must not leave a deployment
    with no scheduler at all, which is the quieter and worse failure.
    """
    return os.environ.get(SCHEDULER_DEFER_ENV) == '1'


def start_scheduler_in_worker():
    """Start the scheduler that ``create_app()`` registered.

    Returns True if this call started it, False if there was nothing to do.

    Called from gunicorn's ``post_worker_init`` hook. That hook, not
    ``post_fork``: gunicorn runs ``post_fork`` before
    ``GeventWorker.init_process()`` calls ``hub.reinit()``, so a greenlet
    spawned there would bind to the stale pre-fork hub.

    A no-op when there is nothing to start, so it can't break worker boot.
    """
    if getattr(scheduler, 'app', None) is None:
        # create_app() skipped the scheduler block (TESTING, or the debug
        # reloader's first process). Nothing was registered.
        return False
    if scheduler.running:
        return False
    scheduler.start()
    return True


def get_locale():
    """Select locale: user preference → session → Accept-Language header → default."""
    supported = config.get('default', config['default']).BABEL_SUPPORTED_LOCALES

    # Check authenticated user's stored preference
    if current_user and hasattr(current_user, 'locale') and getattr(current_user, 'is_authenticated', False):
        user_locale = getattr(current_user, 'locale', None)
        if user_locale and user_locale in supported:
            return user_locale

    # Check session
    sess_locale = session.get('locale')
    if sess_locale and sess_locale in supported:
        return sess_locale

    # Fall back to browser Accept-Language
    return request.accept_languages.best_match(supported, default='en')


def get_theme():
    """Select theme: user preference -> session -> default 'light'."""
    if current_user and hasattr(current_user, 'theme') and getattr(current_user, 'is_authenticated', False):
        user_theme = getattr(current_user, 'theme', None)
        if user_theme in ('light', 'dark'):
            return user_theme
    sess_theme = session.get('theme')
    if sess_theme in ('light', 'dark'):
        return sess_theme
    return 'light'


def create_app(config_name='default'):
    """Application factory pattern"""
    app = Flask(__name__)
    app.config.from_object(config[config_name])

    # Trust the nginx reverse proxy headers
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

    # Configure logging - ensure WaaS API client logs are visible
    logging.basicConfig(level=logging.DEBUG if app.debug else logging.INFO)
    # The WaaS client logs request/response detail at DEBUG, including full
    # headers and the first 500 characters of every response body — which on a
    # log-pull means real customer traffic rows, at hundreds of requests per
    # minute. That was 72% of an 86 MB stderr log. INFO keeps the one-line
    # per-call record and drops the payloads; raise to DEBUG only while
    # actively debugging the client, and lower it again afterwards.
    waas_logger = logging.getLogger('app.waas_client')
    waas_logger.setLevel(logging.DEBUG if app.debug else logging.INFO)

    # Initialize config-specific setup
    config[config_name].init_app(app)

    # Initialize extensions with app
    db.init_app(app)
    # render_as_batch=True enables SQLite ALTER TABLE via copy-and-swap; required
    # for any column drop/type-change migration on our SQLite portal DB.
    migrate.init_app(app, db, render_as_batch=True)
    login_manager.init_app(app)
    babel.init_app(app, locale_selector=get_locale)
    limiter.init_app(app)
    mail.init_app(app)
    socketio.init_app(app, async_mode='gevent', cors_allowed_origins='*')

    # Configure Flask-Login
    from flask_babel import lazy_gettext as _l
    login_manager.login_view = 'auth.login'
    login_manager.login_message = _l('Please log in to access this page.')
    login_manager.login_message_category = 'info'

    @login_manager.user_loader
    def load_user(user_id):
        """Load user by ID for Flask-Login"""
        from app.models import User
        return db.session.get(User, int(user_id))

    # Register custom template filters
    @app.template_filter('datetime_format')
    def datetime_format(value, fmt='%Y-%m-%d %H:%M:%S'):
        """Format a datetime object"""
        if value is None:
            return 'N/A'
        if isinstance(value, str):
            try:
                value = datetime.fromisoformat(value)
            except ValueError:
                return value
        return value.strftime(fmt)

    @app.template_filter('filesizeformat')
    def filesizeformat(bytes_val):
        """Format file size in human-readable format"""
        try:
            bytes_val = float(bytes_val)
            if bytes_val < 1024:
                return f"{bytes_val:.0f} B"
            elif bytes_val < 1024 * 1024:
                return f"{bytes_val / 1024:.1f} KB"
            elif bytes_val < 1024 * 1024 * 1024:
                return f"{bytes_val / (1024 * 1024):.1f} MB"
            else:
                return f"{bytes_val / (1024 * 1024 * 1024):.1f} GB"
        except (ValueError, TypeError):
            return '0 B'

    @app.template_filter('epoch_ms')
    def epoch_ms_format(value, fmt='%Y-%m-%d %H:%M:%S'):
        """Convert epoch milliseconds to human-readable datetime string.

        WaaS API returns timestamps as epoch milliseconds (e.g. 1772472596562).
        """
        if value is None:
            return 'N/A'
        try:
            epoch_ms = int(value)
            epoch_s = epoch_ms / 1000.0
            dt = datetime.utcfromtimestamp(epoch_s)
            return dt.strftime(fmt)
        except (ValueError, TypeError, OSError):
            return str(value)

    @app.template_filter('epoch_s')
    def epoch_s_format(value, fmt='%Y-%m-%d %H:%M'):
        """Epoch *seconds* to a UTC string.

        Separate from `epoch_ms` because the two units are impossible to tell
        apart by inspection and getting it wrong lands the reader in 1970 or
        in the year 58000. Log rows carry milliseconds; window boundaries and
        comparison change times carry seconds.
        """
        if value is None:
            return '—'
        try:
            return datetime.fromtimestamp(int(value), tz=dt_timezone.utc).strftime(fmt)
        except (ValueError, TypeError, OSError):
            return str(value)

    @app.template_filter('si_bytes')
    def si_bytes_filter(value, places=2):
        """Decimal (SI) byte sizes — kB/MB/GB/TB.

        Distinct from `filesizeformat`, which is binary. Bandwidth figures are
        quoted in decimal units everywhere else in this domain, and mixing the
        two makes two numbers describing the same traffic disagree by 7%.
        """
        if value is None:
            return '—'
        try:
            value = float(value)
        except (TypeError, ValueError):
            return str(value)
        sign = '-' if value < 0 else ''
        value = abs(value)
        for limit, unit in ((1e12, 'TB'), (1e9, 'GB'), (1e6, 'MB'), (1e3, 'kB')):
            if value >= limit:
                return f'{sign}{value / limit:.{places}f} {unit}'
        return f'{sign}{value:,.0f} B'

    @app.template_filter('signed_pct')
    def signed_pct_filter(value, places=1):
        """A fraction as a signed percentage, or an em-dash when unknowable.

        `None` stays `None`: a change from a zero baseline has no percentage,
        and rendering one as `+100%` or `+inf%` invents a measurement.
        """
        if value is None:
            return '—'
        try:
            return f'{float(value) * 100:+.{places}f}%'
        except (TypeError, ValueError):
            return str(value)

    @app.template_filter('plain_pct')
    def plain_pct_filter(value, places=1):
        if value is None:
            return '—'
        try:
            return f'{float(value) * 100:.{places}f}%'
        except (TypeError, ValueError):
            return str(value)

    @app.template_filter('null_dash')
    def null_dash_filter(value):
        """Replace WaaS null marker '"-"' with an em-dash for display."""
        if value is None:
            return '—'
        s = str(value).strip()
        if s in ('"-"', '"-"', '-', ''):
            return '—'
        return s

    # Context processor to inject version and date into all templates
    @app.context_processor
    def inject_version():
        """Make version, the administered session timer values, and the
        administered app name available to all templates (and to templates
        rendered outside a request, e.g. scheduled report emails -- this is
        an app-level context processor, registered under the `None` key that
        Flask's `update_template_context` always applies, request or not).

        The three settings reads degrade to their registry defaults the same
        way `sync_administered_settings` below does, and for a stronger
        reason: a context processor runs on *every* render, including the one
        `handle_500` does. Letting a settings-table read raise here would
        take down every page and then the error page with it -- the second
        failure happens inside error handling, so the visitor gets a bare
        WSGI failure rather than `errors/500.html`. Real triggers are the
        table missing on a fresh deploy, SQLite `database is locked` under a
        long log pull, and a full disk.
        """
        from config import VERSION

        from sqlalchemy.exc import SQLAlchemyError

        from app import settings
        from app.settings_registry import REGISTRY
        try:
            administered = {key: settings.get(key) for key in _TEMPLATE_SETTING_KEYS}
        except SQLAlchemyError:
            # No `exc_info`: on a request, `sync_administered_settings` has
            # already logged this failure with its traceback, and this line
            # runs once per render rather than once per request.
            app.logger.warning(
                'Could not read administered settings for this render; '
                'using registry defaults')
            administered = {key: REGISTRY[key].default for key in _TEMPLATE_SETTING_KEYS}

        return {
            'app_version': VERSION,
            'today_date': datetime.utcnow().date(),
            **administered,
        }

    # Context processor to inject locale into all templates
    @app.context_processor
    def inject_locale():
        """Make get_locale available to all templates"""
        return {'get_locale': get_locale}

    # Context processor to inject theme into all templates
    @app.context_processor
    def inject_theme():
        """Make get_theme available to all templates"""
        return {'get_theme': get_theme}

    # Resolve the persistent "current account" scope for this request.
    # Session holds the id; we re-validate ownership/active status every
    # request so a stale or foreign id never leaks access to another account.
    @app.before_request
    def resolve_current_account():
        g.current_account = None
        if request.endpoint == 'static':
            return
        if not (current_user and getattr(current_user, 'is_authenticated', False)):
            return
        from app.models import get_account_for_user, get_user_accounts
        account_id = session.get('current_account_id')
        account = None
        if account_id:
            account, _perm = get_account_for_user(account_id, current_user)
            if not account:
                session.pop('current_account_id', None)
        if not account:
            accounts = get_user_accounts(current_user)
            if len(accounts) == 1:
                account = accounts[0]
                session['current_account_id'] = account.id
        g.current_account = account

    # Push administered settings into app.config before anything else this
    # request touches it (a WaasClient built further down reads
    # WAAS_API_TIMEOUT at construction). Runs every request, rather than only
    # once at startup, so a save on the settings page takes effect on the
    # very next request instead of needing a restart.
    @app.before_request
    def sync_administered_settings():
        if request.endpoint == 'static':
            return
        from sqlalchemy.exc import SQLAlchemyError

        from app import settings
        try:
            settings.sync_to_config(app)
        except SQLAlchemyError:
            # The settings table may not exist yet (migrations not run) or
            # the DB may be briefly unreachable. Falling back to whatever
            # app.config already holds beats taking down every request over
            # a feature that is meant to be a convenience, not a dependency.
            app.logger.warning(
                'Could not sync administered settings for this request', exc_info=True)

    # Keep every self-referential redirect on the hostname the browser used.
    #
    # The WaaS edge rewrites Host, so an absolute Location built from it names
    # `portal.waaslab.com` — which resolves straight to this origin, outside
    # the edge. Following one drops the visitor out of WAF/bot-mitigation
    # coverage for the rest of the session. Werkzeug's canonical-slash 308
    # does exactly that for every blueprint index, so the fix belongs here
    # rather than at any one route. See app/public_url.py.
    @app.after_request
    def keep_redirects_on_the_requested_host(response):
        location = response.headers.get('Location')
        if location:
            relative = relative_location(location, request.host)
            if relative is not None:
                response.headers['Location'] = relative
        return response

    # Context processor to expose the current account to all templates
    @app.context_processor
    def inject_current_account():
        return {'current_account': getattr(g, 'current_account', None)}

    # Context processor to expose the account list for the navbar switcher
    @app.context_processor
    def inject_switchable_accounts():
        if current_user and getattr(current_user, 'is_authenticated', False):
            from app.models import get_user_accounts
            return {'switchable_accounts': get_user_accounts(current_user)}
        return {'switchable_accounts': []}

    # Context processor to inject unread notification count
    @app.context_processor
    def inject_notification_count():
        if current_user and getattr(current_user, 'is_authenticated', False):
            from app.models import Notification
            return {'notification_count': Notification.unread_count(current_user.id)}
        return {'notification_count': 0}

    # Context processor to inject CSRF token function
    @app.context_processor
    def inject_csrf_token():
        """Make CSRF token generation available to all templates"""
        from flask_wtf.csrf import generate_csrf
        return {'csrf_token': generate_csrf}

    # Register blueprints
    from app.routes import main, auth, admin, accounts, applications, certificates, logs, proxy, templates, reports, features, profiler, config_history, search, review, traffic, traffic_compare, traffic_advisor, trial, consolidation, migration
    from app.routes import help as help_bp
    app.register_blueprint(main.bp)
    app.register_blueprint(auth.bp)
    app.register_blueprint(admin.bp)
    app.register_blueprint(accounts.bp)
    app.register_blueprint(applications.bp)
    app.register_blueprint(certificates.bp)
    app.register_blueprint(logs.bp)
    app.register_blueprint(proxy.bp)
    app.register_blueprint(templates.bp)
    app.register_blueprint(features.bp)
    app.register_blueprint(features.legacy_bp)  # 301 redirect /features/* -> /raw-configs/*
    app.register_blueprint(reports.bp)
    app.register_blueprint(help_bp.bp)
    app.register_blueprint(profiler.bp)
    app.register_blueprint(config_history.bp)
    app.register_blueprint(search.bp)
    app.register_blueprint(review.bp)
    app.register_blueprint(traffic.bp)
    app.register_blueprint(traffic_compare.bp)
    # More specific than `traffic`'s /traffic prefix, as with compare.
    app.register_blueprint(traffic_advisor.bp)
    app.register_blueprint(trial.bp)
    app.register_blueprint(consolidation.bp)
    app.register_blueprint(migration.bp)

    # Register SocketIO event handlers
    from app import socketio_events  # noqa: F401

    # Register error handlers
    @app.errorhandler(404)
    def handle_404(e):
        return render_template('errors/404.html'), 404

    @app.errorhandler(403)
    def handle_403(e):
        return render_template('errors/403.html'), 403

    @app.errorhandler(429)
    def handle_429(e):
        return render_template('errors/429.html'), 429

    @app.errorhandler(413)
    def handle_413(e):
        """Werkzeug's bare 413 says nothing about which limit was hit.

        Report the ceiling that actually applied to *this* request, which on
        `/migration/` is the raised per-blueprint one rather than
        MAX_CONTENT_LENGTH. Note that nginx enforces its own
        `client_max_body_size` first and returns its own page, so a body big
        enough to trip that never reaches this handler.
        """
        is_migration = request.blueprint == 'migration'
        limit = (app.config['MIGRATION_MAX_UPLOAD_BYTES'] if is_migration
                 else app.config.get('MAX_CONTENT_LENGTH'))
        return render_template(
            'errors/413.html',
            is_migration=is_migration,
            limit_mb=round(limit / 1024 / 1024) if limit else None,
        ), 413

    @app.errorhandler(500)
    def handle_500(e):
        return render_template('errors/500.html'), 500

    # SKIP_DB_INIT=1 disables the eager create_all / manual ALTER / seed block.
    # Alembic (flask db …) and pytest set this so autogenerate sees the models
    # against a clean DB rather than one already provisioned by create_all.
    if not os.environ.get('SKIP_DB_INIT'):
        with app.app_context():
            db.create_all()

            # Manual ALTER TABLE migrations for SQLite (add columns if missing).
            # Kept for now so existing deployments continue to self-heal; new
            # schema changes should go through Alembic (flask db migrate).
            import sqlite3
            _db_path = app.config.get('SQLALCHEMY_DATABASE_URI', '').replace('sqlite:///', '')
            if _db_path and os.path.exists(_db_path):
                _conn = sqlite3.connect(_db_path)
                _cursor = _conn.cursor()
                _migrations = [
                    ('waas_accounts', 'api_key_expiry', 'DATE'),
                    ('users', 'notify_apikey_expiry_email', 'BOOLEAN DEFAULT 1'),
                    ('users', 'notify_apikey_expiry_inapp', 'BOOLEAN DEFAULT 1'),
                ]
                for _table, _col, _coltype in _migrations:
                    try:
                        _cursor.execute(f'ALTER TABLE {_table} ADD COLUMN {_col} {_coltype}')
                    except sqlite3.OperationalError:
                        pass  # column already exists
                _conn.commit()
                _conn.close()

            # Initialize default system settings if not present
            from app.models import SystemSettings
            if not SystemSettings.get_setting('app_name'):
                SystemSettings.set_setting(
                    'app_name',
                    'WaaS Self-Service Portal',
                    value_type='string',
                    user_id=None
                )

            # Seed app.config with administered settings now, so a WaasClient
            # built outside a request (a scheduler job) sees them without
            # waiting for the first request's before_request hook, below, to
            # run. Placed inside this guard, not after it: it depends on the
            # system_settings table existing, which under SKIP_DB_INIT (tests,
            # `flask db upgrade`) it does not yet — the before_request hook
            # covers every real request regardless.
            from app import settings
            settings.sync_to_config(app)

            # sync_to_config skips the six mail_* settings — none of them
            # carries a config_key, because applying them takes more than an
            # app.config write (see settings.apply_mail_config). Without this
            # call, a saved SMTP setting is correctly stored and returned by
            # settings.get, but app.extensions['mail'] still holds the
            # Config.MAIL_* environment defaults on every fresh process start
            # until something calls settings.set on a mail_* key again —
            # which, under gunicorn's preload_app, is the single arbiter
            # process whose Mail state every forked worker inherits.
            settings.apply_mail_config(app)

    # Start scheduler (avoid double-start in debug reloader; skip under pytest)
    if (not app.debug or os.environ.get('WERKZEUG_RUN_MAIN') == 'true') \
            and not app.config.get('TESTING'):
        from app.background_tasks import (
            run_site_profile_cleanup, capture_security_metrics, run_security_metric_cleanup,
            reconcile_interrupted_comparisons, reconcile_interrupted_pulls,
            run_due_comparisons, run_log_pull_cleanup,
            run_traffic_hint_cleanup,
        )
        from app.report_service import run_scheduled_reports

        # A log pull greenlet does not survive a restart, so any row still
        # claiming to be running is stale. Mark it interrupted now; its day
        # checkpoints remain on disk and it can be resumed.
        try:
            reconcile_interrupted_pulls(app)
            # Order matters: the children are marked first, so the parent is
            # made resumable only once its windows are in a known state.
            reconcile_interrupted_comparisons(app)
        except Exception:  # noqa: BLE001 — never block startup on this
            app.logger.exception('Failed to reconcile interrupted log pulls')

        scheduler.init_app(app)

        @scheduler.task('interval', id='run_scheduled_reports', minutes=15, misfire_grace_time=300)
        def _run_reports_job():
            run_scheduled_reports(app)

        @scheduler.task('cron', id='cleanup_site_profiles', hour=3, minute=17, misfire_grace_time=3600)
        def _cleanup_site_profiles_job():
            run_site_profile_cleanup(app)

        @scheduler.task('interval', id='capture_security_metrics', hours=1, misfire_grace_time=600)
        def _capture_security_metrics_job():
            capture_security_metrics(app)

        @scheduler.task('cron', id='cleanup_security_metrics', hour=3, minute=37, misfire_grace_time=3600)
        def _cleanup_security_metrics_job():
            run_security_metric_cleanup(app)

        @scheduler.task('cron', id='cleanup_traffic_hints', hour=3, minute=47, misfire_grace_time=3600)
        def _cleanup_traffic_hints_job():
            run_traffic_hint_cleanup(app)

        # 3:57 keeps the spacing of the sweeps above.
        @scheduler.task('cron', id='cleanup_log_pulls', hour=3, minute=57, misfire_grace_time=3600)
        def _cleanup_log_pulls_job():
            run_log_pull_cleanup(app)

        # A comparison's "after" window is collected here rather than by a
        # greenlet parked for hours. Five minutes is granular enough: the
        # window is a fixed range in the past, so arriving a tick late costs
        # nothing.
        @scheduler.task('interval', id='run_due_comparisons', minutes=5,
                        misfire_grace_time=600)
        def _run_due_comparisons_job():
            run_due_comparisons(app)

        # Jobs are registered above in whichever process runs create_app().
        # Starting them is a separate decision: under gunicorn that process is
        # the arbiter, and a scheduler started here is forked into the worker
        # as well, so every job runs twice. See scheduler_start_is_deferred().
        if scheduler_start_is_deferred():
            app.logger.info(
                'Scheduler jobs registered; start deferred to the gunicorn '
                'worker (post_worker_init)'
            )
        else:
            scheduler.start()

    return app