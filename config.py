import os
from datetime import timedelta
from pathlib import Path

basedir = os.path.abspath(os.path.dirname(__file__))

# Application version, read from the VERSION file at the repo root — that file
# is the single source of truth, so bump it (not this module) in the release
# commit, before tagging. It sat at '2.0.0-dev' through the whole of v2.0.0 and
# said nothing useful to anyone.
#
# Rendered on every page as `app_version`, so it is the only thing telling
# someone looking at a running portal which build they are on. A missing or
# empty VERSION file is reported rather than raised: the version is cosmetic
# and must not be able to take the portal down, but the placeholder is obvious
# enough in the footer to point at a half-finished deploy.
def _read_version(default='0.0.0-unknown'):
    try:
        version = (Path(basedir) / 'VERSION').read_text(encoding='utf-8').strip()
    except OSError:
        return default
    return version or default


VERSION = _read_version()


class Config:
    """Base configuration"""
    SECRET_KEY = os.environ.get('SECRET_KEY') or 'dev-secret-key-change-in-production'
    PERMANENT_SESSION_LIFETIME = timedelta(minutes=30)

    # Database configuration
    SQLALCHEMY_DATABASE_URI = os.environ.get('DATABASE_URL') or \
        f'sqlite:///{os.path.join(basedir, "instance", "waas-portal-v2.db")}'
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    # WaaS API base URLs (includes version prefix)
    WAAS_API_BASE_URL = os.environ.get('WAAS_API_BASE_URL') or 'https://api.waas.barracudanetworks.com/v4/waasapi'
    WAAS_API_V2_BASE_URL = os.environ.get('WAAS_API_V2_BASE_URL') or 'https://api.waas.barracudanetworks.com/v2/waasapi'

    # WaaS API settings
    WAAS_API_TIMEOUT = 30
    WAAS_API_RETRY_TOTAL = 1

    # Identity the portal presents when probing a customer's own web server.
    # Override only; the default lives in app/probe_identity.py, which this
    # module cannot import (app/__init__.py imports config, so it would be
    # circular) and must not duplicate. See that module before changing it:
    # the WaaS bot rule that exempts this portal matches on the string.
    PROBE_USER_AGENT = os.environ.get('PROBE_USER_AGENT')

    # The hostname the portal calls itself by in anything that outlives the
    # request that produced it — today, the password-reset link in an email.
    #
    # It cannot be derived from the request: the WaaS edge rewrites Host, so
    # this origin sees `portal.waaslab.com`, and that name resolves directly
    # to this host rather than to the edge. A reset link built from it sends
    # the recipient around WaaS protection and onto a certificate that does
    # not cover the name. `v2.ssportal.waaslab.com` is the edge-fronted name
    # the cert does cover.
    #
    # Redirects *within* a request need none of this — they are made relative
    # instead, which is strictly safer. See app/public_url.py.
    PUBLIC_BASE_URL = os.environ.get('PUBLIC_BASE_URL') or \
        'https://v2.ssportal.waaslab.com'

    # Pagination
    ITEMS_PER_PAGE = 20

    # Internationalization
    BABEL_DEFAULT_LOCALE = 'en'
    BABEL_SUPPORTED_LOCALES = ['en', 'es']

    # File upload (for certificate files)
    MAX_CONTENT_LENGTH = 16 * 1024 * 1024  # 16MB max
    UPLOAD_FOLDER = os.path.join(basedir, 'uploads')

    # Appliance config exports are the one upload that legitimately runs to
    # tens of megabytes, so `/migration/` raises the limit for itself rather
    # than every endpoint inheriting a ceiling it has no use for. Applied
    # per-request in `app/routes/migration.py`; see that hook for why it is
    # not simply a larger MAX_CONTENT_LENGTH.
    #
    # The real cost is wall clock, not bytes: gunicorn runs a single gevent
    # worker, so parsing blocks the whole portal. Measured on this host,
    # 21MB parses in 1.2s and 62MB in 3.5s, so this ceiling is around 7s of
    # stall in the worst case — acceptable for a deliberate, rate-limited
    # action, but the reason not to make it far larger.
    MIGRATION_MAX_UPLOAD_BYTES = int(
        os.environ.get('MIGRATION_MAX_UPLOAD_BYTES', 128 * 1024 * 1024))

    # Email (Flask-Mail)
    MAIL_SERVER = os.environ.get('MAIL_SERVER', 'localhost')
    MAIL_PORT = int(os.environ.get('MAIL_PORT', 587))
    MAIL_USE_TLS = os.environ.get('MAIL_USE_TLS', 'true').lower() == 'true'
    MAIL_USERNAME = os.environ.get('MAIL_USERNAME')
    MAIL_PASSWORD = os.environ.get('MAIL_PASSWORD')
    MAIL_DEFAULT_SENDER = os.environ.get('MAIL_DEFAULT_SENDER', 'waas-portal@localhost')

    # Rate limiting
    RATELIMIT_STORAGE_URI = 'memory://'
    RATELIMIT_STRATEGY = 'fixed-window'

    # Scheduler (Flask-APScheduler)
    SCHEDULER_API_ENABLED = False

    @classmethod
    def init_app(cls, app):
        """Initialize application-specific configuration"""
        # Ensure upload directory exists
        upload_dir = Path(cls.UPLOAD_FOLDER)
        try:
            upload_dir.mkdir(parents=True, exist_ok=True)
        except (OSError, PermissionError) as e:
            app.logger.warning(f"Could not create upload directory {upload_dir}: {e}")

        # Ensure instance directory exists for SQLite
        instance_dir = Path(os.path.join(basedir, 'instance'))
        try:
            instance_dir.mkdir(parents=True, exist_ok=True)
        except (OSError, PermissionError) as e:
            app.logger.warning(f"Could not create instance directory {instance_dir}: {e}")


class DevelopmentConfig(Config):
    """Development configuration"""
    DEBUG = True
    TESTING = False


class ProductionConfig(Config):
    """Production configuration"""
    DEBUG = False
    TESTING = False


class TestingConfig(Config):
    """Testing configuration"""
    TESTING = True
    SQLALCHEMY_DATABASE_URI = 'sqlite:///:memory:'
    WTF_CSRF_ENABLED = False


config = {
    'development': DevelopmentConfig,
    'production': ProductionConfig,
    'testing': TestingConfig,
    'default': DevelopmentConfig
}