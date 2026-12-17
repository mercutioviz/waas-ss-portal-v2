import json
import logging
from datetime import datetime, timezone
from cryptography.fernet import InvalidToken
from flask_login import UserMixin
from werkzeug.security import generate_password_hash, check_password_hash
from sqlalchemy import or_, text
from app import db
from app.encryption import encrypt_value, decrypt_value

logger = logging.getLogger(__name__)

REDACTED = '********'


class User(UserMixin, db.Model):
    """Model for user accounts"""
    __tablename__ = 'users'

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False, index=True)
    email = db.Column(db.String(120), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(255), nullable=False)
    first_name = db.Column(db.String(100))
    last_name = db.Column(db.String(100))
    role = db.Column(db.String(20), nullable=False, default='user')  # admin, user, viewer
    is_active = db.Column(db.Boolean, default=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    last_login = db.Column(db.DateTime)
    login_count = db.Column(db.Integer, default=0)
    failed_login_attempts = db.Column(db.Integer, default=0)
    last_failed_login = db.Column(db.DateTime)
    locale = db.Column(db.String(10), default='en')
    theme = db.Column(db.String(10), default='light')
    show_technical = db.Column(db.Boolean, default=False)

    # Notification preferences
    notify_report_email = db.Column(db.Boolean, default=True)
    notify_report_inapp = db.Column(db.Boolean, default=True)
    notify_cert_expiry_email = db.Column(db.Boolean, default=True)
    notify_cert_expiry_inapp = db.Column(db.Boolean, default=True)
    notify_apikey_expiry_email = db.Column(db.Boolean, default=True)
    notify_apikey_expiry_inapp = db.Column(db.Boolean, default=True)

    # Relationships
    waas_accounts = db.relationship('WaasAccount', backref='owner', lazy='dynamic', cascade='all, delete-orphan')

    def __repr__(self):
        return f'<User {self.username}>'

    def set_password(self, password):
        """Hash and set password"""
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        """Check password against hash"""
        return check_password_hash(self.password_hash, password)

    @property
    def is_admin(self):
        """Check if user is admin"""
        return self.role == 'admin'

    @property
    def display_name(self):
        """Return display name"""
        if self.first_name and self.last_name:
            return f'{self.first_name} {self.last_name}'
        elif self.first_name:
            return self.first_name
        return self.username

    def to_dict(self):
        """Convert user to dictionary"""
        return {
            'id': self.id,
            'username': self.username,
            'email': self.email,
            'first_name': self.first_name,
            'last_name': self.last_name,
            'role': self.role,
            'is_active': self.is_active,
            'created_at': self.created_at.isoformat() if self.created_at else None,
            'last_login': self.last_login.isoformat() if self.last_login else None,
            'login_count': self.login_count,
            'waas_account_count': self.waas_accounts.count()
        }


class WaasAccount(db.Model):
    """Model for WaaS API accounts linked to a portal user"""
    __tablename__ = 'waas_accounts'

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False, index=True)
    account_name = db.Column(db.String(100), nullable=False)
    api_key_encrypted = db.Column(db.Text, nullable=True)  # v4 API key (optional if v2 creds provided)
    waas_account_id = db.Column(db.String(100))  # Account ID from WaaS API
    is_active = db.Column(db.Boolean, default=True)
    last_verified = db.Column(db.DateTime)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    updated_at = db.Column(db.DateTime, onupdate=datetime.utcnow)

    # API key expiry tracking
    api_key_expiry = db.Column(db.Date, nullable=True)

    # v2 API credentials (email/password login)
    waas_email_encrypted = db.Column(db.Text, nullable=True)
    waas_password_encrypted = db.Column(db.Text, nullable=True)

    # Cached v2 auth token
    v2_auth_token_encrypted = db.Column(db.Text, nullable=True)
    v2_token_expiry = db.Column(db.Integer, nullable=True)  # Unix timestamp

    def __repr__(self):
        return f'<WaasAccount {self.id}: {self.account_name}>'

    @property
    def api_key(self):
        """Decrypt and return API key"""
        if self.api_key_encrypted:
            from app.encryption import decrypt_value
            return decrypt_value(self.api_key_encrypted)
        return None

    @api_key.setter
    def api_key(self, value):
        """Encrypt and store API key"""
        if value:
            from app.encryption import encrypt_value
            self.api_key_encrypted = encrypt_value(value)
        else:
            self.api_key_encrypted = None

    @property
    def waas_email(self):
        """Decrypt and return WaaS email"""
        if self.waas_email_encrypted:
            from app.encryption import decrypt_value
            return decrypt_value(self.waas_email_encrypted)
        return None

    @waas_email.setter
    def waas_email(self, value):
        """Encrypt and store WaaS email"""
        if value:
            from app.encryption import encrypt_value
            self.waas_email_encrypted = encrypt_value(value)
        else:
            self.waas_email_encrypted = None

    @property
    def waas_password(self):
        """Decrypt and return WaaS password"""
        if self.waas_password_encrypted:
            from app.encryption import decrypt_value
            return decrypt_value(self.waas_password_encrypted)
        return None

    @waas_password.setter
    def waas_password(self, value):
        """Encrypt and store WaaS password"""
        if value:
            from app.encryption import encrypt_value
            self.waas_password_encrypted = encrypt_value(value)
        else:
            self.waas_password_encrypted = None

    @property
    def v2_auth_token(self):
        """Decrypt and return cached v2 auth token"""
        if self.v2_auth_token_encrypted:
            from app.encryption import decrypt_value
            return decrypt_value(self.v2_auth_token_encrypted)
        return None

    @v2_auth_token.setter
    def v2_auth_token(self, value):
        """Encrypt and store v2 auth token"""
        if value:
            from app.encryption import encrypt_value
            self.v2_auth_token_encrypted = encrypt_value(value)
        else:
            self.v2_auth_token_encrypted = None

    @property
    def has_api_key(self):
        """Check if v4 API key is configured"""
        return bool(self.api_key_encrypted)

    @property
    def has_v2_credentials(self):
        """Check if v2 email/password credentials are configured"""
        return bool(self.waas_email_encrypted and self.waas_password_encrypted)

    @property
    def v2_token_valid(self):
        """Check if cached v2 auth token is still valid (with 60s buffer)"""
        import time
        if not self.v2_auth_token_encrypted or not self.v2_token_expiry:
            return False
        return self.v2_token_expiry > (int(time.time()) + 60)

    def to_dict(self):
        """Convert to dictionary (no sensitive data)"""
        return {
            'id': self.id,
            'user_id': self.user_id,
            'account_name': self.account_name,
            'waas_account_id': self.waas_account_id,
            'is_active': self.is_active,
            'has_api_key': self.has_api_key,
            'has_v2_credentials': self.has_v2_credentials,
            'last_verified': self.last_verified.isoformat() if self.last_verified else None,
            'created_at': self.created_at.isoformat() if self.created_at else None,
            'updated_at': self.updated_at.isoformat() if self.updated_at else None
        }


class AuditLog(db.Model):
    """Model for audit logging system actions"""
    __tablename__ = 'audit_logs'

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False, index=True)
    action = db.Column(db.String(100), nullable=False, index=True)
    resource_type = db.Column(db.String(50), index=True)
    resource_id = db.Column(db.Integer)
    details = db.Column(db.Text)
    ip_address = db.Column(db.String(45))
    user_agent = db.Column(db.String(255))
    timestamp = db.Column(db.DateTime, default=datetime.utcnow, index=True)

    # Relationship
    user = db.relationship('User', backref='audit_logs')

    def __repr__(self):
        return f'<AuditLog {self.id}: {self.action} by User {self.user_id}>'

    @staticmethod
    def log(user_id, action, resource_type=None, resource_id=None, details=None, ip_address=None, user_agent=None):
        """Convenience method to create audit log entry"""
        log_entry = AuditLog(
            user_id=user_id,
            action=action,
            resource_type=resource_type,
            resource_id=resource_id,
            details=details,
            ip_address=ip_address,
            user_agent=user_agent
        )
        db.session.add(log_entry)
        db.session.commit()
        return log_entry

    def to_dict(self):
        """Convert audit log to dictionary"""
        return {
            'id': self.id,
            'user_id': self.user_id,
            'username': self.user.username if self.user else None,
            'action': self.action,
            'resource_type': self.resource_type,
            'resource_id': self.resource_id,
            'details': self.details,
            'ip_address': self.ip_address,
            'user_agent': self.user_agent,
            'timestamp': self.timestamp.isoformat() if self.timestamp else None
        }


class ConfigSnapshot(db.Model):
    """Model recording before-state for config-mutating actions, enabling rollback"""
    __tablename__ = 'config_snapshots'

    id = db.Column(db.Integer, primary_key=True)
    account_id = db.Column(db.Integer, db.ForeignKey('waas_accounts.id', ondelete='CASCADE'), nullable=False, index=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id', ondelete='CASCADE'), nullable=False, index=True)
    app_id = db.Column(db.String(255), nullable=False, index=True)
    app_name = db.Column(db.String(255))
    resource_type = db.Column(db.String(50), nullable=False, index=True)
    resource_label = db.Column(db.String(255))
    section = db.Column(db.String(50))
    payload_before = db.Column(db.Text, nullable=False, default='{}')
    payload_applied = db.Column(db.Text)
    batch_id = db.Column(db.String(36), index=True)
    reverted_at = db.Column(db.DateTime)
    reverted_by_id = db.Column(db.Integer, db.ForeignKey('users.id', ondelete='SET NULL'))
    reverted_from_id = db.Column(db.Integer, db.ForeignKey('config_snapshots.id', ondelete='SET NULL'))
    created_at = db.Column(db.DateTime, default=datetime.utcnow, index=True)

    account = db.relationship('WaasAccount', backref=db.backref('config_snapshots', lazy='dynamic'))
    user = db.relationship('User', foreign_keys=[user_id])
    reverted_by = db.relationship('User', foreign_keys=[reverted_by_id])
    reverted_from = db.relationship('ConfigSnapshot', remote_side=[id], backref=db.backref('reverts', lazy='dynamic'))

    def __repr__(self):
        return f'<ConfigSnapshot {self.id}: {self.resource_type} app={self.app_id}>'

    @property
    def payload_before_dict(self):
        """Parse payload_before JSON string into a dict"""
        try:
            return json.loads(self.payload_before) if self.payload_before else {}
        except (json.JSONDecodeError, TypeError):
            return {}

    @property
    def payload_applied_dict(self):
        """Parse payload_applied JSON string into a dict (None if unset)"""
        if not self.payload_applied:
            return None
        try:
            return json.loads(self.payload_applied)
        except (json.JSONDecodeError, TypeError):
            return None

    @property
    def is_reverted(self):
        return self.reverted_at is not None

    @staticmethod
    def record(user_id, account_id, app_id, resource_type, payload_before, app_name=None,
               resource_label=None, section=None, payload_applied=None, batch_id=None,
               reverted_from_id=None):
        """Convenience method to create a config snapshot entry"""
        snap = ConfigSnapshot(
            user_id=user_id,
            account_id=account_id,
            app_id=app_id,
            app_name=app_name,
            resource_type=resource_type,
            resource_label=resource_label,
            section=section,
            payload_before=json.dumps(payload_before),
            payload_applied=json.dumps(payload_applied) if payload_applied is not None else None,
            batch_id=batch_id,
            reverted_from_id=reverted_from_id,
        )
        db.session.add(snap)
        db.session.commit()
        return snap


class ProxySession(db.Model):
    """Model for noVNC browser proxy sessions"""
    __tablename__ = 'proxy_sessions'

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False, index=True)
    account_id = db.Column(db.Integer, db.ForeignKey('waas_accounts.id'), nullable=False, index=True)
    app_id = db.Column(db.String(200), nullable=False)
    domain = db.Column(db.String(255), nullable=False)
    cname = db.Column(db.String(255))
    cname_ip = db.Column(db.String(45))

    # Process resources
    display_number = db.Column(db.Integer)
    vnc_port = db.Column(db.Integer)
    websocket_port = db.Column(db.Integer)

    # Process IDs
    xvfb_pid = db.Column(db.Integer)
    chromium_pid = db.Column(db.Integer)
    vnc_pid = db.Column(db.Integer)
    websockify_pid = db.Column(db.Integer)

    # Status: starting, active, stopped, error
    status = db.Column(db.String(20), nullable=False, default='starting', index=True)
    started_at = db.Column(db.DateTime, default=datetime.utcnow)
    stopped_at = db.Column(db.DateTime)

    # Relationships
    user = db.relationship('User', backref=db.backref('proxy_sessions', lazy='dynamic'))
    account = db.relationship('WaasAccount', backref=db.backref('proxy_sessions', lazy='dynamic'))

    def __repr__(self):
        return f'<ProxySession {self.id}: {self.domain} [{self.status}]>'

    @property
    def is_active(self):
        """Check if session is currently active"""
        return self.status in ('starting', 'active')

    @property
    def elapsed_seconds(self):
        """Return seconds since session started"""
        if not self.started_at:
            return 0
        end = self.stopped_at or datetime.utcnow()
        return int((end - self.started_at).total_seconds())

    def to_dict(self):
        """Convert to dictionary"""
        return {
            'id': self.id,
            'user_id': self.user_id,
            'account_id': self.account_id,
            'app_id': self.app_id,
            'domain': self.domain,
            'cname': self.cname,
            'cname_ip': self.cname_ip,
            'display_number': self.display_number,
            'vnc_port': self.vnc_port,
            'websocket_port': self.websocket_port,
            'status': self.status,
            'started_at': self.started_at.isoformat() if self.started_at else None,
            'stopped_at': self.stopped_at.isoformat() if self.stopped_at else None,
            'elapsed_seconds': self.elapsed_seconds,
        }


class SystemSettings(db.Model):
    """Model for storing system-wide settings"""
    __tablename__ = 'system_settings'

    id = db.Column(db.Integer, primary_key=True)
    key = db.Column(db.String(100), unique=True, nullable=False, index=True)
    value = db.Column(db.Text)
    value_type = db.Column(db.String(20), default='string')
    description = db.Column(db.String(255))
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    updated_by = db.Column(db.Integer, db.ForeignKey('users.id'))

    def __repr__(self):
        return f'<SystemSettings {self.key}={self.value}>'

    @staticmethod
    def get_setting(key, default=None):
        """Get a single setting value"""
        setting = SystemSettings.query.filter_by(key=key).first()
        if not setting:
            return default

        if setting.value_type == 'bool':
            return setting.value.lower() == 'true'
        elif setting.value_type == 'int':
            return int(setting.value)
        elif setting.value_type == 'json':
            return json.loads(setting.value)
        elif setting.value_type == 'encrypted':
            try:
                return decrypt_value(setting.value)
            except InvalidToken:
                logger.warning('Failed to decrypt setting %r; returning default', key)
                return default
        return setting.value

    @staticmethod
    def set_setting(key, value, value_type='string', description=None, user_id=None):
        """Set a single setting value"""
        setting = SystemSettings.query.filter_by(key=key).first()

        # Convert value to string for storage
        if value_type == 'bool':
            str_value = 'true' if value else 'false'
        elif value_type == 'json':
            str_value = json.dumps(value)
        elif value_type == 'encrypted':
            str_value = encrypt_value(str(value))
        else:
            str_value = str(value)

        if setting:
            setting.value = str_value
            setting.value_type = value_type
            setting.updated_at = datetime.utcnow()
            if user_id:
                setting.updated_by = user_id
        else:
            setting = SystemSettings(
                key=key,
                value=str_value,
                value_type=value_type,
                description=description,
                updated_by=user_id
            )
            db.session.add(setting)

        db.session.commit()
        return setting

    @staticmethod
    def get_all_settings():
        """Get all settings as a dictionary"""
        settings = {}
        for setting in SystemSettings.query.all():
            if setting.value_type == 'bool':
                settings[setting.key] = setting.value.lower() == 'true'
            elif setting.value_type == 'int':
                settings[setting.key] = int(setting.value)
            elif setting.value_type == 'json':
                settings[setting.key] = json.loads(setting.value)
            elif setting.value_type == 'encrypted':
                settings[setting.key] = REDACTED
            else:
                settings[setting.key] = setting.value
        return settings


class ConfigTemplate(db.Model):
    """Model for reusable WaaS application configuration templates"""
    __tablename__ = 'config_templates'

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False, index=True)
    name = db.Column(db.String(100), nullable=False)
    description = db.Column(db.Text)
    config_data = db.Column(db.Text, nullable=False, default='{}')
    is_global = db.Column(db.Boolean, default=False, index=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    # Relationships
    user = db.relationship('User', backref=db.backref('config_templates', lazy='dynamic'))
    applications = db.relationship('TemplateApplication', backref='template', lazy='dynamic', cascade='all, delete-orphan')

    def __repr__(self):
        return f'<ConfigTemplate {self.id}: {self.name}>'

    @property
    def config_dict(self):
        """Parse config_data JSON string into a dict"""
        try:
            return json.loads(self.config_data) if self.config_data else {}
        except (json.JSONDecodeError, TypeError):
            return {}

    @config_dict.setter
    def config_dict(self, value):
        """Serialize dict to JSON string for storage"""
        self.config_data = json.dumps(value, indent=2)


class Feature(db.Model):
    """Model for curated, trackable config patches (features)"""
    __tablename__ = 'features'

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False, index=True)
    name = db.Column(db.String(100), nullable=False)
    description = db.Column(db.Text)
    category = db.Column(db.String(50), index=True)  # Security Hardening, Performance, Compliance, Network, Custom
    config_data = db.Column(db.Text, nullable=False, default='{}')
    is_global = db.Column(db.Boolean, default=False, index=True)
    is_predefined = db.Column(db.Boolean, default=False, index=True)
    api_endpoint = db.Column(db.String(255), nullable=False, server_default='/applications/{app_id}/import/')
    api_method = db.Column(db.String(10), nullable=False, server_default='PATCH')
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    # Relationships
    user = db.relationship('User', backref=db.backref('features', lazy='dynamic'))
    applications = db.relationship('FeatureApplication', backref='feature', lazy='dynamic', cascade='all, delete-orphan')

    def __repr__(self):
        return f'<Feature {self.id}: {self.name}>'

    @property
    def config_dict(self):
        """Parse config_data JSON string into a dict"""
        try:
            return json.loads(self.config_data) if self.config_data else {}
        except (json.JSONDecodeError, TypeError):
            return {}

    @config_dict.setter
    def config_dict(self, value):
        """Serialize dict to JSON string for storage"""
        self.config_data = json.dumps(value, indent=2)


class FeatureApplication(db.Model):
    """Junction model tracking which apps a feature has been applied to"""
    __tablename__ = 'feature_applications'
    __table_args__ = (
        db.UniqueConstraint('feature_id', 'account_id', 'app_name', name='uq_feature_app'),
    )

    id = db.Column(db.Integer, primary_key=True)
    feature_id = db.Column(db.Integer, db.ForeignKey('features.id', ondelete='CASCADE'), nullable=False, index=True)
    account_id = db.Column(db.Integer, db.ForeignKey('waas_accounts.id', ondelete='CASCADE'), nullable=False, index=True)
    app_name = db.Column(db.String(255), nullable=False)
    applied_at = db.Column(db.DateTime, default=datetime.utcnow)
    applied_by = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False)

    # Relationships
    account = db.relationship('WaasAccount', backref=db.backref('feature_applications', lazy='dynamic'))
    applier = db.relationship('User', foreign_keys=[applied_by])

    def __repr__(self):
        return f'<FeatureApplication feature={self.feature_id} app={self.app_name}>'


class TemplateApplication(db.Model):
    """Junction model tracking which apps a template has been applied to"""
    __tablename__ = 'template_applications'
    __table_args__ = (
        db.UniqueConstraint('template_id', 'account_id', 'app_name', name='uq_template_app'),
    )

    id = db.Column(db.Integer, primary_key=True)
    template_id = db.Column(db.Integer, db.ForeignKey('config_templates.id', ondelete='CASCADE'), nullable=False, index=True)
    account_id = db.Column(db.Integer, db.ForeignKey('waas_accounts.id', ondelete='CASCADE'), nullable=False, index=True)
    app_name = db.Column(db.String(255), nullable=False)
    applied_at = db.Column(db.DateTime, default=datetime.utcnow)
    applied_by = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False)

    account = db.relationship('WaasAccount', backref=db.backref('template_applications', lazy='dynamic'))
    applier = db.relationship('User', foreign_keys=[applied_by])

    def __repr__(self):
        return f'<TemplateApplication template={self.template_id} app={self.app_name}>'


class AccountShare(db.Model):
    """Model for sharing WaaS accounts between portal users"""
    __tablename__ = 'account_shares'
    __table_args__ = (
        db.UniqueConstraint('account_id', 'user_id', name='uq_account_share'),
    )

    id = db.Column(db.Integer, primary_key=True)
    account_id = db.Column(db.Integer, db.ForeignKey('waas_accounts.id', ondelete='CASCADE'), nullable=False, index=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id', ondelete='CASCADE'), nullable=False, index=True)
    permission = db.Column(db.String(20), nullable=False, default='read')  # read, write, admin
    granted_by = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False)
    granted_at = db.Column(db.DateTime, default=datetime.utcnow)

    # Relationships
    account = db.relationship('WaasAccount', backref=db.backref('shares', lazy='dynamic', cascade='all, delete-orphan'))
    user = db.relationship('User', foreign_keys=[user_id], backref=db.backref('shared_accounts', lazy='dynamic'))
    grantor = db.relationship('User', foreign_keys=[granted_by])

    def __repr__(self):
        return f'<AccountShare account={self.account_id} user={self.user_id} perm={self.permission}>'


class ScheduledReport(db.Model):
    """Model for scheduled email reports"""
    __tablename__ = 'scheduled_reports'

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False, index=True)
    name = db.Column(db.String(200), nullable=False)
    account_id = db.Column(db.Integer, db.ForeignKey('waas_accounts.id'), nullable=False, index=True)
    report_type = db.Column(db.String(50), nullable=False)  # waf_summary, access_summary, security_overview
    frequency = db.Column(db.String(20), nullable=False, default='weekly')  # daily, weekly, monthly
    day_of_week = db.Column(db.Integer, nullable=True)  # 0=Mon..6=Sun (for weekly)
    hour = db.Column(db.Integer, default=8)  # Hour of day (0-23)
    recipients = db.Column(db.Text, nullable=False, default='[]')  # JSON list of email addresses
    is_active = db.Column(db.Boolean, default=True)
    last_run_at = db.Column(db.DateTime, nullable=True)
    next_run_at = db.Column(db.DateTime, nullable=True)
    last_status = db.Column(db.String(20), nullable=True)  # success, failed
    last_error = db.Column(db.Text, nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    # Relationships
    user = db.relationship('User', backref=db.backref('scheduled_reports', lazy='dynamic'))
    account = db.relationship('WaasAccount', backref=db.backref('scheduled_reports', lazy='dynamic'))

    def __repr__(self):
        return f'<ScheduledReport {self.id}: {self.name}>'

    @property
    def recipients_list(self):
        try:
            return json.loads(self.recipients) if self.recipients else []
        except (json.JSONDecodeError, TypeError):
            return []

    @recipients_list.setter
    def recipients_list(self, value):
        self.recipients = json.dumps(value)


class ReportRun(db.Model):
    """Model for report execution history"""
    __tablename__ = 'report_runs'

    id = db.Column(db.Integer, primary_key=True)
    report_id = db.Column(db.Integer, db.ForeignKey('scheduled_reports.id', ondelete='CASCADE'), nullable=False, index=True)
    run_at = db.Column(db.DateTime, default=datetime.utcnow)
    status = db.Column(db.String(20), nullable=False)  # success, failed
    recipient_count = db.Column(db.Integer, default=0)
    error_message = db.Column(db.Text, nullable=True)
    summary = db.Column(db.Text, nullable=True)  # JSON summary data

    # Relationship
    report = db.relationship('ScheduledReport', backref=db.backref('runs', lazy='dynamic', cascade='all, delete-orphan'))

    def __repr__(self):
        return f'<ReportRun {self.id}: {self.status}>'

    @property
    def summary_dict(self):
        try:
            return json.loads(self.summary) if self.summary else {}
        except (json.JSONDecodeError, TypeError):
            return {}


# ---- Access helper functions ----

PERMISSION_HIERARCHY = {'read': 0, 'write': 1, 'admin': 2, 'owner': 3}


def can_write(permission):
    """True if permission allows write operations."""
    return permission in ('owner', 'admin', 'write')


def can_admin(permission):
    """True if permission allows admin operations (sharing, account management)."""
    return permission in ('owner', 'admin')


def get_user_accounts(user, active_only=True):
    """Return all accounts user owns or has shares for, with _permission annotation."""
    # Owned accounts
    query = WaasAccount.query.filter_by(user_id=user.id)
    if active_only:
        query = query.filter_by(is_active=True)
    owned = query.all()
    for acct in owned:
        acct._permission = 'owner'

    # Shared accounts
    share_query = db.session.query(WaasAccount, AccountShare.permission).join(
        AccountShare, AccountShare.account_id == WaasAccount.id
    ).filter(AccountShare.user_id == user.id)
    if active_only:
        share_query = share_query.filter(WaasAccount.is_active == True)
    shared = share_query.all()

    owned_ids = {a.id for a in owned}
    for acct, perm in shared:
        if acct.id not in owned_ids:
            acct._permission = perm
            owned.append(acct)

    return owned


def get_account_for_user(account_id, user, require_active=True, min_permission='read'):
    """Return (account, permission) tuple or (None, None).

    Checks ownership first, then shares. Enforces min_permission level.
    """
    query = WaasAccount.query.filter_by(id=account_id)
    if require_active:
        query = query.filter_by(is_active=True)
    account = query.first()
    if not account:
        return None, None

    # Owner check
    if account.user_id == user.id:
        return account, 'owner'

    # Share check
    share = AccountShare.query.filter_by(account_id=account_id, user_id=user.id).first()
    if share:
        perm_level = PERMISSION_HIERARCHY.get(share.permission, 0)
        min_level = PERMISSION_HIERARCHY.get(min_permission, 0)
        if perm_level >= min_level:
            return account, share.permission

    return None, None


class Notification(db.Model):
    """Model for in-app user notifications"""
    __tablename__ = 'notifications'

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id', ondelete='CASCADE'), nullable=False, index=True)
    type = db.Column(db.String(50), nullable=False)  # 'report', 'cert_expiry'
    title = db.Column(db.String(200), nullable=False)
    message = db.Column(db.Text, nullable=False)
    link = db.Column(db.String(500), nullable=True)
    is_read = db.Column(db.Boolean, default=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, index=True)

    # Relationship
    user = db.relationship('User', backref=db.backref('notifications', lazy='dynamic'))

    def __repr__(self):
        return f'<Notification {self.id}: {self.type} for User {self.user_id}>'

    @staticmethod
    def create(user_id, type, title, message, link=None):
        """Create and persist a new notification."""
        n = Notification(
            user_id=user_id,
            type=type,
            title=title,
            message=message,
            link=link,
        )
        db.session.add(n)
        db.session.commit()
        return n

    @staticmethod
    def unread_count(user_id):
        """Return count of unread notifications for user."""
        return Notification.query.filter_by(user_id=user_id, is_read=False).count()

    @staticmethod
    def get_recent(user_id, limit=20):
        """Return recent notifications for user, newest first."""
        return Notification.query.filter_by(user_id=user_id)\
            .order_by(Notification.created_at.desc()).limit(limit).all()


class SiteProfile(db.Model):
    """Result of a Web App Profiler run against a customer URL."""
    __tablename__ = 'site_profiles'

    STATUS_PENDING = 'pending'
    STATUS_PROBING = 'probing'
    STATUS_COMPLETE = 'complete'
    STATUS_ERROR = 'error'

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id', ondelete='CASCADE'),
                        nullable=False, index=True)
    account_id = db.Column(db.Integer, db.ForeignKey('waas_accounts.id', ondelete='CASCADE'),
                           nullable=False, index=True)
    target_url = db.Column(db.String(2048), nullable=False)
    status = db.Column(db.String(20), nullable=False, default=STATUS_PENDING, index=True)
    # UUID reused as SocketIO room name for progress streaming.
    session_id = db.Column(db.String(36), unique=True, nullable=False, index=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False, index=True)
    completed_at = db.Column(db.DateTime, nullable=True)
    profile_data = db.Column(db.Text, nullable=True)         # JSON blob: raw probe result
    recommendation_data = db.Column(db.Text, nullable=True)  # JSON blob: form_fields + advisories
    error_message = db.Column(db.Text, nullable=True)

    user = db.relationship('User', backref=db.backref('site_profiles', lazy='dynamic'))
    account = db.relationship('WaasAccount', backref=db.backref('site_profiles', lazy='dynamic'))

    def __repr__(self):
        return f'<SiteProfile {self.id}: {self.target_url} [{self.status}]>'

    @property
    def profile(self):
        """Deserialize profile_data JSON blob (None if unset)."""
        if not self.profile_data:
            return None
        return json.loads(self.profile_data)

    @profile.setter
    def profile(self, value):
        self.profile_data = json.dumps(value) if value is not None else None

    @property
    def recommendation(self):
        """Deserialize recommendation_data JSON blob (None if unset)."""
        if not self.recommendation_data:
            return None
        return json.loads(self.recommendation_data)

    @recommendation.setter
    def recommendation(self, value):
        self.recommendation_data = json.dumps(value) if value is not None else None

    def to_dict(self):
        return {
            'id': self.id,
            'user_id': self.user_id,
            'account_id': self.account_id,
            'target_url': self.target_url,
            'status': self.status,
            'session_id': self.session_id,
            'created_at': self.created_at.isoformat() if self.created_at else None,
            'completed_at': self.completed_at.isoformat() if self.completed_at else None,
            'error_message': self.error_message,
        }


class ConsolidationScan(db.Model):
    """One Consolidation Advisor run over a single WaaS account.

    Mirrors `SiteProfile` rather than `LogPull`, and the difference is about
    how long the work takes. A site profile is seconds, so its row is
    incidental and SocketIO carries the experience. A log pull runs for hours
    and must survive a service restart, so its row is the source of truth and
    progress is written to it on a throttle. A consolidation scan is minutes:
    the user may refresh or reconnect, but will not close the laptop and come
    back tomorrow. So the **result** is durable here — reopening the report
    is a database read, never a second pass over ~300 API calls — while
    **progress** is SocketIO-only, with no throttled row writes.

    `facts_data` is stored separately from `result_data` on purpose. The
    facts are the expensive part (every API response, normalised); the result
    is a pure function of them. Keeping both means a change to the clustering
    or scoring rules can be replayed against a captured real account without
    re-scanning it, which is the only practical way to tune this against
    production data.
    """
    __tablename__ = 'consolidation_scans'

    STATUS_PENDING = 'pending'
    STATUS_SCANNING = 'scanning'
    STATUS_COMPLETE = 'complete'
    STATUS_ERROR = 'error'

    #: Statuses from which no further work will happen.
    TERMINAL_STATUSES = (STATUS_COMPLETE, STATUS_ERROR)
    #: Statuses that still have a greenlet attached.
    ACTIVE_STATUSES = (STATUS_PENDING, STATUS_SCANNING)

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id', ondelete='CASCADE'),
                        nullable=False, index=True)
    account_id = db.Column(db.Integer, db.ForeignKey('waas_accounts.id', ondelete='CASCADE'),
                           nullable=False, index=True)
    status = db.Column(db.String(20), nullable=False, default=STATUS_PENDING, index=True)
    # UUID reused as the SocketIO room name, as SiteProfile does.
    session_id = db.Column(db.String(36), unique=True, nullable=False, index=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False, index=True)
    completed_at = db.Column(db.DateTime, nullable=True)
    apps_scanned = db.Column(db.Integer, nullable=False, default=0)
    apps_total = db.Column(db.Integer, nullable=False, default=0)
    facts_data = db.Column(db.Text, nullable=True)   # JSON: per-app normalised facts
    result_data = db.Column(db.Text, nullable=True)  # JSON: rendered report payload
    error_message = db.Column(db.Text, nullable=True)

    user = db.relationship('User', backref=db.backref('consolidation_scans', lazy='dynamic'))
    account = db.relationship('WaasAccount',
                              backref=db.backref('consolidation_scans', lazy='dynamic'))

    def __repr__(self):
        return f'<ConsolidationScan {self.id}: account={self.account_id} [{self.status}]>'

    @property
    def is_active(self):
        return self.status in self.ACTIVE_STATUSES

    @property
    def facts(self):
        """Deserialize facts_data JSON blob (None if unset)."""
        if not self.facts_data:
            return None
        return json.loads(self.facts_data)

    @facts.setter
    def facts(self, value):
        self.facts_data = json.dumps(value, default=str) if value is not None else None

    @property
    def result(self):
        """Deserialize result_data JSON blob (None if unset)."""
        if not self.result_data:
            return None
        return json.loads(self.result_data)

    @result.setter
    def result(self, value):
        self.result_data = json.dumps(value, default=str) if value is not None else None

    def to_dict(self):
        return {
            'id': self.id,
            'user_id': self.user_id,
            'account_id': self.account_id,
            'status': self.status,
            'session_id': self.session_id,
            'created_at': self.created_at.isoformat() if self.created_at else None,
            'completed_at': self.completed_at.isoformat() if self.completed_at else None,
            'apps_scanned': self.apps_scanned,
            'apps_total': self.apps_total,
            'error_message': self.error_message,
        }


class TrafficAdvisorScan(db.Model):
    """One Traffic Analysis Advisor run over a single WaaS account.

    Weighted like `ConsolidationScan` and for the same reason: a scan is
    roughly `apps + 7 x apps-above-floor` exact log counts — ~380 calls and
    five minutes on a 95-application account — so the user may refresh or
    reconnect but will not close the laptop. The **result** is durable, so
    reopening the report is a database read; **progress** is SocketIO-only.

    `facts_data` holds the raw per-application measures and `result_data` the
    scored report. Keeping them apart is what makes the scoring and clustering
    rules tunable against a captured production account without re-running the
    API calls — the floors, the share thresholds and the family signature were
    all settled that way, by replaying one capture.
    """
    __tablename__ = 'traffic_advisor_scans'

    STATUS_PENDING = 'pending'
    STATUS_SCANNING = 'scanning'
    STATUS_COMPLETE = 'complete'
    STATUS_ERROR = 'error'

    TERMINAL_STATUSES = (STATUS_COMPLETE, STATUS_ERROR)
    ACTIVE_STATUSES = (STATUS_PENDING, STATUS_SCANNING)

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id', ondelete='CASCADE'),
                        nullable=False, index=True)
    account_id = db.Column(db.Integer, db.ForeignKey('waas_accounts.id', ondelete='CASCADE'),
                           nullable=False, index=True)
    status = db.Column(db.String(20), nullable=False, default=STATUS_PENDING, index=True)
    session_id = db.Column(db.String(36), unique=True, nullable=False, index=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False, index=True)
    completed_at = db.Column(db.DateTime, nullable=True)
    window_days = db.Column(db.Integer, nullable=False, default=30)
    #: Progress counters. `counts_done` is in API calls rather than
    #: applications because the two stages cost different amounts per app,
    #: so an app-based bar would stall visibly partway through.
    apps_total = db.Column(db.Integer, nullable=False, default=0)
    counts_done = db.Column(db.Integer, nullable=False, default=0)
    counts_total = db.Column(db.Integer, nullable=False, default=0)
    #: False when the v2 bandwidth report was unavailable for this account —
    #: which is a different claim from the account having no traffic, and
    #: changes which floor the scan was able to apply.
    bytes_available = db.Column(db.Boolean, nullable=False, default=False)
    facts_data = db.Column(db.Text, nullable=True)
    result_data = db.Column(db.Text, nullable=True)
    error_message = db.Column(db.Text, nullable=True)

    user = db.relationship('User', backref=db.backref('traffic_advisor_scans', lazy='dynamic'))
    account = db.relationship('WaasAccount',
                              backref=db.backref('traffic_advisor_scans', lazy='dynamic'))

    def __repr__(self):
        return f'<TrafficAdvisorScan {self.id}: account={self.account_id} [{self.status}]>'

    @property
    def is_active(self):
        return self.status in self.ACTIVE_STATUSES

    @property
    def facts(self):
        if not self.facts_data:
            return None
        return json.loads(self.facts_data)

    @facts.setter
    def facts(self, value):
        self.facts_data = json.dumps(value, default=str) if value is not None else None

    @property
    def result(self):
        if not self.result_data:
            return None
        return json.loads(self.result_data)

    @result.setter
    def result(self, value):
        self.result_data = json.dumps(value, default=str) if value is not None else None

    def to_dict(self):
        return {
            'id': self.id,
            'account_id': self.account_id,
            'status': self.status,
            'session_id': self.session_id,
            'created_at': self.created_at.isoformat() if self.created_at else None,
            'completed_at': self.completed_at.isoformat() if self.completed_at else None,
            'window_days': self.window_days,
            'apps_total': self.apps_total,
            'counts_done': self.counts_done,
            'counts_total': self.counts_total,
            'bytes_available': self.bytes_available,
            'error_message': self.error_message,
        }


class SecurityMetricSnapshot(db.Model):
    """Point-in-time snapshot of an app's WAF security metrics, captured
    periodically so the security dashboard can plot a persisted trend line
    instead of only showing the current live window."""
    __tablename__ = 'security_metric_snapshots'

    id = db.Column(db.Integer, primary_key=True)
    account_id = db.Column(db.Integer, db.ForeignKey('waas_accounts.id', ondelete='CASCADE'),
                           nullable=False, index=True)
    app_id = db.Column(db.String(255), nullable=False, index=True)
    app_name = db.Column(db.String(255), nullable=False)
    captured_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False, index=True)
    quick_range = db.Column(db.String(20), nullable=False)
    blocked_count = db.Column(db.Integer, default=0)
    unique_ip_count = db.Column(db.Integer, default=0)
    unique_rule_count = db.Column(db.Integer, default=0)
    top_rules_data = db.Column(db.Text, nullable=True)  # JSON: [{key, count}, ...]
    top_ips_data = db.Column(db.Text, nullable=True)    # JSON: [{key, count}, ...]
    top_urls_data = db.Column(db.Text, nullable=True)   # JSON: [{key, count}, ...]

    account = db.relationship('WaasAccount', backref=db.backref('security_metric_snapshots', lazy='dynamic'))

    def __repr__(self):
        return f'<SecurityMetricSnapshot {self.id}: {self.app_id} @ {self.captured_at}>'

    @property
    def top_rules(self):
        return json.loads(self.top_rules_data) if self.top_rules_data else []

    @top_rules.setter
    def top_rules(self, value):
        self.top_rules_data = json.dumps(value) if value is not None else None

    @property
    def top_ips(self):
        return json.loads(self.top_ips_data) if self.top_ips_data else []

    @top_ips.setter
    def top_ips(self, value):
        self.top_ips_data = json.dumps(value) if value is not None else None

    @property
    def top_urls(self):
        return json.loads(self.top_urls_data) if self.top_urls_data else []

    @top_urls.setter
    def top_urls(self, value):
        self.top_urls_data = json.dumps(value) if value is not None else None

    def to_dict(self):
        return {
            'id': self.id,
            'account_id': self.account_id,
            'app_id': self.app_id,
            'app_name': self.app_name,
            'captured_at': self.captured_at.isoformat() if self.captured_at else None,
            'quick_range': self.quick_range,
            'blocked_count': self.blocked_count,
            'unique_ip_count': self.unique_ip_count,
            'unique_rule_count': self.unique_rule_count,
            'top_rules': self.top_rules,
            'top_ips': self.top_ips,
            'top_urls': self.top_urls,
        }


class AppTrafficSnapshot(db.Model):
    """Cached traffic volume for one application, shown as a hint on the
    application list so a user can see which apps are worth analysing.

    Unlike SecurityMetricSnapshot above — which this otherwise mirrors — this
    is a cache and not a history. There is one row per
    (account, app, window) and it is refreshed in place, because nothing here
    is plotted over time; it exists only to avoid re-querying the API on
    every page load.

    The two measures come from different APIs with different credential
    requirements, which is why they are independently nullable:

    - ``requests`` is an exact count from the v4 logs API and is available on
      any account.
    - ``metered_bytes`` and ``bad_share`` come from the v2 bandwidth report,
      which needs v2 email/password credentials. On an API-key-only account
      they stay None, and the UI shows a dash rather than a zero — an
      unmeasured value and a measured zero are not the same claim.
    """
    __tablename__ = 'app_traffic_snapshots'
    __table_args__ = (
        db.UniqueConstraint('account_id', 'app_name', 'window_days',
                            name='uq_app_traffic_snapshot_scope'),
    )

    id = db.Column(db.Integer, primary_key=True)
    account_id = db.Column(db.Integer, db.ForeignKey('waas_accounts.id', ondelete='CASCADE'),
                           nullable=False, index=True)
    app_name = db.Column(db.String(255), nullable=False, index=True)
    window_days = db.Column(db.Integer, nullable=False, default=30)
    captured_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False, index=True)
    requests = db.Column(db.Integer, nullable=True)
    metered_bytes = db.Column(db.BigInteger, nullable=True)
    bad_share = db.Column(db.Float, nullable=True)
    #: Why the request count is missing, when it is. Distinguishes an app whose
    #: count failed from one that was simply never asked about.
    error = db.Column(db.String(255), nullable=True)

    account = db.relationship('WaasAccount', backref=db.backref('app_traffic_snapshots', lazy='dynamic'))

    def __repr__(self):
        return f'<AppTrafficSnapshot {self.id}: {self.app_name} @ {self.captured_at}>'

    def to_dict(self):
        return {
            'app_name': self.app_name,
            'window_days': self.window_days,
            'captured_at': self.captured_at.isoformat() if self.captured_at else None,
            'requests': self.requests,
            'metered_bytes': self.metered_bytes,
            'bad_share': self.bad_share,
            'error': self.error,
        }


class LogPull(db.Model):
    """A log-collection job for the traffic reduction analysis feature.

    Rows live on disk under `instance/log_pulls/<id>/` (see
    `app.logpull.store`); this row holds the plan, durable progress, and the
    analysis result.

    **Progress lives here, not only in SocketIO events.** A pull can run for
    hours, so the user will close the tab, refresh, reconnect from another
    machine, and survive a service restart. Progress that existed only as
    emitted events would serve none of that, so the row is the source of
    truth and SocketIO is the optimization layered on top — the inverse of
    the weighting SiteProfile uses for its seconds-long probes.
    """
    __tablename__ = 'log_pulls'

    STATUS_PENDING = 'pending'
    STATUS_RUNNING = 'running'
    STATUS_COMPLETE = 'complete'
    STATUS_ERROR = 'error'
    STATUS_CANCELLED = 'cancelled'
    STATUS_INTERRUPTED = 'interrupted'
    STATUS_ABORTED_DISK = 'aborted_disk'

    #: Statuses from which no further work will happen.
    TERMINAL_STATUSES = (
        STATUS_COMPLETE, STATUS_ERROR, STATUS_CANCELLED, STATUS_ABORTED_DISK,
    )
    #: Statuses that still occupy the single pull slot.
    ACTIVE_STATUSES = (STATUS_PENDING, STATUS_RUNNING)

    #: One active *standalone* pull, enforced by the database rather than by
    #: the route that checks first and inserts later. `wsgi.py` monkey-patches
    #: gevent, and `create_pull` yields the event loop inside `preflight()`
    #: between its `active_pull()` check and this INSERT — so two overlapping
    #: submissions can both pass the check. A partial unique index over a
    #: constant makes the second INSERT fail instead; routes/traffic.py
    #: translates that into the same "already running" message.
    #:
    #: **Scoped to `comparison_id IS NULL` on purpose.** A comparison arms all
    #: of its immediately-collectable windows at once, as several child rows in
    #: STATUS_PENDING, and drains them one at a time — so pending children are
    #: a queue, not concurrent work, and a blanket index would make arming any
    #: comparison with more than one settled window fail outright.
    #:
    #: Mutual exclusion *between* a comparison and a standalone pull is kept
    #: where it belongs, in the application: `create_pull` refuses while any
    #: pull is active (children included), and `run_due_comparisons` refuses
    #: to start while any pull holds the slot. Neither of those races itself —
    #: the scheduler is a single job — so only the standalone path needs a
    #: database backstop.
    #:
    #: Declared here as well as in migration e5b2c70f41aa because `wsgi.py`
    #: calls `db.create_all()` at import: a deployment created from the models
    #: rather than from migrations would otherwise have no index at all.
    #:
    #: The WHERE clause must list exactly ACTIVE_STATUSES; both are built from
    #: the same constants below so they cannot drift apart.
    __table_args__ = (
        db.Index(
            'ix_log_pulls_single_active',
            text('1'),
            unique=True,
            sqlite_where=text(
                'comparison_id IS NULL AND status IN (' + ', '.join(
                    f"'{s}'" for s in (STATUS_PENDING, STATUS_RUNNING)) + ')'
            ),
        ),
    )

    PHASE_QUEUED = 'queued'
    PHASE_COUNTING = 'counting'
    PHASE_FETCHING = 'fetching'
    PHASE_ANALYZING = 'analyzing'
    #: The two opt-in follow-ups, which send live requests to the customer's
    #: origin. They run before the status flips to complete, because the watch
    #: page redirects on that flip and would otherwise land the user on a
    #: results page whose cards are still filling in.
    PHASE_PROBING = 'probing'
    PHASE_PROPOSING = 'proposing'
    PHASE_DONE = 'done'

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id', ondelete='CASCADE'),
                        nullable=False, index=True)
    account_id = db.Column(db.Integer, db.ForeignKey('waas_accounts.id', ondelete='CASCADE'),
                           nullable=False, index=True)
    app_id = db.Column(db.String(255), nullable=False, index=True)
    app_name = db.Column(db.String(255), nullable=False)

    # --- plan ---
    mode = db.Column(db.String(10), nullable=False, default='sample')
    window_days = db.Column(db.Integer, nullable=False, default=7)
    range_start = db.Column(db.Integer, nullable=False)   # epoch seconds, inclusive
    range_end = db.Column(db.Integer, nullable=False)     # epoch seconds, exclusive
    sample_window_seconds = db.Column(db.Integer, nullable=False, default=300)
    sample_slot_seconds = db.Column(db.Integer, nullable=False, default=7200)

    # --- lifecycle ---
    status = db.Column(db.String(20), nullable=False, default=STATUS_PENDING, index=True)
    session_id = db.Column(db.String(36), unique=True, nullable=False, index=True)
    cancel_requested = db.Column(db.Boolean, nullable=False, default=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False, index=True)
    started_at = db.Column(db.DateTime, nullable=True)
    completed_at = db.Column(db.DateTime, nullable=True)
    error_message = db.Column(db.Text, nullable=True)

    # --- durable progress (throttled writes; never per page) ---
    phase = db.Column(db.String(20), nullable=False, default=PHASE_QUEUED)
    rows_expected = db.Column(db.Integer, nullable=False, default=0)
    rows_fetched = db.Column(db.Integer, nullable=False, default=0)
    pages_fetched = db.Column(db.Integer, nullable=False, default=0)
    days_total = db.Column(db.Integer, nullable=False, default=0)
    days_done = db.Column(db.Integer, nullable=False, default=0)
    bytes_on_disk = db.Column(db.BigInteger, nullable=False, default=0)
    current_window_start = db.Column(db.Integer, nullable=True)
    eta_seconds = db.Column(db.Integer, nullable=True)
    truncated_windows = db.Column(db.Integer, nullable=False, default=0)

    #: Run the header audit and robots.txt proposal when collection finishes.
    #: Stored on the row rather than passed to the task because a pull can be
    #: resumed after a service restart, and the user's consent to probe their
    #: origin has to survive that. Off for every pull created before the
    #: option existed.
    auto_followups = db.Column(db.Boolean, nullable=False, default=False)

    # --- retention ---
    raw_expires_at = db.Column(db.DateTime, nullable=True, index=True)
    raw_deleted = db.Column(db.Boolean, nullable=False, default=False)
    #: Exempt from the nightly raw sweep. Set on the windows of a comparison
    #: the user has pinned, so a baseline stays re-analysable.
    pinned = db.Column(db.Boolean, nullable=False, default=False)

    # --- comparison membership ---
    #: Set when this pull is one window of a `TrafficComparison`. Null for an
    #: ordinary standalone pull, which is still the common case.
    comparison_id = db.Column(
        db.Integer, db.ForeignKey('traffic_comparisons.id', ondelete='CASCADE'),
        nullable=True, index=True)
    window_label = db.Column(db.String(40), nullable=True)

    # --- results ---
    result_data = db.Column(db.Text, nullable=True)   # JSON: aggregates + findings
    report_data = db.Column(db.Text, nullable=True)   # JSON: rendered report model

    user = db.relationship('User', backref=db.backref('log_pulls', lazy='dynamic'))
    account = db.relationship('WaasAccount', backref=db.backref('log_pulls', lazy='dynamic'))

    def __repr__(self):
        return f'<LogPull {self.id}: {self.app_name} {self.mode} [{self.status}]>'

    @property
    def result(self):
        return json.loads(self.result_data) if self.result_data else None

    @result.setter
    def result(self, value):
        self.result_data = json.dumps(value) if value is not None else None

    @property
    def report(self):
        return json.loads(self.report_data) if self.report_data else None

    @report.setter
    def report(self, value):
        self.report_data = json.dumps(value) if value is not None else None

    @property
    def is_active(self):
        return self.status in self.ACTIVE_STATUSES

    @property
    def percent(self):
        """Progress as a true fraction of the exact pre-flight row count.

        `rows_expected` comes from a count query made before fetching began,
        so this is a real denominator rather than an estimate. Capped at 99
        while running: live traffic can push the actual total past the
        pre-flight figure, and a bar that reads 100% mid-pull is worse than
        one that waits.
        """
        if self.status == self.STATUS_COMPLETE:
            return 100
        if not self.rows_expected:
            return 0
        return min(99, int(self.rows_fetched * 100 / self.rows_expected))

    @property
    def range_seconds(self):
        return max(0, (self.range_end or 0) - (self.range_start or 0))

    @property
    def range_label(self):
        """Compact span of the collected range — `7d`, `2h`, `90m`.

        Derived from the range rather than from `window_days`, because a
        custom range need not be a whole number of days and rendering a
        two-hour window as "0d" (or, worse, rounding it to "1d") would
        misdescribe every figure measured over it.
        """
        span = self.range_seconds
        if not span:
            return '—'
        if span % 86400 == 0:
            return f'{span // 86400}d'
        if span % 3600 == 0:
            return f'{span // 3600}h'
        if span >= 3600:
            return f'{span / 3600:.1f}h'
        return f'{max(1, span // 60)}m'

    @property
    def range_description(self):
        """The span plus where it sits — `2h ending 2026-10-06 19:20 UTC`.

        A preset pull ends at the moment it was started, so the end time adds
        little; a custom range is meaningless without it. One format serves
        both rather than guessing which kind this row is.
        """
        if not self.range_end:
            return self.range_label
        ends = datetime.fromtimestamp(self.range_end, tz=timezone.utc)
        return f'{self.range_label} ending {ends.strftime("%Y-%m-%d %H:%M")} UTC'

    def to_dict(self):
        return {
            'id': self.id,
            'account_id': self.account_id,
            'app_id': self.app_id,
            'app_name': self.app_name,
            'mode': self.mode,
            'window_days': self.window_days,
            'range_start': self.range_start,
            'range_end': self.range_end,
            'range_label': self.range_label,
            'range_description': self.range_description,
            'status': self.status,
            'phase': self.phase,
            'percent': self.percent,
            'rows_expected': self.rows_expected,
            'rows_fetched': self.rows_fetched,
            'pages_fetched': self.pages_fetched,
            'days_total': self.days_total,
            'days_done': self.days_done,
            'bytes_on_disk': self.bytes_on_disk,
            'current_window_start': self.current_window_start,
            'eta_seconds': self.eta_seconds,
            'truncated_windows': self.truncated_windows,
            'cancel_requested': self.cancel_requested,
            'raw_deleted': self.raw_deleted,
            'raw_expires_at': self.raw_expires_at.isoformat() if self.raw_expires_at else None,
            'created_at': self.created_at.isoformat() if self.created_at else None,
            'started_at': self.started_at.isoformat() if self.started_at else None,
            'completed_at': self.completed_at.isoformat() if self.completed_at else None,
            'error_message': self.error_message,
            'comparison_id': self.comparison_id,
            'window_label': self.window_label,
        }


class TrafficComparison(db.Model):
    """A before/after measurement of one configuration change.

    Each window is an ordinary `LogPull` child rather than a bespoke
    collection path, so every window inherits durable progress, SocketIO
    mirroring, cancel, resume-from-checkpoint and the disk-abort guard with
    no second implementation to keep in step.

    **The `after` child row is not created when the comparison is armed.**
    `before` and the control windows are already in the past and immutable at
    that moment, but `after` is not — and `LogPull.STATUS_PENDING` counts as
    active, so creating its row early would hold the portal's single pull
    slot for however many hours the window takes to elapse and block every
    other user. The plan lives here; the scheduler creates the child when
    `after_due_at` passes.
    """
    __tablename__ = 'traffic_comparisons'

    STATUS_PENDING = 'pending'
    STATUS_COLLECTING = 'collecting'
    #: Past windows are done; the `after` window has not elapsed yet.
    STATUS_WAITING = 'waiting'
    STATUS_ANALYZING = 'analyzing'
    STATUS_COMPLETE = 'complete'
    STATUS_ERROR = 'error'
    STATUS_CANCELLED = 'cancelled'
    STATUS_INTERRUPTED = 'interrupted'

    TERMINAL_STATUSES = (STATUS_COMPLETE, STATUS_ERROR, STATUS_CANCELLED)
    #: Statuses occupying the pull slot. `waiting` is deliberately absent —
    #: a comparison waiting on wall-clock holds nothing.
    BUSY_STATUSES = (STATUS_PENDING, STATUS_COLLECTING, STATUS_ANALYZING)

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id', ondelete='CASCADE'),
                        nullable=False, index=True)
    account_id = db.Column(db.Integer, db.ForeignKey('waas_accounts.id', ondelete='CASCADE'),
                           nullable=False, index=True)
    app_id = db.Column(db.String(255), nullable=False, index=True)
    app_name = db.Column(db.String(255), nullable=False)

    # --- plan ---
    change_at = db.Column(db.Integer, nullable=False)        # epoch seconds
    duration_seconds = db.Column(db.Integer, nullable=False, default=7200)
    guard_seconds = db.Column(db.Integer, nullable=False, default=180)
    control_days = db.Column(db.Integer, nullable=False, default=1)
    focus_url = db.Column(db.String(500), nullable=True)
    segments_data = db.Column(db.Text, nullable=True)        # JSON list
    change_note = db.Column(db.String(500), nullable=True)

    # --- lifecycle ---
    status = db.Column(db.String(20), nullable=False, default=STATUS_PENDING, index=True)
    session_id = db.Column(db.String(36), unique=True, nullable=False, index=True)
    cancel_requested = db.Column(db.Boolean, nullable=False, default=False)
    current_label = db.Column(db.String(40), nullable=True)
    after_due_at = db.Column(db.DateTime, nullable=True, index=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False, index=True)
    started_at = db.Column(db.DateTime, nullable=True)
    completed_at = db.Column(db.DateTime, nullable=True)
    error_message = db.Column(db.Text, nullable=True)

    # --- progress ---
    #: Exact: the sum of one count query per planned window, run at arming.
    rows_expected = db.Column(db.Integer, nullable=False, default=0)
    windows_total = db.Column(db.Integer, nullable=False, default=0)

    # --- retention ---
    pinned = db.Column(db.Boolean, nullable=False, default=False)

    # --- results ---
    result_data = db.Column(db.Text, nullable=True)
    report_data = db.Column(db.Text, nullable=True)

    user = db.relationship('User', backref=db.backref('traffic_comparisons', lazy='dynamic'))
    account = db.relationship('WaasAccount',
                              backref=db.backref('traffic_comparisons', lazy='dynamic'))
    windows = db.relationship(
        'LogPull', backref=db.backref('comparison'),
        order_by='LogPull.id', lazy='select',
    )

    def __repr__(self):
        return f'<TrafficComparison {self.id}: {self.app_name} [{self.status}]>'

    # --- JSON columns -----------------------------------------------------

    @property
    def segments(self):
        return json.loads(self.segments_data) if self.segments_data else []

    @segments.setter
    def segments(self, value):
        self.segments_data = json.dumps(list(value)) if value else None

    @property
    def result(self):
        return json.loads(self.result_data) if self.result_data else None

    @result.setter
    def result(self, value):
        self.result_data = json.dumps(value) if value is not None else None

    @property
    def report(self):
        return json.loads(self.report_data) if self.report_data else None

    @report.setter
    def report(self, value):
        self.report_data = json.dumps(value) if value is not None else None

    # --- progress ---------------------------------------------------------

    @property
    def is_busy(self):
        return self.status in self.BUSY_STATUSES

    @property
    def rows_fetched(self):
        return sum(pull.rows_fetched or 0 for pull in self.windows)

    @property
    def windows_done(self):
        return sum(1 for pull in self.windows
                   if pull.status == LogPull.STATUS_COMPLETE)

    @property
    def percent(self):
        if self.status == self.STATUS_COMPLETE:
            return 100
        if not self.rows_expected:
            return 0
        return min(99, int(self.rows_fetched * 100 / self.rows_expected))

    @property
    def observed_rate(self):
        """Rows per second across time actually spent collecting.

        Measured from the children's own start/finish times rather than from
        the parent's elapsed wall-clock, because a comparison can sit in
        `waiting` for hours between windows. Counting that idle time as
        throughput would make the ETA grow the longer the portal waits, which
        is precisely backwards.
        """
        rows = 0
        seconds = 0.0
        now = datetime.utcnow()
        for pull in self.windows:
            if not pull.started_at:
                continue
            rows += pull.rows_fetched or 0
            ended = pull.completed_at or now
            seconds += max(0.0, (ended - pull.started_at).total_seconds())
        if rows <= 0 or seconds <= 0:
            return None
        return rows / seconds

    @property
    def eta_seconds(self):
        """Seconds of collection remaining, or None when it cannot be known.

        `None` while waiting on wall-clock: the figure that matters then is
        the countdown to `after_due_at`, and reporting a two-minute
        collection estimate beside a two-hour wait would be worse than
        reporting nothing.
        """
        if self.status == self.STATUS_WAITING:
            return None
        rate = self.observed_rate
        if rate is None or not self.rows_expected:
            return None
        remaining = self.rows_expected - self.rows_fetched
        if remaining <= 0:
            return None
        return int(remaining / rate)

    @property
    def waiting_seconds(self):
        """Seconds until the `after` window can be collected, or None."""
        if self.status != self.STATUS_WAITING or not self.after_due_at:
            return None
        return max(0, int((self.after_due_at - datetime.utcnow()).total_seconds()))

    def window(self, label):
        for pull in self.windows:
            if pull.window_label == label:
                return pull
        return None

    def to_dict(self):
        return {
            'id': self.id,
            'app_id': self.app_id,
            'app_name': self.app_name,
            'change_at': self.change_at,
            'duration_seconds': self.duration_seconds,
            'guard_seconds': self.guard_seconds,
            'control_days': self.control_days,
            'focus_url': self.focus_url,
            'segments': self.segments,
            'status': self.status,
            'current_label': self.current_label,
            'percent': self.percent,
            'rows_expected': self.rows_expected,
            'rows_fetched': self.rows_fetched,
            'windows_total': self.windows_total,
            'windows_done': self.windows_done,
            'eta_seconds': self.eta_seconds,
            'waiting_seconds': self.waiting_seconds,
            'after_due_at': self.after_due_at.isoformat() if self.after_due_at else None,
            'pinned': self.pinned,
            'cancel_requested': self.cancel_requested,
            'error_message': self.error_message,
            'created_at': self.created_at.isoformat() if self.created_at else None,
            'completed_at': self.completed_at.isoformat() if self.completed_at else None,
            'windows': [
                {
                    'label': pull.window_label,
                    'pull_id': pull.id,
                    'status': pull.status,
                    'percent': pull.percent,
                    'rows_fetched': pull.rows_fetched,
                    'rows_expected': pull.rows_expected,
                    'range_start': pull.range_start,
                    'range_end': pull.range_end,
                }
                for pull in self.windows
            ],
        }


class MigrationAssessment(db.Model):
    """One Migration Assessment over one uploaded WAF appliance config export.

    Unlike every other analysis record in this portal, this one has **no
    `account_id`**. A migration assessment is the thing an SA runs *before* the
    customer has a WaaS account — requiring one would block the main use case.
    Ownership is therefore the user alone. (Phase 3 may add a nullable link to
    a target account for tier arithmetic; it is left out here rather than
    carried unused, because a nullable FK with no reader is still a row other
    code has to remember to clean up.)

    Nothing here is a scan: parsing a JSON file is milliseconds, so there is no
    status machine, no SocketIO room and no background task. Upload, parse,
    persist, render.

    **The uploaded file itself is never stored.** `inventory_data` holds the
    normalised, *scrubbed* result of parsing it — see `app/migration/scrub.py`
    for what is removed before it ever reaches here. The provenance columns
    record which file this was without keeping its bytes.

    `inventory_data` and `result_data` are separate for the reason
    `ConsolidationScan` splits facts from result: the report is a pure function
    of the inventory, so improving the capability table can be replayed against
    captured real exports instead of asking a customer for the file again.
    """
    __tablename__ = 'migration_assessments'

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id', ondelete='CASCADE'),
                        nullable=False, index=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False, index=True)

    # --- provenance: which file this was, without its contents ---
    source_filename = db.Column(db.String(255), nullable=True)
    source_bytes = db.Column(db.Integer, nullable=False, default=0)
    #: Lets a user tell two uploads apart, and spot a re-upload of the same file.
    source_sha256 = db.Column(db.String(64), nullable=True, index=True)
    appliance_version = db.Column(db.String(64), nullable=True)
    label = db.Column(db.String(120), nullable=True)

    # --- results ---
    inventory_data = db.Column(db.Text, nullable=True)  # JSON: scrubbed object inventory
    result_data = db.Column(db.Text, nullable=True)     # JSON: rendered report (phase 2)
    #: JSON: result of the opt-in live DNS/TLS check (phase 3). Kept out of
    #: `result_data` on purpose — that column is regenerated from the
    #: inventory by `rebuild`, and a probe result is *not* derivable from the
    #: inventory. Merging them would mean every re-run either silently
    #: discarded the probe or silently re-issued network calls to a
    #: customer's hosts.
    liveness_data = db.Column(db.Text, nullable=True)
    liveness_at = db.Column(db.DateTime, nullable=True)

    user = db.relationship('User', backref=db.backref('migration_assessments', lazy='dynamic'))

    def __repr__(self):
        return f'<MigrationAssessment {self.id}: {self.source_filename}>'

    @property
    def inventory(self):
        """Deserialize inventory_data JSON blob (None if unset)."""
        if not self.inventory_data:
            return None
        return json.loads(self.inventory_data)

    @inventory.setter
    def inventory(self, value):
        self.inventory_data = json.dumps(value, default=str) if value is not None else None

    @property
    def result(self):
        """Deserialize result_data JSON blob (None if unset)."""
        if not self.result_data:
            return None
        return json.loads(self.result_data)

    @result.setter
    def result(self, value):
        self.result_data = json.dumps(value, default=str) if value is not None else None

    @property
    def liveness(self):
        """Deserialize liveness_data JSON blob (None if never probed)."""
        if not self.liveness_data:
            return None
        return json.loads(self.liveness_data)

    @liveness.setter
    def liveness(self, value):
        self.liveness_data = json.dumps(value, default=str) if value is not None else None

    @property
    def display_label(self):
        """What to call this assessment in a list."""
        return self.label or self.source_filename or f'Assessment {self.id}'

    def to_dict(self):
        return {
            'id': self.id,
            'user_id': self.user_id,
            'created_at': self.created_at.isoformat() if self.created_at else None,
            'source_filename': self.source_filename,
            'source_bytes': self.source_bytes,
            'source_sha256': self.source_sha256,
            'appliance_version': self.appliance_version,
            'label': self.label,
        }
