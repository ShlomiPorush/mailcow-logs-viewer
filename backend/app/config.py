import os
import re
import ipaddress
from functools import lru_cache
from urllib.parse import urlsplit
from pydantic_settings import BaseSettings
from pydantic import TypeAdapter, Field, validator, field_validator, model_validator
from typing import Callable, List, Optional, Any, Dict
import logging
import threading

from . import i18n
from .theme_colors import THEME_COLOR_DEFAULTS, normalize_theme_color

logger = logging.getLogger(__name__)

_cached_active_domains: Optional[List[str]] = None
_cached_domains_complete: Optional[str] = None
_cached_hosted_domains: set = set()

_DEFAULT_PORTS = {"http": 80, "https": 443}


_HOST_CHARACTERS = re.compile(r"[\w.:-]+")


def normalize_origin(value: str) -> Optional[str]:
    value = (value or "").strip()
    if value.endswith("/"):
        value = value[:-1]
    try:
        parts = urlsplit(value)
        port = parts.port
    except ValueError:
        return None
    scheme = parts.scheme.lower()
    if (scheme not in _DEFAULT_PORTS or not parts.hostname or parts.username or parts.password
            or parts.path or parts.query or parts.fragment):
        return None
    host = parts.hostname.lower()
    if not _HOST_CHARACTERS.fullmatch(host):
        return None
    if ":" in host:
        host = f"[{host}]"
    if port and port != _DEFAULT_PORTS[scheme]:
        host = f"{host}:{port}"
    return f"{scheme}://{host}"


@lru_cache(maxsize=8)
def _known_app_url(raw: str) -> str:
    if not raw.strip():
        return ""
    origin = normalize_origin(raw)
    if origin is None:
        logger.warning("Ignoring APP_URL: use an address without a path, such as https://logs.example.com")
    return origin or ""


@lru_cache(maxsize=8)
def _parse_cors_origins(raw: str) -> tuple:
    origins = []
    for entry in (raw or "").split(","):
        if not entry.strip():
            continue
        origin = normalize_origin(entry)
        if origin is None:
            logger.warning("Ignoring CORS_ALLOWED_ORIGINS entry %r: list exact origins such as "
                           "https://dashboard.example.com", entry.strip()[:200])
        elif origin not in origins:
            origins.append(origin)
    return tuple(origins)

_DB_ONLY_KEYS = frozenset({"postgres_host", "postgres_port", "postgres_user", "postgres_password", "postgres_db"})
_EDIT_VIA_UI_FLAG_KEY = "edit_settings_via_ui_enabled"

SECRET_SETTING_KEYS = (
    "postgres_password", "mailcow_api_key", "mailcow_api_key_rw", "auth_password",
    "session_secret_key", "oauth2_client_secret", "smtp_password", "dmarc_imap_password",
    "rspamd_password", "maxmind_license_key",
)
_REQUIRED_SECRET_KEYS = frozenset({"postgres_password", "mailcow_api_key"})
_PUBLIC_EXAMPLE_SECRETS = frozenset({
    "changeme", "a7f3c8e2-4b1d-4f9a-8c3e-7d2f1a9b5e4c", "abc123-def456-ghi789", "pass",
    "your-api-key-here", "your_api_key_here", "your-rw-api-key-here", "your-password",
    "your_password", "your_secure_password", "your_smtp_password", "your_app_password",
    "your_key", "your_license_key", "your_license_key_here", "your-client-secret",
    "your-client-secret-from-authentik", "your-client-secret-from-keycloak",
    "your-client-secret-from-mailcow", "your-google-client-secret", "your-azure-client-secret",
    "your-random-secret-key", "demo", "demo-lock", "ci", "ci-placeholder", "test", "test-key",
})
_SECRET_HINTS = {
    "postgres_password": "Generate one with openssl rand -hex 32, set it as the database user's "
                         "password (ALTER USER) and put the same value in .env.",
    "mailcow_api_key": "Create an API key in mailcow and put it in .env.",
    "mailcow_api_key_rw": "Create a read-write API key in mailcow.",
}


def secret_setting_problem(key: str, value: Any) -> Optional[str]:
    if value is None:
        return "is not set" if key in _REQUIRED_SECRET_KEYS else None
    text = str(value).strip()
    if not text:
        return "is empty" if key in _REQUIRED_SECRET_KEYS or value else None
    text = text.casefold()
    if text in _PUBLIC_EXAMPLE_SECRETS or text.startswith("replace-with-"):
        return "is an example value from the documentation, which anyone can read"
    return None


def _secret_setting_message(key: str, problem: str) -> str:
    hint = _SECRET_HINTS.get(key, "Set a value of your own.")
    return f"{key.upper()} {problem}. {hint}"


def basic_admin_can_sign_in(source: Any) -> bool:
    name = source.auth_username or ""
    return bool(source.is_basic_auth_enabled and name.strip() and ":" not in name and name.isprintable())


def sign_in_problem(source: Any) -> Optional[str]:
    if source.is_basic_auth_enabled and not (source.auth_password or "").strip():
        return ("Basic Auth is on (BASIC_AUTH_ENABLED, or the older AUTH_ENABLED), but AUTH_PASSWORD is not "
                "set. Set AUTH_PASSWORD, or turn Basic Auth off.")
    if source.is_oauth2_enabled and not (source.oauth2_client_secret or "").strip():
        return ("OAuth2 is on, but OAUTH2_CLIENT_SECRET is not set. Set the client secret from your "
                "provider, or turn OAuth2 off.")
    return None

ALL_RAW_LOG_SERVICES = [
    'acme', 'api', 'autodiscover', 'dovecot', 'netfilter',
    'postfix', 'ratelimited', 'rspamd-history', 'sogo', 'watchdog'
]

GEOIP_SOURCES = ('maxmind', 'ip2location', 'off')


def normalize_geoip_source(value) -> Optional[str]:
    source = str(value or '').strip().lower()
    if not source:
        return None
    if source not in GEOIP_SOURCES:
        logger.warning(f"Invalid GeoIP source '{value}', choosing the source automatically")
        return None
    return source

_HOSTNAME_RE = re.compile(
    r'^(?=.{1,253}$)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?'
    r'(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$'
)


def _validate_manual_hosts_value(v: str, field_name: str) -> str:
    if not v or not v.strip():
        return ''
    entries = [e.strip() for e in v.split(',') if e.strip()]
    normalized = []
    invalid = []
    for entry in entries:
        try:
            ipaddress.ip_address(entry)
            normalized.append(entry)
            continue
        except ValueError:
            pass
        lowered = entry.lower()
        if _HOSTNAME_RE.match(lowered):
            normalized.append(lowered)
        else:
            invalid.append(entry)
    if invalid:
        raise ValueError(
            f"{field_name} contains invalid entries: {', '.join(invalid)}. "
            "Provide a comma-separated list of IPv4/IPv6 addresses or hostnames."
        )
    return ','.join(normalized)


def _lenient_manual_hosts_list(value: str, setting_name: str) -> List[str]:
    if not value:
        return []
    result = []
    for entry in value.split(','):
        entry = entry.strip()
        if not entry:
            continue
        try:
            ipaddress.ip_address(entry)
            result.append(entry)
            continue
        except ValueError:
            pass
        lowered = entry.lower()
        if _HOSTNAME_RE.match(lowered):
            result.append(lowered)
        else:
            logger.warning(f"Ignoring invalid entry in {setting_name}: {entry}")
    return result

class Settings(BaseSettings):
    mailcow_url: str = Field(..., description="mailcow instance URL")
    mailcow_api_key: str = Field(..., description="mailcow API key (Read-Only)")
    mailcow_api_key_rw: Optional[str] = Field(
        default=None,
        description="mailcow API key (Read-Write) for edit operations"
    )
    mailcow_api_timeout: int = Field(default=30, description="API request timeout in seconds")
    mailcow_api_verify_ssl: bool = Field(
        default=True,
        description="Verify SSL certificates when connecting to mailcow API (set to false for development with self-signed certificates)"
    )
    
    blacklist_emails: str = Field(
        default="",
        description="Comma-separated addresses whose mail is not stored or shown in Messages"
    )
    
    fetch_interval: int = Field(default=60, description="Seconds between log fetches")
    fetch_count_postfix: int = Field(
        default=2000, 
        description="Postfix logs to fetch per API request (page size for paginated fetching)"
    )
    fetch_count_rspamd: int = Field(
        default=500, 
        description="Rspamd logs to fetch per API request (page size for paginated fetching)"
    )
    fetch_count_netfilter: int = Field(
        default=500, 
        description="Netfilter logs to fetch per request"
    )
    fetch_max_pages: int = Field(
        default=50,
        description="Maximum number of pages to fetch per cycle for Postfix/Rspamd (safety limit to prevent infinite loops)"
    )
    retention_days: int = Field(default=7, description="Days to keep logs")
    
    max_correlation_age_minutes: int = Field(
        default=10,
        description="Stop searching for correlations older than this (minutes)"
    )
    correlation_check_interval: int = Field(
        default=120,
        description="Seconds between correlation completion checks"
    )
    
    postgres_host: str = Field(default="db", description="PostgreSQL host")
    postgres_port: int = Field(default=5432, description="PostgreSQL port")
    postgres_user: str = Field(..., description="PostgreSQL username")
    postgres_password: str = Field(..., description="PostgreSQL password")
    postgres_db: str = Field(..., description="PostgreSQL database name")
    
    app_port: int = Field(default=8080, description="Application port")
    log_level: str = Field(
        default="WARNING",
        description="Logging level: DEBUG, INFO, WARNING, ERROR, CRITICAL"
    )
    tz: str = Field(
        default="",
        description="The app time zone, an IANA name such as Europe/Berlin (UTC when empty or unknown, see app_time.py)"
    )
    date_format: str = Field(
        default="browser",
        description="How dates are written: browser, DD/MM/YYYY, MM/DD/YYYY, DD.MM.YYYY or YYYY-MM-DD (see app_time.py)"
    )
    time_format: str = Field(
        default="24h",
        description="How times are written: 24h, 12h or browser (see app_time.py)"
    )
    app_language: str = Field(
        default="en",
        description="The system language: notifications and the interface for anyone without a language of their own (see i18n.py)"
    )
    app_url: str = Field(
        default="",
        description="The app's address, such as https://logs.example.com, for the links in emails and alerts"
    )

    @field_validator('app_url', mode='after')
    @classmethod
    def ignore_an_unusable_app_url(cls, v: str) -> str:
        return _known_app_url(v)

    app_title: str = Field(default="mailcow Logs Viewer", description="Application title")
    app_logo_url: str = Field(default="", description="Application logo URL (optional)")
    color_light_page: str = Field(default=THEME_COLOR_DEFAULTS["color_light_page"], description="Light theme page background color, #RRGGBB (see theme_colors.py)")
    color_light_content: str = Field(default=THEME_COLOR_DEFAULTS["color_light_content"], description="Light theme content background color, #RRGGBB (see theme_colors.py)")
    color_light_panels: str = Field(default=THEME_COLOR_DEFAULTS["color_light_panels"], description="Light theme panels color, #RRGGBB (see theme_colors.py)")
    color_light_lines: str = Field(default=THEME_COLOR_DEFAULTS["color_light_lines"], description="Light theme lines color, #RRGGBB (see theme_colors.py)")
    color_light_text: str = Field(default=THEME_COLOR_DEFAULTS["color_light_text"], description="Light theme text color, #RRGGBB (see theme_colors.py)")
    color_light_secondary_text: str = Field(default=THEME_COLOR_DEFAULTS["color_light_secondary_text"], description="Light theme secondary text color, #RRGGBB (see theme_colors.py)")
    color_dark_page: str = Field(default=THEME_COLOR_DEFAULTS["color_dark_page"], description="Dark theme page background color, #RRGGBB (see theme_colors.py)")
    color_dark_content: str = Field(default=THEME_COLOR_DEFAULTS["color_dark_content"], description="Dark theme content background color, #RRGGBB (see theme_colors.py)")
    color_dark_panels: str = Field(default=THEME_COLOR_DEFAULTS["color_dark_panels"], description="Dark theme panels color, #RRGGBB (see theme_colors.py)")
    color_dark_lines: str = Field(default=THEME_COLOR_DEFAULTS["color_dark_lines"], description="Dark theme lines color, #RRGGBB (see theme_colors.py)")
    color_dark_text: str = Field(default=THEME_COLOR_DEFAULTS["color_dark_text"], description="Dark theme text color, #RRGGBB (see theme_colors.py)")
    color_dark_secondary_text: str = Field(default=THEME_COLOR_DEFAULTS["color_dark_secondary_text"], description="Dark theme secondary text color, #RRGGBB (see theme_colors.py)")
    disabled_features: str = Field(
        default="",
        description="Comma-separated list of features to disable (hides page and stops related jobs). Valid: netfilter, queue, quarantine, suppressions, rspamd, domains, dmarc, mailbox-stats, rate-limits, logs, blacklist, devices (spam-filter: both suppressions and rspamd)"
    )
    
    edit_settings_via_ui_enabled: bool = Field(
        default=False,
        env="SETTINGS_EDIT_VIA_UI_ENABLED",
        description="Allow editing app settings from the web UI; overrides stored in DB"
    )

    @model_validator(mode="after")
    def _apply_edit_via_ui_from_env(self) -> "Settings":
        v = os.environ.get("SETTINGS_EDIT_VIA_UI_ENABLED", "").strip().lower()
        if v in ("true", "1", "yes"):
            object.__setattr__(self, "edit_settings_via_ui_enabled", True)
        return self
    
    debug: bool = Field(default=False, description="Debug mode")
    max_search_results: int = Field(default=1000, description="Max search results")
    csv_export_limit: int = Field(default=10000, description="CSV export row limit")
    scheduler_workers: int = Field(default=4, description="Background job workers")
    
    @field_validator('scheduler_workers', mode='after')
    @classmethod
    def clamp_scheduler_workers(cls, v: int) -> int:
        if v < 1:
            return 1
        if v > 64:
            return 64
        return v
    
    auth_enabled: bool = Field(
        default=False,
        description="Enable authentication (deprecated, use BASIC_AUTH_ENABLED and/or OAUTH2_ENABLED)"
    )
    basic_auth_enabled: bool = Field(
        default=False,
        description="Enable basic HTTP authentication"
    )
    auth_username: str = Field(
        default="admin",
        description="Basic auth username"
    )
    auth_password: str = Field(
        default="",
        description="Basic auth password (required if basic_auth_enabled=True)"
    )
    
    auth_max_failure_clients: int = Field(
        default=10000, ge=1,
        description="Maximum tracked Basic Auth failure clients per process"
    )

    oauth2_enabled: bool = Field(
        default=False,
        description="Enable OAuth2/OIDC authentication"
    )
    oauth2_provider_name: str = Field(
        default="OAuth2 Provider",
        description="Display name for the OAuth2 provider (e.g., 'mailcow', 'Keycloak')"
    )
    oauth2_issuer_url: Optional[str] = Field(
        default=None,
        description="OAuth2/OIDC issuer URL for discovery (e.g., https://mail.example.com or https://keycloak.example.com/realms/myrealm)"
    )
    oauth2_authorization_url: Optional[str] = Field(
        default=None,
        description="OAuth2 authorization endpoint (auto-discovered if issuer_url provided)"
    )
    oauth2_token_url: Optional[str] = Field(
        default=None,
        description="OAuth2 token endpoint (auto-discovered if issuer_url provided)"
    )
    oauth2_userinfo_url: Optional[str] = Field(
        default=None,
        description="OAuth2 UserInfo endpoint (auto-discovered if issuer_url provided)"
    )
    oauth2_client_id: Optional[str] = Field(
        default=None,
        description="OAuth2 client ID from provider"
    )
    oauth2_client_secret: Optional[str] = Field(
        default=None,
        description="OAuth2 client secret from provider"
    )
    oauth2_redirect_uri: Optional[str] = Field(
        default=None,
        description="OAuth2 redirect URI callback (e.g., https://your-app.example.com/api/auth/callback)"
    )
    oauth2_scopes: str = Field(
        default="openid profile email",
        description="OAuth2 scopes to request"
    )
    oauth2_use_oidc_discovery: bool = Field(
        default=True,
        description="Enable OIDC discovery (uses .well-known/openid-configuration)"
    )
    oauth2_trust_unverified_email: bool = Field(
        default=False,
        description="Match users on the list even when the provider reports email_verified=false"
    )
    cors_allowed_origins: str = Field(
        default="",
        description="Comma-separated exact origins (scheme://host[:port]) that may call the API "
                    "from another site with the user's session. Empty: same-origin only."
    )
    session_secret_key: str = Field(
        default="",
        description="Secret key for signing session cookies (required if oauth2_enabled=True)"
    )
    session_expiry_hours: int = Field(
        default=24,
        description="Longest session in hours, counted from sign-in whatever the activity"
    )
    session_idle_enabled: bool = Field(
        default=False,
        description="Sign out a browser session after a period without activity"
    )
    session_idle_timeout_minutes: int = Field(
        default=60, ge=5, le=1440,
        description="Minutes without activity before a browser session is signed out (5 to 1440)"
    )

    session_max_entries: int = Field(
        default=50, ge=1,
        description="Maximum live authentication sessions per process"
    )

    agent_access_enabled: bool = Field(
        default=False,
        description="Let AI agents connect over MCP once a signed-in person approves them"
    )
    agent_access_url: str = Field(
        default="",
        description="The app's address as agents reach it, such as https://logs.example.com"
    )
    agent_access_max_days: int = Field(
        default=90,
        description="The longest period a person can give an agent, in days (1 to 365)"
    )

    @field_validator('agent_access_max_days', mode='after')
    @classmethod
    def clamp_agent_access_max_days(cls, v: int) -> int:
        return max(1, min(365, v))

    dmarc_retention_days: int = Field(
        default=60,
        env="DMARC_RETENTION_DAYS"
    )
    
    dmarc_manual_upload_enabled: bool = Field(
        default=True,
        env='DMARC_MANUAL_UPLOAD_ENABLED',
        description='Allow uploading DMARC and TLS reports by hand in the UI'
    )

    dmarc_allow_report_delete: bool = Field(
        default=False,
        env='DMARC_ALLOW_REPORT_DELETE',
        description='Allow deleting DMARC and TLS reports from the UI'
    )

    dmarc_imap_enabled: bool = Field(
        default=False,
        env='DMARC_IMAP_ENABLED',
        description='Import DMARC and TLS reports automatically from IMAP'
    )

    dmarc_imap_host: Optional[str] = Field(
        default=None,
        env='DMARC_IMAP_HOST',
        description='IMAP server hostname (e.g., imap.gmail.com)'
    )

    dmarc_imap_port: Optional[int] = Field(
        default=993,
        env='DMARC_IMAP_PORT',
        description='IMAP server port (993 for SSL, 143 for non-SSL)'
    )

    dmarc_imap_use_ssl: bool = Field(
        default=True,
        env='DMARC_IMAP_USE_SSL',
        description='Use SSL/TLS for IMAP connection'
    )

    dmarc_imap_verify_ssl: str = Field(
        default='false',
        env='DMARC_IMAP_VERIFY_SSL',
        description='Verify the IMAP server TLS certificate before the password is sent: false (default, '
                    'no check), auto (check host names like imap.example.com, not localhost, IP addresses '
                    'or container names) or true (always check)'
    )

    dmarc_imap_user: Optional[str] = Field(
        default=None,
        env='DMARC_IMAP_USER',
        description='IMAP username (email address)'
    )

    dmarc_imap_password: Optional[str] = Field(
        default=None,
        env='DMARC_IMAP_PASSWORD',
        description='IMAP password'
    )

    dmarc_imap_folder: str = Field(
        default='INBOX',
        env='DMARC_IMAP_FOLDER',
        description='IMAP folder to scan for DMARC and TLS reports'
    )

    dmarc_imap_delete_after: bool = Field(
        default=True,
        env='DMARC_IMAP_DELETE_AFTER',
        description='Delete emails after successful processing'
    )

    dmarc_imap_interval: Optional[int] = Field(
        default=3600,
        env='DMARC_IMAP_INTERVAL',
        description='Interval between IMAP syncs in seconds (default: 3600 = 1 hour)'
    )

    dmarc_imap_run_on_startup: bool = Field(
        default=True,
        env='DMARC_IMAP_RUN_ON_STARTUP',
        description='Run IMAP sync once on application startup'
    )

    dmarc_imap_batch_size: int = Field(
        default=10,
        env='DMARC_IMAP_BATCH_SIZE',
        description='Number of emails to process per batch (prevents memory issues with large mailboxes)'
    )

    dmarc_imap_scan_all_unseen: bool = Field(
        default=False,
        env='DMARC_IMAP_SCAN_ALL_UNSEEN',
        description='Scan all unread emails for DMARC/TLS-RPT attachments, not just those matching known subject patterns. Enable if you receive reports from providers that use non-English subjects.'
    )

    dmarc_error_email: Optional[str] = Field(
        default=None,
        env='DMARC_ERROR_EMAIL',
        description='Email address(es) for DMARC error notifications, separated by commas (defaults to ADMIN_EMAIL if not set)'
    )

    geoip_source: Optional[str] = Field(
        default=None,
        env='GEOIP_SOURCE',
        description='Where the GeoIP databases come from: maxmind (needs the account ID and license key), ip2location (IP2Location LITE, no account) or off. Empty: maxmind when its account ID and license key are set, otherwise ip2location'
    )

    maxmind_account_id: Optional[str] = Field(
        default=None,
        env='MAXMIND_ACCOUNT_ID',
        description='MaxMind Account ID for GeoIP database downloads'
    )

    maxmind_license_key: Optional[str] = Field(
        default=None,
        env='MAXMIND_LICENSE_KEY',
        description='MaxMind License Key for GeoIP database downloads'
    )

    smtp_enabled: bool = Field(
        default=False,
        env='SMTP_ENABLED',
        description='Enable SMTP for sending notifications'
    )

    smtp_host: Optional[str] = Field(
        default=None,
        env='SMTP_HOST',
        description='SMTP server hostname'
    )

    smtp_port: Optional[int] = Field(
        default=587,
        env='SMTP_PORT',
        description='SMTP server port (587 for TLS, 465 for SSL, 25 for plain)'
    )

    smtp_use_tls: bool = Field(
        default=False,
        env='SMTP_USE_TLS',
        description='Use STARTTLS for SMTP connection'
    )

    smtp_use_ssl: bool = Field(
        default=False,
        env='SMTP_USE_SSL',
        description='Use Implicit SSL/TLS for SMTP connection (usually port 465)'
    )

    smtp_verify_ssl: str = Field(
        default='false',
        env='SMTP_VERIFY_SSL',
        description='Verify the SMTP server TLS certificate before the password is sent: false (default, '
                    'no check), auto (check host names like smtp.example.com, not localhost, IP addresses '
                    'or container names) or true (always check)'
    )

    smtp_user: Optional[str] = Field(
        default=None,
        env='SMTP_USER',
        description='SMTP username (usually email address)'
    )

    smtp_password: Optional[str] = Field(
        default=None,
        env='SMTP_PASSWORD',
        description='SMTP password'
    )

    smtp_from: Optional[str] = Field(
        default=None,
        env='SMTP_FROM',
        description='From address for emails (defaults to SMTP user if not set)'
    )

    smtp_relay_mode: bool = Field(
        default=False,
        env='SMTP_RELAY_MODE',
        description='Relay mode - send emails without authentication (for local relay servers)'
    )

    webhook_enabled: bool = Field(
        default=False,
        env='WEBHOOK_ENABLED',
        description='Enable webhook notifications (sent alongside email alerts)'
    )
    webhook_type: str = Field(
        default='generic',
        env='WEBHOOK_TYPE',
        description='Webhook format: slack, discord, telegram, ntfy, gotify, or generic (JSON POST)'
    )
    webhook_url: Optional[str] = Field(
        default=None,
        env='WEBHOOK_URL',
        description='Webhook URL. Telegram: https://api.telegram.org/bot<TOKEN>/sendMessage; ntfy: topic URL; gotify: https://host/message?token=<token>'
    )
    webhook_telegram_chat_id: Optional[str] = Field(
        default=None,
        env='WEBHOOK_TELEGRAM_CHAT_ID',
        description='Telegram chat ID (only used when webhook_type=telegram)'
    )

    anomaly_detection_enabled: bool = Field(
        default=False,
        env='ANOMALY_DETECTION_ENABLED',
        description='Enable anomaly detection: outbound volume spikes per mailbox and auth-failure bursts'
    )
    anomaly_check_interval: int = Field(
        default=15,
        env='ANOMALY_CHECK_INTERVAL',
        description='Minutes between anomaly detection runs'
    )
    anomaly_volume_multiplier: float = Field(
        default=5.0,
        env='ANOMALY_VOLUME_MULTIPLIER',
        description='Alert when a mailbox sends more than this multiple of its hourly baseline'
    )
    anomaly_volume_min_messages: int = Field(
        default=30,
        env='ANOMALY_VOLUME_MIN_MESSAGES',
        description='Minimum messages in the window before a volume spike can alert (noise floor)'
    )
    anomaly_baseline_days: int = Field(
        default=7,
        env='ANOMALY_BASELINE_DAYS',
        description='Days of history used to compute the per-mailbox sending baseline'
    )
    anomaly_auth_failure_threshold: int = Field(
        default=20,
        env='ANOMALY_AUTH_FAILURE_THRESHOLD',
        description='Alert when a username accumulates this many auth failures within the check window'
    )
    anomaly_alert_cooldown_hours: int = Field(
        default=6,
        env='ANOMALY_ALERT_COOLDOWN_HOURS',
        description='Suppress repeat alerts for the same mailbox/type within this many hours'
    )

    dns_change_alerts_enabled: bool = Field(
        default=True,
        env='DNS_CHANGE_ALERTS_ENABLED',
        description='Alert when a domain MX, SPF, DKIM, DMARC, TLSA, MTA-STS or TLS-RPT record changes, DNSSEC stops validating, or a TLSA record no longer matches the mail server certificate (sent to email and notification destinations)'
    )
    mailcow_down_alerts_enabled: bool = Field(
        default=False,
        env='MAILCOW_DOWN_ALERTS_ENABLED',
        description='Alert when mailcow does not answer, or one of its containers is stopped, for 5 minutes, and when it is over (sent to email and notification destinations)'
    )

    blacklist_dns_servers: str = Field(
        default='',
        env='BLACKLIST_DNS_SERVERS',
        description='Comma-separated DNS resolvers for blacklist (RBL) lookups. Spamhaus rejects queries from public resolvers, so this should be your own recursive resolver (in mailcow: 172.22.1.254). Leave empty to use the container resolver.'
    )

    blacklist_source_server_ip: bool = Field(
        default=True,
        env='BLACKLIST_SOURCE_SERVER_IP',
        description='Monitor the auto-detected WAN IP (from the mailcow status API) on spam blacklists (RBLs). Disable when outbound mail leaves through a relay host.'
    )
    blacklist_source_transports: bool = Field(
        default=True,
        env='BLACKLIST_SOURCE_TRANSPORTS',
        description='Monitor the public IPs resolved from active mailcow transport nexthops on spam blacklists.'
    )
    blacklist_source_relayhosts: bool = Field(
        default=True,
        env='BLACKLIST_SOURCE_RELAYHOSTS',
        description='Monitor the public IPs resolved from active mailcow relayhosts on spam blacklists.'
    )
    blacklist_source_manual_hosts: str = Field(
        default='',
        env='BLACKLIST_SOURCE_MANUAL_HOSTS',
        description='Comma-separated IPv4/IPv6 addresses and hostnames to monitor on spam blacklists in addition to the sources above. May also be hosts unrelated to this server.'
    )

    domain_spf_source_server_ip: bool = Field(
        default=True,
        env='DOMAIN_SPF_SOURCE_SERVER_IP',
        description='SPF checks validate the auto-detected WAN IP against each domain SPF record. Disable when outbound mail leaves through a relay host.'
    )
    domain_spf_source_transports: bool = Field(
        default=False,
        env='DOMAIN_SPF_SOURCE_TRANSPORTS',
        description='SPF checks also validate the public IPs resolved from active mailcow transport nexthops against each domain SPF record.'
    )
    domain_spf_source_relayhosts: bool = Field(
        default=False,
        env='DOMAIN_SPF_SOURCE_RELAYHOSTS',
        description='SPF checks also validate the public IPs resolved from active mailcow relayhosts against each domain SPF record.'
    )
    domain_spf_source_manual_hosts: str = Field(
        default='',
        env='DOMAIN_SPF_SOURCE_MANUAL_HOSTS',
        description='Comma-separated IPv4/IPv6 addresses and hostnames that must pass each domain SPF check, e.g. the relay IP outbound mail leaves from. Outbound sending addresses only: every entry must pass the SPF check, so do not add addresses that never send mail.'
    )
    domain_spf_source_dmarc_history: bool = Field(
        default=False,
        env='DOMAIN_SPF_SOURCE_DMARC_HISTORY',
        description='SPF checks also validate source IPs observed with a passing SPF result in the last 30 days of imported DMARC aggregate reports for the domain. Caution: with relaxed alignment, an ESP subdomain IP can appear as an aligned pass without being in the domain own SPF record, causing a false warning.'
    )

    @field_validator('blacklist_source_manual_hosts', 'domain_spf_source_manual_hosts', mode='after')
    @classmethod
    def validate_manual_hosts(cls, v: str, info) -> str:
        return _validate_manual_hosts_value(v, info.field_name)

    smtp_abuse_enabled: bool = Field(
        default=False,
        env='SMTP_ABUSE_ENABLED',
        description='Automatically disable SMTP for mailboxes exceeding the outbound threshold (requires a Read-Write mailcow API key)'
    )
    smtp_abuse_threshold: int = Field(
        default=100,
        env='SMTP_ABUSE_THRESHOLD',
        description='Outbound messages allowed per mailbox within the rolling window before SMTP is disabled'
    )
    smtp_abuse_window_minutes: int = Field(
        default=60,
        env='SMTP_ABUSE_WINDOW_MINUTES',
        description='Rolling window (minutes) used to count outbound messages for abuse protection'
    )
    smtp_abuse_revoke_app_passwords: bool = Field(
        default=True,
        env='SMTP_ABUSE_REVOKE_APP_PASSWORDS',
        description='Also revoke the mailbox app passwords when SMTP is disabled (recommended: a compromised mailbox usually sends via an app password)'
    )
    smtp_abuse_unblock_grace_minutes: int = Field(
        default=60,
        env='SMTP_ABUSE_UNBLOCK_GRACE_MINUTES',
        description='After an operator re-enables SMTP, do not auto-block that mailbox again for this many minutes'
    )
    smtp_abuse_help_address: str = Field(
        default='',
        env='SMTP_ABUSE_HELP_ADDRESS',
        description='Support address included in the notification sent to a blocked mailbox'
    )

    dmarc_insights_window_days: int = Field(
        default=28,
        env='DMARC_INSIGHTS_WINDOW_DAYS',
        description='Days of DMARC report data used for policy recommendations'
    )
    dmarc_insights_pass_threshold: float = Field(
        default=99.5,
        env='DMARC_INSIGHTS_PASS_THRESHOLD',
        description='Minimum DMARC pass rate (%) before recommending a stricter policy'
    )
    dmarc_insights_min_volume: int = Field(
        default=100,
        env='DMARC_INSIGHTS_MIN_VOLUME',
        description='Minimum reported messages in the window before recommending a stricter policy'
    )

    admin_email: Optional[str] = Field(
        default=None,
        env='ADMIN_EMAIL',
        description='Administrator email(s) for system notifications, separated by commas'
    )

    blacklist_alert_email: Optional[str] = Field(
        default=None,
        env='BLACKLIST_ALERT_EMAIL',
        description='Email address(es) for blacklist alerts, separated by commas (defaults to ADMIN_EMAIL if not set)'
    )

    enable_weekly_summary: bool = Field(
        default=True,
        env='ENABLE_WEEKLY_SUMMARY',
        description='Enable weekly summary email report'
    )

    raw_logs_enabled: bool = Field(
        default=True,
        env='RAW_LOGS_ENABLED',
        description='Enable background raw log collection for the Logs page'
    )
    raw_logs_fetch_interval: int = Field(
        default=30,
        env='RAW_LOGS_FETCH_INTERVAL',
        description='Seconds between raw log fetch cycles'
    )
    raw_logs_fetch_count: int = Field(
        default=1000,
        env='RAW_LOGS_FETCH_COUNT',
        description='Number of logs to fetch per service per cycle'
    )
    raw_logs_retention_days: int = Field(
        default=2,
        env='RAW_LOGS_RETENTION_DAYS',
        description='Days to keep raw logs before cleanup'
    )
    rate_limits_retention_days: int = Field(
        default=90, ge=1, le=3650,
        env='RATE_LIMITS_RETENTION_DAYS',
        description='Days to keep the rate limit log for the Rate Limits page (never less than raw log retention)'
    )
    raw_logs_services: str = Field(
        default='acme,api,autodiscover,dovecot,netfilter,postfix,ratelimited,rspamd-history,sogo,watchdog',
        env='RAW_LOGS_SERVICES',
        description='Comma-separated list of mailcow services to collect raw logs from'
    )

    rspamd_url: str = Field(
        default='',
        env='RSPAMD_URL',
        description="Address of the Rspamd controller. Leave empty to reach it through mailcow (MAILCOW_URL/rspamd) - correct for most setups, including remote deployments. Only set it when this app has direct network access to Rspamd and the path through mailcow fails, e.g. http://rspamd-mailcow:11334 on the same Docker network."
    )
    rspamd_password: Optional[str] = Field(
        default=None,
        env='RSPAMD_PASSWORD',
        description='Rspamd UI/API password for reading Rspamd map data'
    )

    suppression_enabled: bool = Field(
        default=False,
        env='SUPPRESSION_ENABLED',
        description='Enable spam suppression feature (auto-blocks recipients that bounce/reject)'
    )
    suppression_auto_detect: bool = Field(
        default=True,
        env='SUPPRESSION_AUTO_DETECT',
        description='Auto-detect bounced/rejected outbound emails and add to suppression list'
    )
    suppression_rspamd_sync: bool = Field(
        default=True,
        env='SUPPRESSION_RSPAMD_SYNC',
        description='Keep the suppression list and the app\'s section of Rspamd global_rcpt_blacklist.map in step, both ways'
    )
    suppression_whitelist_domains: str = Field(
        default='',
        env='SUPPRESSION_WHITELIST_DOMAINS',
        description='Comma-separated list of domains that should never be suppressed'
    )
    suppression_hard_bounce_action: str = Field(
        default='suppress',
        env='SUPPRESSION_HARD_BOUNCE_ACTION',
        description='Action for hard bounces (DSN 5.x.x): suppress (block and delete queued mail), delete (only the queued mail) or ignore'
    )
    suppression_hard_bounce_excluded_codes: str = Field(
        default='',
        env='SUPPRESSION_HARD_BOUNCE_EXCLUDED_CODES',
        description='Comma-separated 5.x.x codes excluded from automatic handling: the app does not block the address, count the failure, or delete queued mail'
    )
    suppression_hard_bounce_standard_codes: bool = Field(
        default=True,
        env='SUPPRESSION_HARD_BOUNCE_STANDARD_CODES',
        description='Also exclude a fixed list of 5.x.x codes for failures unrelated to the recipient address'
    )
    suppression_soft_bounce_action: str = Field(
        default='count',
        env='SUPPRESSION_SOFT_BOUNCE_ACTION',
        description='Action for soft bounces (DSN 4.x.x): suppress, count, or ignore'
    )
    suppression_soft_bounce_excluded_codes: str = Field(
        default='',
        env='SUPPRESSION_SOFT_BOUNCE_EXCLUDED_CODES',
        description='Comma-separated 4.x.x codes excluded from automatic handling: the app does not block the address or count the failure, and the message stays in the queue'
    )
    suppression_soft_bounce_standard_codes: bool = Field(
        default=True,
        env='SUPPRESSION_SOFT_BOUNCE_STANDARD_CODES',
        description='Also exclude a fixed list of 4.x.x codes for failures unrelated to the recipient address'
    )
    suppression_soft_bounce_threshold: int = Field(
        default=3,
        env='SUPPRESSION_SOFT_BOUNCE_THRESHOLD',
        description='Number of soft bounces before suppression (when action=count)'
    )
    suppression_base_expiry_days: int = Field(
        default=7,
        env='SUPPRESSION_BASE_EXPIRY_DAYS',
        description='Base suppression period in days (multiplied by bounce_count for progressive expiry)'
    )
    suppression_max_expiry_days: int = Field(
        default=90,
        env='SUPPRESSION_MAX_EXPIRY_DAYS',
        description='Maximum suppression period cap in days'
    )

    queue_cleanup_enabled: bool = Field(
        default=True,
        env='QUEUE_CLEANUP_ENABLED',
        description='Automatically delete deferred emails stuck longer than threshold'
    )
    queue_cleanup_block: bool = Field(
        default=True,
        env='QUEUE_CLEANUP_BLOCK',
        description='Also block the recipients of the stuck emails the queue cleanup deletes (needs Sync with Rspamd)'
    )
    queue_cleanup_threshold_minutes: int = Field(
        default=60,
        env='QUEUE_CLEANUP_THRESHOLD_MINUTES',
        description='Minutes a deferred email must be stuck before it is deleted and recipient suppressed'
    )

    quarantine_rules_max_actions: int = Field(
        default=50,
        env='QUARANTINE_RULES_MAX_ACTIONS',
        description='Safety limit: maximum emails to release/delete per scheduler run (prevents mass-processing from overly broad rules)'
    )
    quarantine_rules_interval: int = Field(
        default=5,
        env='QUARANTINE_RULES_INTERVAL',
        description='Minutes between quarantine rule processing runs (lower = faster response, higher = less load)'
    )
    quarantine_rules_log_retention_days: int = Field(
        default=30,
        env='QUARANTINE_RULES_LOG_RETENTION_DAYS',
        description='Days to keep quarantine auto-rule action history (older logs are automatically cleaned up)'
    )

    eas_devices_retention_days: int = Field(
        default=90, ge=0,
        env='EAS_DEVICES_RETENTION_DAYS',
        description='Days to keep an ActiveSync device that stopped connecting (0 = keep forever)'
    )

    @field_validator('smtp_port', mode='before')
    @classmethod
    def empty_str_to_none(cls, v):
        if v == '':
            return None
        return v

    @field_validator('dmarc_imap_port', 'dmarc_imap_interval', mode='before')
    @classmethod
    def empty_to_default(cls, v, info):
        return cls.model_fields[info.field_name].default if v in ('', None) else v

    @field_validator('smtp_verify_ssl', 'dmarc_imap_verify_ssl', mode='before')
    @classmethod
    def normalize_verify_mode(cls, v):
        from .services.mail_tls import verify_mode
        mode = verify_mode(v)
        if mode is None:
            raise ValueError("must be false, auto or true")
        return mode

    @field_validator(*SECRET_SETTING_KEYS, mode='after')
    @classmethod
    def refuse_public_secrets(cls, v, info):
        problem = secret_setting_problem(info.field_name, v)
        if problem:
            raise ValueError(_secret_setting_message(info.field_name, problem))
        return v

    @validator('mailcow_url')
    def validate_mailcow_url(cls, v):
        return v.rstrip('/')
    
    @validator('log_level')
    def validate_log_level(cls, v):
        valid_levels = ['DEBUG', 'INFO', 'WARNING', 'ERROR', 'CRITICAL']
        v = v.upper()
        if v not in valid_levels:
            logger.warning(f"Invalid log level '{v}', using WARNING")
            return 'WARNING'
        return v

    @validator('geoip_source')
    def validate_geoip_source(cls, v):
        return normalize_geoip_source(v)

    @validator('date_format')
    def validate_date_format(cls, v):
        from .app_time import normalize_date_format
        return normalize_date_format(v)

    @validator('time_format')
    def validate_time_format(cls, v):
        from .app_time import normalize_time_format
        return normalize_time_format(v)

    @field_validator(*THEME_COLOR_DEFAULTS, mode='before')
    @classmethod
    def validate_theme_color(cls, v, info):
        color = normalize_theme_color(v)
        if color:
            return color
        default = THEME_COLOR_DEFAULTS[info.field_name]
        if str(v if v is not None else "").strip():
            logger.warning(f"Invalid color for {info.field_name}, using {default}")
        return default

    @property
    def is_basic_auth_enabled(self) -> bool:
        if self.auth_enabled:
            return True
        return self.basic_auth_enabled
    
    @property
    def is_oauth2_enabled(self) -> bool:
        return self.oauth2_enabled
    
    @property
    def is_authentication_enabled(self) -> bool:
        return self.is_basic_auth_enabled or self.is_oauth2_enabled
    
    @property
    def local_domains_list(self) -> List[str]:
        global _cached_active_domains
        if _cached_active_domains is None:
            logger.warning("Local domains cache not yet populated")
            return []
        return _cached_active_domains
    
    @property
    def rate_limits_retention_effective(self) -> int:
        return max(self.rate_limits_retention_days, self.raw_logs_retention_days)

    @property
    def blacklist_emails_list(self) -> List[str]:
        if not self.blacklist_emails:
            return []
        return [e.strip().lower() for e in self.blacklist_emails.split(',') if e.strip()]
    
    @property
    def blacklist_source_manual_hosts_list(self) -> List[str]:
        return _lenient_manual_hosts_list(self.blacklist_source_manual_hosts, 'blacklist_source_manual_hosts')

    @property
    def domain_spf_source_manual_hosts_list(self) -> List[str]:
        return _lenient_manual_hosts_list(self.domain_spf_source_manual_hosts, 'domain_spf_source_manual_hosts')

    @property
    def cors_allowed_origins_list(self) -> List[str]:
        return list(_parse_cors_origins(self.cors_allowed_origins))

    @property
    def raw_logs_services_list(self) -> List[str]:
        if not self.raw_logs_services:
            return []
        val = self.raw_logs_services.strip()
        if val.lower() == 'all':
            return list(ALL_RAW_LOG_SERVICES)
        names = [s.strip().lower() for s in val.split(',') if s.strip()]
        return [s for s in dict.fromkeys(names) if s in ALL_RAW_LOG_SERVICES]

    @property
    def raw_logs_page_on(self) -> bool:
        return self.is_feature_enabled('logs') and self.raw_logs_enabled

    @property
    def raw_logs_required(self) -> Dict[str, List[str]]:
        required = {'dovecot': [i18n.mark('Message details')]}
        if self.is_feature_enabled('netfilter'):
            required['dovecot'].append(i18n.mark('Security'))
        if self.is_feature_enabled('rate-limits'):
            required['ratelimited'] = [i18n.mark('Rate Limits')]
        if self.is_feature_enabled('devices'):
            required['sogo'] = [i18n.mark('Devices')]
        return required

    @property
    def raw_logs_collected_list(self) -> List[str]:
        page = self.raw_logs_services_list if self.raw_logs_page_on else []
        return list(dict.fromkeys(page + list(self.raw_logs_required)))
    
    @property
    def suppression_whitelist_domains_list(self) -> List[str]:
        if not self.suppression_whitelist_domains:
            return []
        return [d.strip().lower() for d in self.suppression_whitelist_domains.split(',') if d.strip()]
    
    @property
    def is_suppression_configured(self) -> bool:
        return (
            self.suppression_enabled and
            self.mailcow_api_key_rw is not None and
            bool(self.mailcow_api_key_rw)
        )

    @property
    def active_geoip_source(self) -> str:
        if self.geoip_source:
            return self.geoip_source
        return 'maxmind' if self.maxmind_account_id and self.maxmind_license_key else 'ip2location'

    @property
    def is_rspamd_configured(self) -> bool:
        return self.rspamd_password is not None and bool(self.rspamd_password)
    
    @property
    def notification_webhook_configured(self) -> bool:
        return bool(self.webhook_enabled and self.webhook_url)

    @property
    def notification_smtp_configured(self) -> bool:
        if self.smtp_relay_mode:
            return (
                self.smtp_enabled and 
                self.smtp_host is not None and
                self.smtp_from is not None
            )
        else:
            return (
                self.smtp_enabled and 
                self.smtp_host is not None and 
                self.smtp_user is not None and 
                self.smtp_password is not None
            )

    @property
    def database_url(self) -> str:
        return (
            f"postgresql+psycopg2://{self.postgres_user}:{self.postgres_password}"
            f"@{self.postgres_host}:{self.postgres_port}/{self.postgres_db}"
        )
    
    @property
    def async_database_url(self) -> str:
        return (
            f"postgresql+asyncpg://{self.postgres_user}:{self.postgres_password}"
            f"@{self.postgres_host}:{self.postgres_port}/{self.postgres_db}"
        )

    @property
    def disabled_features_set(self) -> set:
        return set(normalize_disabled_features(self.disabled_features))

    def is_feature_enabled(self, feature: str) -> bool:
        if feature not in FEATURE_IDS:
            raise ValueError(f"Unknown feature: {feature}")
        return feature not in self.disabled_features_set
    
    class Config:
        env_file = ".env"
        case_sensitive = False
        hide_input_in_errors = True


def _get_editable_setting_keys() -> frozenset:
    excluded = _DB_ONLY_KEYS | {
        _EDIT_VIA_UI_FLAG_KEY, "auth_enabled", "app_port", "cors_allowed_origins",
        "webhook_enabled", "webhook_type", "webhook_url", "webhook_telegram_chat_id",
    }
    keys = set(Settings.model_fields.keys()) - excluded
    return frozenset(keys)


def _get_field_annotations() -> Dict[str, Any]:
    return {k: v.annotation for k, v in Settings.model_fields.items()}


EDITABLE_SETTING_KEYS = _get_editable_setting_keys()

FEATURE_IDS = frozenset({
    "netfilter", "queue", "quarantine", "suppressions", "rspamd", "domains", "dmarc",
    "mailbox-stats", "rate-limits", "logs", "blacklist", "devices",
})

FEATURE_ALIASES = {
    "spam-filter": ("suppressions", "rspamd"),
}


def normalize_disabled_features(value) -> list:
    if not value:
        return []
    names = value.split(',') if isinstance(value, str) else list(value)
    result = []
    for name in names:
        name = str(name).strip().lower()
        for feature in FEATURE_ALIASES.get(name, (name,)):
            if feature and feature not in result:
                result.append(feature)
    return result


def _is_env_key_set(key: str) -> bool:
    env_names = {key.upper()}
    field_info = Settings.model_fields.get(key)
    if field_info:
        jse = getattr(field_info, 'json_schema_extra', None)
        if isinstance(jse, dict):
            explicit_env = jse.get('env')
            if explicit_env:
                env_names.add(explicit_env.upper() if isinstance(explicit_env, str) else str(explicit_env).upper())
    present = {name.upper() for name in os.environ}
    return any(name in present for name in env_names)


def get_env_locked_keys() -> frozenset:
    return frozenset(k for k in EDITABLE_SETTING_KEYS if _is_env_key_set(k))


class SettingsLoadError(RuntimeError):
    pass


class StoredSecretRefused(SettingsLoadError):
    pass


def _validate_session_limit_overrides(allowed: Dict[str, Any]) -> None:
    bounds = {"session_idle_timeout_minutes": (5, 1440), "session_expiry_hours": (1, None)}
    for key, (low, high) in bounds.items():
        if key not in allowed:
            continue
        try:
            if isinstance(allowed[key], bool):
                raise ValueError("Not a number")
            value = TypeAdapter(int).validate_python(allowed[key])
            if value < low or (high is not None and value > high):
                raise ValueError("Out of range")
            allowed[key] = value
        except (ValueError, TypeError):
            logger.warning("Ignoring invalid session limit override for %s", key)
            allowed.pop(key)
    if "session_idle_enabled" in allowed:
        try:
            allowed["session_idle_enabled"] = TypeAdapter(bool).validate_python(allowed["session_idle_enabled"])
        except (ValueError, TypeError):
            logger.warning("Ignoring invalid session limit override for session_idle_enabled")
            allowed.pop("session_idle_enabled")


def build_settings(db: Optional[Any] = None) -> Settings:
    base = Settings()
    if not base.edit_settings_via_ui_enabled or db is None:
        return base
    from .services.settings_store import get_config_overrides_from_db
    try:
        overrides = get_config_overrides_from_db(db, _get_field_annotations())
    except Exception as e:
        raise SettingsLoadError(f"Could not read the settings stored in the database: {e}") from e
    if not overrides:
        return base
    env_locked = get_env_locked_keys()
    allowed = {k: v for k, v in overrides.items()
               if k in EDITABLE_SETTING_KEYS and k not in env_locked}
    if not allowed:
        return base
    for key in ("session_max_entries", "auth_max_failure_clients"):
        if key in allowed:
            try:
                value = TypeAdapter(int).validate_python(allowed[key])
                if value < 1:
                    raise ValueError("Capacity must be positive")
                allowed[key] = value
            except (ValueError, TypeError):
                logger.warning("Ignoring invalid authentication capacity override for %s", key)
                allowed.pop(key)
    _validate_session_limit_overrides(allowed)
    for key in ("dmarc_imap_port", "dmarc_imap_interval"):
        if allowed.get(key, 0) is None:
            allowed.pop(key)
    for key in SECRET_SETTING_KEYS:
        problem = secret_setting_problem(key, allowed[key]) if key in allowed else None
        if problem:
            raise StoredSecretRefused(
                f"{key.upper()}, stored in Settings, {problem}. Set {key.upper()} in .env to a value "
                "of your own: it overrides the stored one. To manage it in Settings again, use "
                f"Migrate Settings from ENV, then remove {key.upper()} from .env.")
    merged = base.model_copy(update=allowed)
    try:
        if 'mailcow_url' in allowed:
            object.__setattr__(merged, 'mailcow_url', merged.mailcow_url.rstrip('/'))
        if 'log_level' in allowed:
            v = merged.log_level.upper()
            if v not in ('DEBUG', 'INFO', 'WARNING', 'ERROR', 'CRITICAL'):
                v = 'WARNING'
            object.__setattr__(merged, 'log_level', v)
        if 'scheduler_workers' in allowed:
            object.__setattr__(merged, 'scheduler_workers', max(1, min(64, merged.scheduler_workers)))
        if 'agent_access_max_days' in allowed:
            object.__setattr__(merged, 'agent_access_max_days', max(1, min(365, int(merged.agent_access_max_days))))
        if 'agent_access_url' in allowed:
            object.__setattr__(merged, 'agent_access_url', str(merged.agent_access_url or '').strip())
        if 'geoip_source' in allowed:
            object.__setattr__(merged, 'geoip_source', normalize_geoip_source(merged.geoip_source))
        if 'date_format' in allowed or 'time_format' in allowed:
            from .app_time import normalize_date_format, normalize_time_format
            object.__setattr__(merged, 'date_format', normalize_date_format(merged.date_format))
            object.__setattr__(merged, 'time_format', normalize_time_format(merged.time_format))
    except Exception as e:
        logger.warning("Post-validation of DB overrides failed: %s", e)
    return merged


class SettingsWrapper:
    _inner: Settings

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)


_settings_wrapper = SettingsWrapper()
_settings_wrapper._inner = Settings()
settings = _settings_wrapper


def settings_snapshot() -> Settings:
    return _settings_wrapper._inner

settings_reload_lock = threading.RLock()

_settings_publisher: Optional[Callable[[Settings, Callable[[], None]], None]] = None


def set_settings_publisher(publisher: Optional[Callable[[Settings, Callable[[], None]], None]]) -> None:
    global _settings_publisher
    _settings_publisher = publisher


def _publish(new_inner: Settings) -> None:
    def assign() -> None:
        _settings_wrapper._inner = new_inner

    if _settings_publisher is None:
        assign()
    else:
        _settings_publisher(new_inner, assign)


def reload_settings(db: Optional[Any] = None) -> Settings:
    global _settings_wrapper
    with settings_reload_lock:
        try:
            new_inner = build_settings(db)
        except Exception as e:
            logger.error("Settings reload failed, keeping the current settings: %s", e)
            raise
        _publish(new_inner)
        root = logging.getLogger()
        root.setLevel(getattr(logging, new_inner.log_level, logging.WARNING))
    return new_inner


class AppZoneFormatter(logging.Formatter):

    def formatTime(self, record, datefmt=None):
        from datetime import datetime
        from .app_time import UTC, configured_zone_name, zone_for
        try:
            # app_tz() may log a warning, which would re-enter this log handler
            zone = zone_for(configured_zone_name()) or UTC
        except Exception:
            zone = UTC
        return datetime.fromtimestamp(record.created, zone).isoformat(sep=' ', timespec='seconds')


def setup_logging():
    root = logging.getLogger()

    for handler in root.handlers[:]:
        root.removeHandler(handler)

    log_format = '%(asctime)s - %(levelname)s - %(message)s'

    console_handler = logging.StreamHandler()
    console_handler.setFormatter(AppZoneFormatter(log_format))
    root.addHandler(console_handler)
    
    try:
        from logging.handlers import RotatingFileHandler
        import os
        
        log_dir = "/app/data"
        if not os.path.exists(log_dir):
            os.makedirs(log_dir, exist_ok=True)
            
        log_file = os.path.join(log_dir, "container.log")
        
        file_handler = RotatingFileHandler(
            log_file, 
            maxBytes=5*1024*1024, 
            backupCount=3,
            encoding='utf-8'
        )
        file_handler.setFormatter(AppZoneFormatter(log_format))
        root.addHandler(file_handler)
        
    except Exception as e:
        print(f"Failed to setup file logging: {e}")
    
    root.setLevel(getattr(logging, settings.log_level))
    
    actions = logging.getLogger("mlv.actions")
    actions.handlers = list(root.handlers)
    actions.setLevel(logging.INFO)
    actions.propagate = False

    logging.getLogger('httpx').setLevel(logging.ERROR)
    logging.getLogger('httpcore').setLevel(logging.ERROR)
    logging.getLogger('urllib3').setLevel(logging.ERROR)
    logging.getLogger('asyncio').setLevel(logging.ERROR)
    logging.getLogger('apscheduler').setLevel(logging.WARNING)
    logging.getLogger('watchfiles').setLevel(logging.WARNING)
    
    if settings.debug:
        root.warning("Debug mode is enabled")
        
    root.info("Logging initialized (Console + File)")


setup_logging()


def set_cached_active_domains(domains: List[str], complete_for: Optional[str] = None,
                              hosted: Optional[List[str]] = None) -> None:
    global _cached_active_domains, _cached_domains_complete, _cached_hosted_domains
    _cached_active_domains = domains
    _cached_domains_complete = complete_for
    _cached_hosted_domains = {d.lower() for d in (hosted if hosted is not None else domains)}
    logger.info(f"Cached {len(domains)} active domains from mailcow API")


def is_hosted_domain(domain: Optional[str]) -> bool:
    if not domain:
        return False
    name = domain.lower()
    return name in _cached_hosted_domains or name in {d.lower() for d in (_cached_active_domains or [])}


def cached_domains_known() -> bool:
    return bool(_cached_active_domains or _cached_hosted_domains)


def local_domains_complete(mailcow_url: Optional[str]) -> bool:
    return _cached_domains_complete is not None and _cached_domains_complete == mailcow_url


def get_cached_active_domains() -> Optional[List[str]]:
    global _cached_active_domains
    return _cached_active_domains if _cached_active_domains else []