from typing import List, Literal, Optional, Union

from pydantic import Field

from . import Fixed


class HealthResponse(Fixed):
    """Whether the app can reach its database. Public, for Docker's health check."""
    status: str = Field(description="healthy; unhealthy (HTTP 503); or starting until the app has started: HTTP 200 while this container runs alone and shows the update page, HTTP 503 while another container of the app still runs")
    database: str = Field(description="connected or disconnected; not checked while the app is starting")


class InfoResponse(Fixed):
    """The app's name, sign-in methods and, for a signed-in caller, its settings.

    Public, because the login page needs it. The fields after `oauth2_enabled`
    are only there when the request is signed in.
    """
    name: str
    app_title: str
    app_logo_url: Optional[str]
    auth_enabled: bool
    basic_auth_enabled: bool
    oauth2_enabled: bool
    version: str = Field(None, description="Signed in only")
    mailcow_url: str = Field(None, description="Signed in only")
    local_domains: List[str] = Field(None, description="Signed in only: the domains mailcow hosts")
    fetch_interval: int = Field(None, description="Signed in only: seconds between log fetches")
    retention_days: int = Field(None, description="Signed in only")
    timezone: str = Field(None, description="Signed in only: the zone every time on screen follows")
    timezone_valid: bool = Field(None, description="Signed in only: whether TZ names a known zone")
    timezone_configured: Optional[str] = Field(None, description="Signed in only: TZ as configured")
    date_format: str = Field(None, description="Signed in only")
    time_format: str = Field(None, description="Signed in only")
    blacklist_count: int = Field(None, description="Signed in only: addresses hidden by Blacklist Emails")
    disabled_features: List[str] = Field(None, description="Signed in only")
    settings_edit_via_ui_enabled: bool = Field(None, description="Signed in only: whether Settings can be edited")


class StartupProgress(Fixed):
    """The app is starting: the database update step it is on. Pages answer 503 until it is ready."""
    state: Literal["starting"]
    title: str = Field(description="What runs now: a database update step, \"Preparing the database\", "
                                   "\"Updating the database\" or \"Starting the app\"")
    step: Optional[int] = Field(description="The update step that runs now, from 1; null when no numbered step runs")
    total: Optional[int] = Field(description="How many update steps this start runs; null when no numbered step runs")


class StartupReady(Fixed):
    """The app has started."""
    state: Literal["ready"]


StartupState = Union[StartupProgress, StartupReady]
