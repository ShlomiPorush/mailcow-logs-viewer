from typing import Any, Dict, List, Optional

from pydantic import Field

from . import Fixed


class Verified(Fixed):
    """The Basic Auth credentials were accepted (the sign-in check refuses wrong ones with 401)."""
    verified: bool = Field(description="true")


class BasicSession(Fixed):
    """The session cookie is set (HttpOnly); it signs in every later call."""
    authenticated: bool = Field(description="true")
    auth_type: str = Field(description="basic")


class ProviderInfo(Fixed):
    """Which sign-in methods the login page offers."""
    oauth2_enabled: bool
    basic_auth_enabled: bool
    provider_name: Optional[str] = Field(description="The OAuth2 provider's name; null when OAuth2 is off")


class SessionLimits(Fixed):
    """How long a browser session has left. Seconds are whole and never below 0."""
    longest_seconds_left: int = Field(description="Until the longest session (SESSION_EXPIRY_HOURS) ends it, "
                                                  "counted from sign-in whatever the activity")
    idle_enabled: bool = Field(description="Whether sign-out after inactivity is on")
    idle_timeout_seconds: Optional[int] = Field(description="The inactivity allowed; null while it is off")
    idle_seconds_left: Optional[int] = Field(description="Until inactivity ends the session unless the person uses "
                                                         "the page; null while it is off")


class AuthStatus(Fixed):
    """Whether this call is signed in, and as whom."""
    authenticated: bool
    auth_type: Optional[str] = Field(description="oauth2 or basic; null when not signed in")
    user: Optional[Dict[str, Any]] = Field(description="The session's user: the OAuth2 provider's user info as it "
                                                       "sent it, or username and auth_method after a Basic sign-in. "
                                                       "Null for Basic Auth without a session and when not signed in")
    session: Optional[SessionLimits] = Field(description="The session cookie's limits. Null for Basic Auth without "
                                                         "a session, while sign-in is off and when not signed in. "
                                                         "Reading it never counts as activity")
    user_name: Optional[str] = Field(description="Who is signed in: the username or the OAuth2 email. Null while "
                                                 "sign-in is off or when the sign-in does not name anyone")
    is_admin: bool = Field(description="Whether this person is an admin (always while sign-in is off)")
    scopes: List[str] = Field(description="What this person may do, as area:read and area:write, in menu order; "
                                          "an admin has every scope")
    limited: bool = Field(description="Whether this person sees only the mail of their own domains and addresses")
    limit_key: Optional[str] = Field(description="Changes when a limited person's list changes; null otherwise")


class LanguageSaved(Fixed):
    """The interface language is saved: on the account when the person has a user entry, otherwise in this browser."""
    language: Optional[str] = Field(description="The saved language code, or null for the automatic language")


class SessionActivity(Fixed):
    """The inactivity time of this session restarted."""
    session: SessionLimits
