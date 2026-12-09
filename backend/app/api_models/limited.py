from typing import Any, Dict, List, Optional

from pydantic import ConfigDict, Field

from . import Fixed

TIME = "UTC, ISO 8601 with Z"
LIMITED_USER = "x-limited-user"


class Limited(Fixed):
    model_config = ConfigDict(json_schema_extra={LIMITED_USER: True})


class LimitedMessageRow(Limited):
    """One of the user's own messages: one Rspamd scan and one of their addresses."""
    key: str = Field(description="Opens the message with GET /api/message/{key}/details")
    time: Optional[str] = Field(description=TIME)
    role: str = Field(description="recipient (to one of the user's addresses), alias (delivered to the user's "
                                  "address through an alias) or sender (sent by the user's login)")
    address: str = Field(description="The user's address the row is about: the recipient, or the login that sent it")
    sender: Optional[str] = Field(description="The envelope sender; null on an alias row whose scan is not certain")
    subject: Optional[str] = Field(description="null on an alias row whose scan is not certain")
    score: Optional[float]
    action: Optional[str] = Field(description="Rspamd's action")
    status: Optional[str] = Field(description="The outcome for the address: delivered, deferred, bounced, rejected, "
                                              "spam, discarded or another Postfix status; null while queued or "
                                              "unknown, and on a sender row")
    recipient_count: Optional[int] = Field(description="A sender row: the envelope recipients of the scan")


class LimitedMessageList(Limited):
    """For a user limited to their own mail. A page of the user's own messages, newest first."""
    total: int
    page: int
    limit: int
    pages: int
    data: List[LimitedMessageRow]


class LimitedStatusCounts(Limited):
    all: int
    delivered: int
    deferred: int
    bounced: int
    rejected: int
    spam: int
    discarded: int


class LimitedMessageFacets(Limited):
    """For a user limited to their own mail. Counts of the user's own message rows per outcome."""
    status: LimitedStatusCounts
    time: Dict[str, int] = Field(None, description="Only with `since`: an `all` count and one count per valid range "
                                                   "name. These ignore start_date and end_date.")


class LimitedOutcome(Limited):
    address: str
    status: Optional[str] = Field(description="As status on a row")
    dsn: Optional[str] = Field(description="The DSN code of the line the status comes from")


class LimitedMessageDetails(Limited):
    """For a user limited to their own mail. One of the user's own messages."""
    key: str
    time: Optional[str] = Field(description=TIME)
    sender: Optional[str]
    subject: Optional[str]
    score: Optional[float]
    action: Optional[str]
    addresses: List[LimitedOutcome] = Field(description="The user's addresses among the recipients, with their outcome")
    recipients: Optional[List[LimitedOutcome]] = Field(description="When the user's login sent it: every envelope "
                                                                   "recipient with its outcome; otherwise null")


class LimitedQuarantineItem(Limited):
    id: str
    subject: Optional[str]
    sender: Optional[str]
    rcpt: Optional[str]
    score: Any = Field(description="As mailcow reports it")
    action: Optional[str]
    virus_flag: Any = Field(description="As mailcow reports it")
    created: Optional[str] = Field(description=TIME)


class LimitedQuarantine(Limited):
    """For a user limited to their own mail. The quarantined messages to the user's addresses, newest first."""
    total: int
    data: List[LimitedQuarantineItem]


class LimitedQuarantineDetails(Limited):
    """For a user limited to their own mail. One quarantined message to the user's address."""
    subject: Optional[str]
    sender: Optional[str] = Field(description="The envelope sender")
    header_from: Optional[str]
    rcpt: Optional[str]
    score: Any = Field(description="As mailcow reports it")
    created: Optional[str] = Field(description=TIME)
    text_plain: Optional[str]
    text_html: Optional[str]


class LimitedActivity(Limited):
    sent: List[int]
    received: List[int]


class LimitedMailbox(Limited):
    kind: str = Field(description="mailbox or alias")
    address: str
    domain: Optional[str]
    name: Optional[str]
    active: Optional[bool]
    is_catch_all: Optional[bool] = Field(description="An alias only")
    login_disabled: Optional[bool]
    quota: Optional[float] = Field(description="A mailbox only; bytes")
    quota_formatted: Optional[str]
    quota_used: Optional[float]
    quota_used_formatted: Optional[str]
    percent_in_use: Optional[float]
    messages_in_mailbox: Optional[int]
    last_imap_login: Optional[str] = Field(description=TIME)
    last_pop3_login: Optional[str] = Field(description=TIME)
    last_smtp_login: Optional[str] = Field(description=TIME)
    last_sogo_login: Optional[str] = Field(description=TIME)
    rl_value: Optional[int]
    rl_frame: Optional[str]
    sent: int = Field(description="Scans the address's login sent in the range")
    received: int = Field(description="The user's message rows to the address in the range")
    total: int
    activity: LimitedActivity = Field(None, description="Per slot of activity_buckets; on the page's rows")


class LimitedMailboxPage(Limited):
    """For a user limited to their own mail. The user's mailboxes and aliases with their messages in the range."""
    total: int
    page: int
    page_size: int
    total_pages: int
    date_range: str
    start_date: Optional[str] = Field(description=TIME)
    end_date: Optional[str] = Field(description=TIME)
    mailboxes: List[LimitedMailbox]
    activity_unit: str = Field(description="hour or day")
    activity_buckets: List[str]


class LimitedMailboxSummary(Limited):
    """For a user limited to their own mail. The user's mailboxes and aliases together over the range."""
    total_sent: int
    total_received: int
    total_messages: int
    date_range: str
    start_date: Optional[str] = Field(description=TIME)
    end_date: Optional[str] = Field(description=TIME)
    last_update: Optional[str] = Field(description="The newest sync of the user's mailboxes, " + TIME)
