from typing import Dict, List, Optional

from pydantic import Field

from . import Fixed

TIME = "UTC, ISO 8601 with Z"


class Container(Fixed):
    name: str = Field(description="Without -mailcow")
    state: str = Field(description="As mailcow reports it, such as running or exited; stopped for a container "
                                   "mailcow no longer reports")
    started_at: Optional[str] = Field(description=TIME + "; a value that cannot be read is passed on as mailcow "
                                                         "sent it")
    ignored: bool = Field(description="Listed but not counted")


class ContainerCounts(Fixed):
    """Counts without the ignored containers."""
    running: int
    stopped: int
    total: int
    ignored: int


class ContainersResponse(Fixed):
    """The mailcow containers. Containers mailcow stopped reporting stay listed from the app's records."""
    containers: Dict[str, Container] = Field(description="By the container's full name, such as postfix-mailcow")
    summary: ContainerCounts


class ContainerIgnored(Fixed):
    container: str
    ignored: bool


class ContainerRemoved(Fixed):
    container: str


class MailcowVersion(Fixed):
    """The running mailcow version against mailcow's latest release on GitHub, checked at most once an hour."""
    current_version: Optional[str] = Field(description="As mailcow reports it")
    latest_version: str = Field(description="The latest release's tag; legacy on mailcow's legacy branch; unknown when GitHub did not answer")
    name: Optional[str] = Field(description="The latest release's name")
    update_available: bool = Field(description="On the legacy branch: the branch has commits newer than the running one")
    legacy: bool = Field(description="mailcow runs its legacy branch")
    changelog: Optional[str] = Field(description="The latest release's notes, Markdown; on the legacy branch the newer commits")
    last_checked: str = Field(description=TIME)


class AppVersion(Fixed):
    """This app's version against its latest release on GitHub."""
    current_version: Optional[str] = Field(description="The running version; null before the first check")
    latest_version: Optional[str] = Field(description="Without the v; unknown when GitHub did not answer, null "
                                                      "before the first check")
    update_available: bool
    changelog: Optional[str] = Field(description="The latest release's notes, Markdown")
    last_checked: Optional[str] = Field(description=TIME)
    error: str = Field(None, description="Only when the version could not be read; then latest_version is "
                                         "unknown")


class Changelog(Fixed):
    version: str = Field(description="As asked")
    changelog: Optional[str] = Field(description="The release's notes, Markdown; a sentence when the release "
                                                 "was not found or GitHub did not answer")


class MailcowConnection(Fixed):
    connected: bool = Field(description="mailcow's API answered")
    timestamp: str = Field(description="Now, " + TIME)
    error: str = Field(None, description="Only when the check itself failed")


class SummaryContainers(Fixed):
    running: int
    stopped: int
    total: int
    ignored: int = Field(None, description="Missing when mailcow did not answer")


class SummaryStorage(Fixed):
    used_percent: str = Field(description="As mailcow reports it, such as 45%")
    used: str
    total: str
    known: bool = Field(description="false when mailcow did not tell it: the zeros are not a reading")


class SummarySystem(Fixed):
    domains: int
    mailboxes: int
    aliases: int
    known: bool = Field(description="false when mailcow did not answer: the zeros are not a reading")


class SummaryCertificate(Fixed):
    status: str = Field(description="ok, expiring, expired, or unknown when the mail server did not show it")
    expires_at: Optional[str] = Field(description=TIME + "; null when unknown")
    days_left: Optional[int] = Field(description="Counted up to a whole day, 0 once expired; null when unknown")


class SummaryReverseDns(Fixed):
    address: str = Field(description="IPv4 or IPv6, as mailcow reports it")
    status: str = Field(description="ok, missing, mismatch when no name points back to the address, or unknown "
                                    "when a lookup failed")
    name: Optional[str] = Field(description="The name the address has in reverse DNS")


class StatusSummary(Fixed):
    """Containers, storage and mailcow counts, for the dashboard. A part that cannot be read is zeros."""
    containers: SummaryContainers = Field(description="The summary of GET /api/status/containers")
    containers_known: bool = Field(description="false when mailcow did not answer or nothing runs: the counts "
                                               "are not a reading")
    storage: SummaryStorage
    system: SummarySystem = Field(description="Totals")
    certificate: Optional[SummaryCertificate] = Field(
        description="The mail server's TLS certificate at the last DNS check; null before the first check or while "
                    "the Domains feature is off")
    reverse_dns: Optional[List[SummaryReverseDns]] = Field(
        description="The server's public addresses at the last DNS check, empty when mailcow did not tell them; null "
                    "before the first check, while the Domains feature is off, or while the server's IP is not an SPF "
                    "check source")


class ContainerLogs(Fixed):
    logs: List[str] = Field(description="The newest lines of this app's own log, oldest first; a sentence when "
                                        "the file is missing or cannot be read")
