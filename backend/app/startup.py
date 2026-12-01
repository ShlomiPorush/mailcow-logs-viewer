from dataclasses import asdict, dataclass
from typing import List, Optional

STARTING = "starting"
READY = "ready"


@dataclass(frozen=True)
class Snapshot:
    state: str
    title: str
    step: Optional[int] = None
    total: Optional[int] = None

    def as_json(self) -> dict:
        if self.state == READY:
            return {"state": READY}
        return asdict(self)


PREPARING = Snapshot(STARTING, "Preparing the database")
UPDATING = Snapshot(STARTING, "Updating the database")
FINISHING = Snapshot(STARTING, "Starting the app")
STARTED = Snapshot(READY, "Ready")

current = PREPARING


def publish(snapshot: Snapshot) -> None:
    global current
    current = snapshot


def is_ready() -> bool:
    return current.state == READY


def revision_title(script) -> str:
    return " ".join(script.doc.split()) or script.revision


class MigrationProgress:
    def __init__(self):
        self._revisions: List[str] = []
        self._titles: List[str] = []
        self._applied = 0
        self._lost = False

    def begin(self, scripts) -> None:
        self._revisions = [script.revision for script in scripts]
        self._titles = [revision_title(script) for script in scripts]
        if self._revisions:
            self._show(0)

    def applied(self, *, step, **_) -> None:
        if self._lost:
            return
        if self._applied >= len(self._revisions) or step.up_revision_id != self._revisions[self._applied]:
            self._lost = True
            publish(UPDATING)
            return
        self._applied += 1
        if self._applied < len(self._revisions):
            self._show(self._applied)

    def _show(self, index: int) -> None:
        publish(Snapshot(STARTING, self._titles[index], index + 1, len(self._revisions)))
