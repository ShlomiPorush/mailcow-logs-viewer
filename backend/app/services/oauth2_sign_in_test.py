import secrets
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, Optional, Tuple

from .oauth2_client import OAuth2Client

TTL_SECONDS = 600
MAX_OPEN_TESTS = 32
TESTED_KEYS = (
    "oauth2_issuer_url", "oauth2_use_oidc_discovery", "oauth2_authorization_url", "oauth2_token_url",
    "oauth2_userinfo_url", "oauth2_client_id", "oauth2_client_secret", "oauth2_redirect_uri", "oauth2_scopes",
)


@dataclass
class SignInTest:
    id: str
    candidate: Any
    client: OAuth2Client
    expires: float
    result: Optional[Dict[str, Any]] = field(default=None)

    @property
    def provider(self) -> str:
        return self.candidate.oauth2_provider_name or "your provider"


_tests: "OrderedDict[str, SignInTest]" = OrderedDict()
_lock = threading.Lock()


HIDDEN = "[hidden]"


def scrub(value: Any, hidden: Iterable[Optional[str]]) -> Any:
    hidden = [h for h in hidden if isinstance(h, str) and h]
    if isinstance(value, str):
        for secret in hidden:
            value = value.replace(secret, HIDDEN)
        return value
    if isinstance(value, dict):
        return {k: scrub(v, hidden) for k, v in value.items()}
    if isinstance(value, list):
        return [scrub(v, hidden) for v in value]
    return value


def details(client: OAuth2Client, step: str, **extra) -> Dict[str, Any]:
    out = {"step": step, "issuer_url": client.issuer_url, "authorization_url": client.authorization_url,
           "token_url": client.token_url, "userinfo_url": client.userinfo_url, "redirect_uri": client.redirect_uri,
           "scopes": " ".join(client.scopes), "client_id": client.client_id}
    out.update({k: v for k, v in extra.items() if v is not None})
    return out


def tested_values(source) -> Tuple:
    return tuple(getattr(source, key, None) for key in TESTED_KEYS)


def _drop_expired(now: float) -> None:
    for test_id, test in list(_tests.items()):
        if test.expires <= now:
            del _tests[test_id]


def start(candidate, client: OAuth2Client) -> SignInTest:
    now = time.time()
    test = SignInTest(secrets.token_urlsafe(32), candidate, client, now + TTL_SECONDS)
    with _lock:
        _drop_expired(now)
        while len(_tests) >= MAX_OPEN_TESTS:
            _tests.popitem(last=False)
        _tests[test.id] = test
    return test


def find(test_id: Any) -> Optional[SignInTest]:
    if not isinstance(test_id, str):
        return None
    with _lock:
        _drop_expired(time.time())
        return _tests.get(test_id)


def finish(test: SignInTest, result: Dict[str, Any]) -> None:
    with _lock:
        if test.result is None:
            test.result = result


def consume(test_id: str) -> None:
    with _lock:
        _tests.pop(test_id, None)


def clear() -> None:
    with _lock:
        _tests.clear()
