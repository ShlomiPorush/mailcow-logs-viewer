import json
import secrets
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, Optional, Tuple

from ..config import basic_admin_can_sign_in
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
MAX_CLAIMS = 50


def _hide(value: Any, secrets_first: list) -> Any:
    if isinstance(value, str):
        for secret in secrets_first:
            value = value.replace(secret, HIDDEN)
        return value
    if isinstance(value, dict):
        return {_hide(str(k), secrets_first): _hide(v, secrets_first) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_hide(v, secrets_first) for v in value]
    return value


def shown(value: Any, hidden: Iterable[Optional[str]], limit: int = 500) -> Any:
    if value is None or isinstance(value, (bool, int, float)):
        return value
    value = _hide(value, sorted((h for h in hidden if isinstance(h, str) and h), key=len, reverse=True))
    text = value if isinstance(value, str) else json.dumps(value, default=str)
    return text[:limit]


def details(client: OAuth2Client, step: str, hidden: Iterable[Optional[str]] = (), *,
            claims: Optional[Dict[str, Any]] = None, **extra) -> Dict[str, Any]:
    hidden = [client.client_secret, *hidden]
    out = {"step": step, "issuer_url": client.issuer_url, "authorization_url": client.authorization_url,
           "token_url": client.token_url, "userinfo_url": client.userinfo_url, "redirect_uri": client.redirect_uri,
           "scopes": " ".join(client.scopes), "client_id": client.client_id}
    out.update({k: v for k, v in extra.items() if v is not None})
    out = {k: shown(v, hidden) for k, v in out.items()}
    if claims is not None:
        out["claims"] = {shown(str(k), hidden, 100): shown(v, hidden, 300)
                         for k, v in list(claims.items())[:MAX_CLAIMS]}
    return out


def needed(before, after) -> bool:
    if not after.is_oauth2_enabled:
        return False
    if not before.is_oauth2_enabled:
        return True
    if basic_admin_can_sign_in(after):
        return False
    return basic_admin_can_sign_in(before) or tested_values(before) != tested_values(after)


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
