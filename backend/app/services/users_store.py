import logging
import re
import threading
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy import func, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from .. import i18n
from .. import session as sessions
from .. import user_access as access
from ..config import basic_admin_can_sign_in, build_settings, settings
from ..models import SystemSetting, User
from ..utils import format_datetime_for_api
from . import mail_scope, passwords

logger = logging.getLogger(__name__)

LOCK_KEY = 0x6D6C7655
USERNAME_RE = re.compile(r"[a-z0-9._@-]{1,64}")
EMAIL_MAX = 320
SIGN_IN_HASHES = threading.BoundedSemaphore(2)

NO_ADMIN_LEFT = i18n.mark("The built-in admin cannot sign in now, so this change must leave you an admin. "
                          "Ask another admin to make it, or turn on Basic Auth with a working username first.")
STALE_USER = i18n.mark("Someone else changed this user. Reload and try again.")
STALE_DEFAULT = i18n.mark("Someone else changed the OAuth2 default access. Reload and try again.")
NO_VIEW = i18n.mark("Select View for at least one area.")
NO_LIMIT = i18n.mark("Enter at least one address or domain whose mail this user may see.")
NOT_FOUND = i18n.mark("This user no longer exists. Reload the user list.")
BUSY = i18n.mark("Too many sign-in attempts at once. Try again in a moment.")
SIGN_IN_TEST_NEEDED = i18n.mark("Sign in with your provider to test it before you turn on OAuth2.")
SIGN_IN_TEST_CHANGED = i18n.mark("The OAuth2 settings changed after the test. Test the sign-in again.")
SIGN_IN_TEST_REFUSED = i18n.mark("The account you tested can no longer sign in. Check it under Users, then test again.")


class UserError(Exception):
    def __init__(self, status: int, detail: str):
        super().__init__(detail)
        self.status = status
        self.detail = detail


class SignInBusy(Exception):
    pass


def lock(db: Session) -> None:
    db.execute(text("SELECT pg_advisory_xact_lock(:key)"), {"key": LOCK_KEY})


def username_problem(norm: str) -> Optional[str]:
    if not USERNAME_RE.fullmatch(norm or ""):
        return i18n.mark("A username has 1 to 64 characters: letters, digits and . _ @ -")
    return None


def email_problem(norm: str) -> Optional[str]:
    if (not norm or len(norm) > EMAIL_MAX or norm.count("@") != 1 or norm.startswith("@") or norm.endswith("@")
            or any(c.isspace() or not c.isprintable() for c in norm)):
        return i18n.mark("Enter one email address.")
    return None


def env_admin_name(source=None) -> str:
    return access.normalize_username((source or settings).auth_username or "")


def read_default(db: Session) -> Dict[str, Any]:
    rows = {r.key: r.value for r in db.query(SystemSetting).filter(
        SystemSetting.key.in_((access.DEFAULT_ACCESS_KEY, access.DEFAULT_VERSION_KEY))).all()}
    try:
        version = int(rows.get(access.DEFAULT_VERSION_KEY) or 0)
    except ValueError:
        version = 0
    return {"value": access._stored_default(rows.get(access.DEFAULT_ACCESS_KEY)), "version": version}


def _write_key(db: Session, key: str, value: str) -> None:
    row = db.query(SystemSetting).filter(SystemSetting.key == key).first()
    if row is None:
        db.add(SystemSetting(key=key, value=value, updated_at=datetime.utcnow()))
    else:
        row.value = value
        row.updated_at = datetime.utcnow()


@dataclass(frozen=True)
class SignIn:
    basic: bool
    env_name: str
    oauth2: bool
    trust: bool
    basic_on: bool = False

    @property
    def needs_proven_admin(self) -> bool:
        return not self.basic and (self.oauth2 or self.basic_on)


def sign_in_now(source=None) -> SignIn:
    source = source or settings
    return SignIn(basic_admin_can_sign_in(source), env_admin_name(source), bool(source.is_oauth2_enabled),
                  bool(source.oauth2_trust_unverified_email), bool(source.is_basic_auth_enabled))


def sign_in_readings(db: Session) -> Tuple[SignIn, SignIn]:
    return sign_in_now(build_settings(db)), sign_in_now()


def _stays_admin(db: Session, principal, sign_in: SignIn) -> bool:
    if principal is None:
        return False
    if principal.kind == "oauth2" and sign_in.oauth2:
        try:
            return access.oauth2_access(db, principal.email or "",
                                        principal.email_unverified and not sign_in.trust)[0] == access.ADMIN
        except access.AccessEnded:
            return False
    if principal.kind == "local" and sign_in.basic_on:
        user = db.execute(text("SELECT access, disabled, auth_version, username_norm FROM users "
                               "WHERE id = :id AND kind = 'local'"), {"id": principal.user_id}).first()
        return bool(user and user.access == access.ADMIN and not user.disabled
                    and user.auth_version == principal.auth_version and user.username_norm != sign_in.env_name)
    return False


def check_actor_stays_admin(db: Session, principal, readings) -> None:
    db.flush()
    for sign_in in readings:
        if sign_in.needs_proven_admin and not _stays_admin(db, principal, sign_in):
            db.rollback()
            raise UserError(409, i18n.t(NO_ADMIN_LEFT))


def _scopes_from(access_level: str, views, acts) -> str:
    if access_level != access.CUSTOM:
        return ""
    scopes = access.custom_choice(views or [], acts or [])
    if not scopes:
        raise UserError(422, i18n.t(NO_VIEW))
    return scopes


def _limit_from(access_level: str, limit_to) -> Optional[str]:
    if access_level != access.LIMITED:
        return None
    try:
        entries = mail_scope.parse_entries(limit_to)
    except mail_scope.EntryError as e:
        raise UserError(422, str(e))
    if not entries:
        raise UserError(422, i18n.t(NO_LIMIT))
    return " ".join(entries)


def row(user: User, env_name: Optional[str] = None) -> Dict[str, Any]:
    env_name = env_admin_name() if env_name is None else env_name
    return {
        "id": user.id,
        "kind": user.kind,
        "username": user.username if user.kind == "local" else None,
        "email": user.email if user.kind == "oauth2" else None,
        "access": user.access,
        "areas": access.area_choices(access.scopes_for(user.access, user.scopes)),
        "limit_to": (user.limit_to or "").split() if user.access == access.LIMITED else [],
        "disabled": bool(user.disabled),
        "name_conflict": user.kind == "local" and user.username_norm == env_name,
        "last_login_at": format_datetime_for_api(user.last_login_at),
        "created_at": format_datetime_for_api(user.created_at),
        "row_version": user.row_version,
    }


def you(db: Session, principal) -> Dict[str, Any]:
    if principal is None or principal.kind == "builtin":
        return {"kind": "builtin", "user_id": None, "via_default": False, "email": None}
    if principal.kind == "local":
        return {"kind": "local", "user_id": principal.user_id, "via_default": False, "email": None}
    entry = None
    email = None
    if principal.email and access.entries_match(principal.email_unverified):
        email = principal.email
        entry = db.query(User.id).filter(User.kind == "oauth2", User.email_norm == email).scalar()
    return {"kind": "oauth2", "user_id": entry, "via_default": entry is None, "email": email}


def overview(db: Session, principal=None) -> Dict[str, Any]:
    env_name = env_admin_name()
    users = db.query(User).order_by(User.kind, func.coalesce(User.username_norm, User.email_norm), User.id).all()
    default = read_default(db)
    return {
        "areas": [{"id": a.id, "label": i18n.t(a.label), "view": i18n.t(a.view), "act": i18n.t(a.act)} for a in access.people_areas()],
        "presets": [{"id": level, "label": i18n.t(access.ACCESS_LABELS[level]),
                     "areas": access.area_choices(access.preset_scopes(level))} for level in access.ACCESS_LEVELS],
        "builtin": {"username": settings.auth_username, "basic_auth_enabled": settings.is_basic_auth_enabled},
        "oauth2": {"enabled": settings.is_oauth2_enabled, "default_access": default["value"],
                   "version": default["version"], "provider_name": settings.oauth2_provider_name or ""},
        "users": [row(u, env_name) for u in users],
        "you": you(db, principal),
    }


def _end_local_sessions(user_id: int, below: Optional[int] = None) -> None:
    sessions.end_sessions_where(
        lambda record: (record.get("principal") or {}).get("kind") == "local"
        and (record.get("principal") or {}).get("user_id") == user_id
        and (below is None or (record.get("principal") or {}).get("auth_version", 0) < below),
        sessions.SESSION_ACCESS_CHANGED)


def create_user(db: Session, *, kind: str, username: Optional[str], email: Optional[str],
                password: Optional[str], access_level: str, views, acts, disabled: bool,
                principal=None, limit_to=()) -> Dict[str, Any]:
    scopes = _scopes_from(access_level, views, acts)
    limit = _limit_from(access_level, limit_to)
    now = datetime.utcnow()
    if kind == "local":
        if email:
            raise UserError(422, i18n.t("A local user has a username, not an email address."))
        name = (username or "").strip()
        norm = access.normalize_username(name)
        problem = username_problem(norm) or passwords.password_problem(password or "")
        if problem:
            raise UserError(422, i18n.t(problem))
        user = User(kind="local", username=name, username_norm=norm, password_hash=passwords.hash_password(password),
                    access=access_level, scopes=scopes, limit_to=limit, disabled=disabled, created_at=now,
                    updated_at=now)
    else:
        if username or password:
            raise UserError(422, i18n.t("An OAuth2 entry has an email address only; the provider checks the password."))
        norm = access.normalize_email(email)
        problem = email_problem(norm)
        if problem:
            raise UserError(422, i18n.t(problem))
        user = User(kind="oauth2", email=(email or "").strip(), email_norm=norm, access=access_level, scopes=scopes,
                    limit_to=limit, disabled=disabled, created_at=now, updated_at=now)
    lock(db)
    readings = sign_in_readings(db)
    if kind == "local" and norm in {r.env_name for r in readings}:
        db.rollback()
        raise UserError(409, i18n.t("This is the built-in admin's username. Choose another one."))
    db.add(user)
    try:
        check_actor_stays_admin(db, principal, readings)
        db.commit()
    except IntegrityError:
        db.rollback()
        if kind == "local":
            raise UserError(409, i18n.t("This username is already in use. Choose another one."))
        raise UserError(409, i18n.t("This email address already has a user entry. Edit that user instead."))
    db.refresh(user)
    return row(user)


def update_user(db: Session, user_id: int, *, access_level: str, views, acts, disabled: bool,
                password: Optional[str], row_version: int, principal=None, limit_to=()) -> Dict[str, Any]:
    scopes = _scopes_from(access_level, views, acts)
    limit = _limit_from(access_level, limit_to)
    new_hash = None
    if password is not None:
        problem = passwords.password_problem(password)
        if problem:
            raise UserError(422, i18n.t(problem))
        new_hash = passwords.hash_password(password)
    lock(db)
    user = db.query(User).filter(User.id == user_id).first()
    if user is None:
        db.rollback()
        raise UserError(404, i18n.t(NOT_FOUND))
    if user.row_version != row_version:
        db.rollback()
        raise UserError(409, i18n.t(STALE_USER))
    if new_hash is not None and user.kind != "local":
        db.rollback()
        raise UserError(422, i18n.t("An OAuth2 entry has no password here; the provider checks it."))
    readings = sign_in_readings(db)
    ends_sessions =(new_hash is not None or user.access != access_level
                     or (user.scopes or "") != scopes or bool(user.disabled) != disabled)
    table = User.__table__
    db.execute(
        table.update()
        .where(table.c.id == user_id)
        .values(access=access_level, scopes=scopes, limit_to=limit, disabled=disabled,
                password_hash=new_hash if new_hash is not None else table.c.password_hash,
                auth_version=table.c.auth_version + (1 if ends_sessions else 0),
                row_version=table.c.row_version + 1, updated_at=datetime.utcnow()))
    check_actor_stays_admin(db, principal, readings)
    db.commit()
    db.refresh(user)
    if ends_sessions and user.kind == "local":
        _end_local_sessions(user.id, below=user.auth_version)
    return row(user)


def delete_user(db: Session, user_id: int, principal=None) -> None:
    lock(db)
    user = db.query(User).filter(User.id == user_id).first()
    if user is None:
        db.rollback()
        raise UserError(404, i18n.t(NOT_FOUND))
    kind = user.kind
    readings = sign_in_readings(db)
    db.delete(user)
    check_actor_stays_admin(db, principal, readings)
    db.commit()
    if kind == "local":
        _end_local_sessions(user_id)


def set_default(db: Session, value: str, version: int, principal=None) -> Dict[str, Any]:
    lock(db)
    current = read_default(db)
    if current["version"] != version:
        db.rollback()
        raise UserError(409, i18n.t(STALE_DEFAULT))
    readings = sign_in_readings(db)
    _write_key(db, access.DEFAULT_ACCESS_KEY, value)
    _write_key(db, access.DEFAULT_VERSION_KEY, str(version + 1))
    check_actor_stays_admin(db, principal, readings)
    db.commit()
    return {"default_access": value, "version": version + 1}


def check_admin_name(db: Session, before, after) -> None:
    name = env_admin_name(after)
    if name != env_admin_name(before) and db.query(User.id).filter(
            User.kind == "local", User.username_norm == name).first() is not None:
        db.rollback()
        raise UserError(400, i18n.t("A local user has this username. Choose another username for the built-in admin."))


def check_tested_sign_in(db: Session, result: Optional[Dict[str, Any]], after) -> None:
    if not result or not result.get("ok"):
        raise UserError(400, i18n.t(SIGN_IN_TEST_NEEDED))
    try:
        level = access.oauth2_access(
            db, result["email"], result["unverified"] and not after.oauth2_trust_unverified_email, result.get("own"))[0]
    except access.AccessEnded:
        db.rollback()
        raise UserError(409, i18n.t(SIGN_IN_TEST_REFUSED))
    if not basic_admin_can_sign_in(after) and level != access.ADMIN:
        db.rollback()
        raise UserError(409, i18n.t("Basic Auth is off, so the account you tested must be an admin, but it would get "
                                    "{0}. Keep Basic Auth on, or make the account "
                                    "an admin under Users.", i18n.t(access.ACCESS_LABELS.get(level, level))))


def verify_sign_in(username: str, password: str) -> Optional[Dict[str, Any]]:
    if not SIGN_IN_HASHES.acquire(blocking=False):
        raise SignInBusy()
    try:
        from ..database import SessionLocal
        norm = access.normalize_username(username)
        found = None
        if not username_problem(norm) and norm != env_admin_name():
            db = SessionLocal()
            try:
                found = db.execute(text(
                    "SELECT id, username, password_hash, auth_version, disabled FROM users "
                    "WHERE kind = 'local' AND username_norm = :name"), {"name": norm}).first()
            finally:
                db.close()
        if found is None or found.disabled:
            passwords.burn(password)
            return None
        if not passwords.verify_password(password, found.password_hash):
            return None
        return {"user_id": found.id, "username": found.username, "auth_version": found.auth_version}
    finally:
        SIGN_IN_HASHES.release()


def current_auth_version(user_id: int) -> Optional[int]:
    from ..database import SessionLocal
    db = SessionLocal()
    try:
        return db.execute(text("SELECT auth_version FROM users WHERE id = :id AND kind = 'local' AND NOT disabled"),
                          {"id": user_id}).scalar()
    finally:
        db.close()


def record_login(user_id: int) -> None:
    from ..database import SessionLocal
    db = SessionLocal()
    try:
        db.execute(text("UPDATE users SET last_login_at = :now WHERE id = :id"),
                   {"now": datetime.utcnow(), "id": user_id})
        db.commit()
    finally:
        db.close()


def name_conflicts(db: Session) -> List[str]:
    name = env_admin_name()
    return [u.username for u in db.query(User).filter(User.kind == "local", User.username_norm == name).all()]
