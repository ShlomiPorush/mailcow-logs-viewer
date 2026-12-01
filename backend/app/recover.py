import getpass
import logging
import os
import sys
import warnings

COMMAND = "docker compose run --rm app python -m app.recover"
SIGN_IN_ENV = ("basic_auth_enabled", "auth_enabled", "auth_password", "oauth2_enabled", "oauth2_client_secret")
EMPTIABLE = {
    "mailcow_api_key_rw": "mailcow read-write API key",
    "session_secret_key": "session signing key",
    "oauth2_client_secret": "OAuth2 client secret",
    "smtp_password": "SMTP password",
    "dmarc_imap_password": "DMARC IMAP password",
    "rspamd_password": "Rspamd password",
    "maxmind_license_key": "MaxMind license key",
}


class Refused(Exception):
    pass


def start_hint(source) -> str:
    from .config import _is_env_key_set
    if not source.edit_settings_via_ui_enabled:
        return "Sign-in comes from the environment (.env): fix it there and run docker compose up -d."
    from_env = [key.upper() for key in SIGN_IN_ENV if _is_env_key_set(key)]
    where = (f"Set in the environment: {', '.join(from_env)}." if from_env
             else "These values are saved in the app's settings.")
    return f"{where} To sign in again, stop the app and run: {COMMAND}"


def _ask_password(problem_of) -> str:
    if not sys.stdin.isatty():
        raise Refused(f"Run this in a terminal, so the password is typed and not shown: {COMMAND}")
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        try:
            first = getpass.getpass("New password for the built-in admin: ")
            problem = problem_of(first)
            if problem:
                raise Refused(f"{problem} Nothing was changed.")
            if getpass.getpass("Type it again: ") != first:
                raise Refused("The two passwords differ. Nothing was changed.")
        except getpass.GetPassWarning:
            raise Refused("This terminal would show the password as you type it. Nothing was changed.") from None
    return first


def _free_name(db, stored_name: str, usable) -> str:
    from sqlalchemy import text
    from .user_access import normalize_username

    def taken(name):
        return db.execute(text("SELECT 1 FROM users WHERE kind = 'local' AND username_norm = :name"),
                          {"name": normalize_username(name)}).first() is not None

    if usable(stored_name) and not taken(stored_name):
        return stored_name
    for name in ["admin", *(f"admin-{n}" for n in range(2, 100))]:
        if not taken(name):
            return name
    raise Refused("Every name from admin to admin-99 belongs to a local user. Nothing was changed.")


def recover() -> dict:
    if os.environ.get("APP_MODULE"):
        raise Refused("The demo has no sign-in to recover.")
    logging.getLogger("sqlalchemy").setLevel(logging.WARNING)
    from sqlalchemy import create_engine, text
    from sqlalchemy.exc import SQLAlchemyError
    from sqlalchemy.orm import Session
    from sqlalchemy.pool import NullPool
    from .config import (SettingsLoadError, _get_field_annotations, basic_admin_can_sign_in, build_settings,
                         get_env_locked_keys, secret_setting_problem, settings, sign_in_problem)
    from .database import UTC_SESSION
    from .services import passwords
    from .services.settings_store import get_config_overrides_from_db, write_config_overrides
    from .services.users_store import LOCK_KEY

    if not settings.edit_settings_via_ui_enabled:
        raise Refused("SETTINGS_EDIT_VIA_UI_ENABLED is off, so sign-in comes from the environment. Set "
                      "BASIC_AUTH_ENABLED=true, AUTH_USERNAME and AUTH_PASSWORD there instead.")
    locked = get_env_locked_keys()
    if "basic_auth_enabled" in locked and not settings.is_basic_auth_enabled:
        raise Refused("BASIC_AUTH_ENABLED=false is set in the environment. Remove it to turn Basic Auth on here.")
    if "auth_username" in locked and not basic_admin_can_sign_in(settings.model_copy(update={"basic_auth_enabled": True})):
        raise Refused("AUTH_USERNAME in the environment is empty or has a colon (:) or a line break, which Basic Auth cannot use. "
                      "Change or remove it.")
    password = None if "auth_password" in locked else _ask_password(passwords.password_problem)

    engine = create_engine(settings.database_url, hide_parameters=True, poolclass=NullPool,
                           connect_args=UTC_SESSION)
    try:
        with Session(engine) as db:
            db.execute(text("SELECT pg_advisory_xact_lock(:key)"), {"key": LOCK_KEY})
            stored = get_config_overrides_from_db(db, _get_field_annotations())
            cleared = sorted(key for key in EMPTIABLE
                             if key in stored and key not in locked and secret_setting_problem(key, stored[key]))
            change = {key: "" for key in cleared}
            if "basic_auth_enabled" not in locked:
                change["basic_auth_enabled"] = True
            if password is not None:
                change["auth_password"] = password
            if "auth_username" not in locked:
                usable = lambda name: basic_admin_can_sign_in(settings.model_copy(
                    update={"basic_auth_enabled": True, "auth_username": name}))
                change["auth_username"] = _free_name(db, stored.get("auth_username", settings.auth_username), usable)
            write_config_overrides(db, change)
            after = build_settings(db)
            oauth2_off = bool(sign_in_problem(after) and after.is_oauth2_enabled and "oauth2_enabled" not in locked)
            if oauth2_off:
                write_config_overrides(db, {"oauth2_enabled": False})
                after = build_settings(db)
            problem = sign_in_problem(after)
            if problem:
                raise Refused(f"{problem} Nothing was changed.")
            if not basic_admin_can_sign_in(after) or (password is not None and after.auth_password != password):
                raise Refused("The environment still decides the built-in admin's sign-in. Nothing was changed.")
            db.commit()
            return {"name": after.auth_username, "typed": password is not None, "cleared": cleared,
                    "oauth2_off": oauth2_off}
    except SettingsLoadError as e:
        raise Refused(f"{e} Nothing was changed.") from None
    except SQLAlchemyError as e:
        raise Refused(f"Could not update the database ({type(e).__name__}). Is it running? Nothing was changed.") from None
    finally:
        engine.dispose()


def main() -> int:
    try:
        done = recover()
    except Refused as e:
        print(e, file=sys.stderr)
        return 1
    logging.getLogger("mlv.actions").info(
        f"Recovery command: the built-in admin '{done['name']}' can sign in with Basic Auth again")
    source = "you typed" if done["typed"] else "in AUTH_PASSWORD"
    print(f"Done. Start the app (docker compose up -d) and sign in as {done['name']} with the password {source}.")
    if done["oauth2_off"]:
        print("OAuth2 could not work with its saved settings, so it is off. Turn it on again under Settings.")
    if done["cleared"]:
        print(f"These saved values were refused and are now empty; enter them again under Settings: "
              f"{', '.join(EMPTIABLE[key] for key in done['cleared'])}.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
