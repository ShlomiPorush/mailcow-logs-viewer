import logging
import secrets

import pytest

from app import recover as recovery
from app.config import build_settings, settings, sign_in_problem
from app.models import SystemSetting, User

PASSWORD = secrets.token_urlsafe(18)
SIGN_IN_ENV = ("BASIC_AUTH_ENABLED", "AUTH_ENABLED", "AUTH_USERNAME", "AUTH_PASSWORD", "OAUTH2_ENABLED",
               "OAUTH2_CLIENT_SECRET", "OAUTH2_TRUST_UNVERIFIED_EMAIL", "APP_MODULE")


def _store(values):
    from app.database import get_db_context
    from app.services.settings_store import CONFIG_PREFIX, save_config_overrides_to_db
    with get_db_context() as db:
        db.query(User).delete(synchronize_session=False)
        db.query(SystemSetting).filter(SystemSetting.key.startswith(CONFIG_PREFIX)).delete(synchronize_session=False)
        db.commit()
        save_config_overrides_to_db(db, values)


def _saved():
    from app.database import get_db_context
    with get_db_context() as db:
        return build_settings(db)


@pytest.fixture
def stored(app_schema, monkeypatch):
    for name in SIGN_IN_ENV:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("SETTINGS_EDIT_VIA_UI_ENABLED", "true")
    monkeypatch.setattr(settings._inner, "edit_settings_via_ui_enabled", True)
    monkeypatch.setattr(recovery.sys.stdin, "isatty", lambda: True, raising=False)
    answers = []
    monkeypatch.setattr(recovery.getpass, "getpass", lambda prompt="": answers.pop(0))

    def typed(*values):
        answers[:] = list(values)

    yield _store, typed
    _store({})


def test_the_locked_out_install_signs_in_again(stored):
    store, typed = stored
    store({"basic_auth_enabled": True, "auth_password": "", "oauth2_enabled": False})
    assert sign_in_problem(_saved())
    typed(PASSWORD, PASSWORD)
    assert recovery.recover()["name"] == "admin"
    after = _saved()
    assert sign_in_problem(after) is None
    assert after.is_basic_auth_enabled and after.auth_username == "admin" and after.auth_password == PASSWORD


def test_an_oauth2_setup_that_cannot_work_is_turned_off(stored):
    store, typed = stored
    store({"basic_auth_enabled": False, "oauth2_enabled": True, "oauth2_client_secret": ""})
    typed(PASSWORD, PASSWORD)
    recovery.recover()
    after = _saved()
    assert after.oauth2_enabled is False and after.is_basic_auth_enabled and sign_in_problem(after) is None


def test_a_working_oauth2_setup_is_kept(stored):
    store, typed = stored
    store({"basic_auth_enabled": False, "oauth2_enabled": True, "oauth2_client_secret": secrets.token_hex(16)})
    typed(PASSWORD, PASSWORD)
    recovery.recover()
    after = _saved()
    assert after.oauth2_enabled is True and after.is_basic_auth_enabled


def test_a_name_basic_auth_cannot_use_is_replaced_by_a_free_one(stored):
    store, typed = stored
    store({"basic_auth_enabled": True, "auth_username": "ad:min"})
    from datetime import datetime
    from app.database import get_db_context
    with get_db_context() as db:
        db.add(User(kind="local", username="admin", username_norm="admin", password_hash="x", access="viewer",
                    scopes="", disabled=False, created_at=datetime.utcnow(), updated_at=datetime.utcnow()))
    typed(PASSWORD, PASSWORD)
    assert recovery.recover()["name"] == "admin-2"
    assert _saved().auth_username == "admin-2"


def test_a_name_with_a_line_break_is_replaced(stored):
    store, typed = stored
    store({"basic_auth_enabled": True, "auth_username": "ad" + chr(10) + "min"})
    typed(PASSWORD, PASSWORD)
    assert recovery.recover()["name"] == "admin"


def test_a_usable_name_is_kept(stored):
    store, typed = stored
    store({"basic_auth_enabled": True, "auth_username": "root"})
    typed(PASSWORD, PASSWORD)
    assert recovery.recover()["name"] == "root"


@pytest.mark.parametrize("answers, said", [
    ((PASSWORD, PASSWORD + "x"), "differ"),
    (("short", "short"), "characters"),
])
def test_a_bad_password_changes_nothing(stored, answers, said):
    store, typed = stored
    store({"basic_auth_enabled": True, "auth_password": ""})
    typed(*answers)
    with pytest.raises(recovery.Refused) as refused:
        recovery.recover()
    assert said in str(refused.value) and "Nothing was changed" in str(refused.value)
    assert _saved().auth_password in ("", None)


@pytest.mark.parametrize("env, said", [
    ({"BASIC_AUTH_ENABLED": "false"}, "BASIC_AUTH_ENABLED=false"),
    ({"AUTH_USERNAME": "ad:min"}, "AUTH_USERNAME"),
    ({"APP_MODULE": "demo.main:app"}, "demo"),
])
def test_the_environment_decides_and_the_command_says_which_line(stored, monkeypatch, env, said):
    store, typed = stored
    store({"basic_auth_enabled": True, "auth_password": ""})
    for name, value in env.items():
        monkeypatch.setenv(name, value)
        key = name.lower()
        if hasattr(settings._inner, key):
            monkeypatch.setattr(settings._inner, key, value == "true" if value in ("true", "false") else value)
    typed(PASSWORD, PASSWORD)
    with pytest.raises(recovery.Refused) as refused:
        recovery.recover()
    assert said in str(refused.value)


def test_it_needs_a_terminal_and_settings_editing(stored, monkeypatch):
    store, typed = stored
    store({"basic_auth_enabled": True, "auth_password": ""})
    monkeypatch.setattr(recovery.sys.stdin, "isatty", lambda: False, raising=False)
    with pytest.raises(recovery.Refused) as refused:
        recovery.recover()
    assert "terminal" in str(refused.value)
    monkeypatch.setattr(settings._inner, "edit_settings_via_ui_enabled", False)
    with pytest.raises(recovery.Refused) as refused:
        recovery.recover()
    assert "SETTINGS_EDIT_VIA_UI_ENABLED" in str(refused.value)


def test_the_password_never_reaches_the_logs(stored, monkeypatch, caplog):
    store, typed = stored
    store({"basic_auth_enabled": True, "auth_password": ""})
    monkeypatch.setattr(settings._inner, "debug", True)
    monkeypatch.setattr(logging.getLogger("mlv.actions"), "propagate", True)
    for name in ("sqlalchemy", "sqlalchemy.engine", "sqlalchemy.engine.Engine"):
        monkeypatch.setattr(logging.getLogger(name), "level", logging.NOTSET)
    typed(PASSWORD, PASSWORD)
    with caplog.at_level(logging.DEBUG):
        assert recovery.main() == 0
    assert PASSWORD not in caplog.text
    assert "can sign in with Basic Auth again" in caplog.text


def test_the_start_says_where_the_values_come_from_and_what_to_run(monkeypatch):
    for name in SIGN_IN_ENV:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(settings._inner, "edit_settings_via_ui_enabled", True)
    assert recovery.start_hint(settings).startswith("These values are saved in the app's settings.")
    assert recovery.COMMAND in recovery.start_hint(settings)
    monkeypatch.setenv("AUTH_ENABLED", "true")
    monkeypatch.setenv("auth_password", secrets.token_hex(8))
    assert recovery.start_hint(settings).startswith("Set in the environment: AUTH_ENABLED, AUTH_PASSWORD.")
    monkeypatch.setattr(settings._inner, "edit_settings_via_ui_enabled", False)
    assert "fix it there" in recovery.start_hint(settings) and recovery.COMMAND not in recovery.start_hint(settings)


def test_only_a_refused_saved_secret_points_the_start_to_the_command():
    from app.config import SettingsLoadError, StoredSecretRefused
    assert issubclass(StoredSecretRefused, SettingsLoadError)
    from app import main
    assert main.StoredSecretRefused is StoredSecretRefused


def test_with_the_password_in_the_environment_it_fixes_the_saved_values_without_asking(stored, monkeypatch):
    store, typed = stored
    store({"basic_auth_enabled": True, "oauth2_enabled": True, "oauth2_client_secret": ""})
    monkeypatch.setenv("auth_password", secrets.token_hex(12))
    typed()
    done = recovery.recover()
    assert done["typed"] is False and done["oauth2_off"] is True
    assert _saved().oauth2_enabled is False


def test_every_secret_that_may_be_empty_can_be_emptied():
    from app.config import SECRET_SETTING_KEYS, secret_setting_problem
    may_be_empty = {key for key in SECRET_SETTING_KEYS if key != "auth_password" and not secret_setting_problem(key, "")}
    from app.config import EDITABLE_SETTING_KEYS
    assert set(recovery.EMPTIABLE) == may_be_empty & set(EDITABLE_SETTING_KEYS)


def test_a_saved_secret_the_app_refuses_is_cleared_and_named(stored):
    store, typed = stored
    store({"basic_auth_enabled": False, "oauth2_enabled": True, "oauth2_client_secret": "replace-with-client-secret"})
    typed(PASSWORD, PASSWORD)
    done = recovery.recover()
    assert done["cleared"] == ["oauth2_client_secret"] and done["oauth2_off"] is True
    after = _saved()
    assert after.oauth2_client_secret in ("", None) and after.is_basic_auth_enabled


def test_a_terminal_that_would_show_the_password_is_refused(stored, monkeypatch):
    import warnings
    store, typed = stored
    store({"basic_auth_enabled": True, "auth_password": ""})

    def echoing(prompt=""):
        warnings.warn("Can not control echo on the terminal.", recovery.getpass.GetPassWarning)
        return PASSWORD

    monkeypatch.setattr(recovery.getpass, "getpass", echoing)
    with pytest.raises(recovery.Refused) as refused:
        recovery.recover()
    assert "would show the password" in str(refused.value)
