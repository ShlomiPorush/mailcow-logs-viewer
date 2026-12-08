import json
import secrets
import types

import httpx
import pytest

import starlette.staticfiles as sf
_orig_init = sf.StaticFiles.__init__
sf.StaticFiles.__init__ = lambda s, *a, **k: _orig_init(s, *a, **{**k, 'check_dir': False})

from fastapi.testclient import TestClient  # noqa: E402

from app import database, i18n, stored_texts  # noqa: E402
from app.config import settings  # noqa: E402
from app.main import app  # noqa: E402
from app.models import SystemSetting  # noqa: E402
from app.routers import settings as settings_router  # noqa: E402
from app.services import settings_store  # noqa: E402

text = stored_texts.text
GERMAN_HEADER = {i18n.UI_LANGUAGE_HEADER: 'de'}
EXTRA_GERMAN = {}


def _german_catalog():
    catalog = {}
    for template in stored_texts.TEXTS.values():
        if isinstance(template, tuple):
            one, many = template
            catalog[f'{one}|{many}'] = {'one': 'DE:' + one, 'other': 'DE:' + many}
        else:
            catalog[template] = 'DE:' + template
    catalog.update(EXTRA_GERMAN)
    return catalog


@pytest.fixture
def german(monkeypatch, tmp_path):
    (tmp_path / 'de.json').write_text(json.dumps(_german_catalog()), encoding='utf-8')
    loaded = i18n.load_catalogs(tmp_path)
    monkeypatch.setattr(i18n, '_catalogs', loaded)
    yield
    i18n.use_language(i18n.DEFAULT_LANGUAGE)


def _set(monkeypatch, key, value):
    if key in vars(settings):
        monkeypatch.delattr(settings, key)
    monkeypatch.setattr(settings._inner, key, value)


@pytest.fixture
def open_app(monkeypatch, app_schema, german):
    for key in ('auth_enabled', 'basic_auth_enabled', 'oauth2_enabled'):
        _set(monkeypatch, key, False)
    _set(monkeypatch, 'app_language', 'en')
    return TestClient(app, raise_server_exceptions=False)


def test_stored_reads_only_encoded_texts():
    entry = text('maxmind.status', 500)
    assert stored_texts.stored(stored_texts.encode(entry)) == entry
    assert stored_texts.stored(stored_texts.encode(stored_texts.outside('{"code": 1}'))) == {
        'parts': ['{"code": 1}']}
    for value in (None, 7, '', 'Invalid', '{"code"', '{"other": 1}', '{"code": 1', '[{"code": "x"}]',
                  ' {"code": "x"}', '{"a":' + '[' * 100000 + ']' * 100000 + '}'):
        assert stored_texts.stored(value) is value


def test_render_joins_parts_and_applies_the_limit():
    assert stored_texts.render(stored_texts.joined(text('maxmind.invalid'), '; ', 'outside')) == 'Invalid; outside'
    assert stored_texts.render(stored_texts.joined('a' * 20, limit=5)) == 'aaaaa'
    assert stored_texts.render({**text('maxmind.status', 500), 'limit': 8}) == 'Status 5'
    for junk in ({'parts': 'x'}, {'parts': None}):
        assert stored_texts.render(junk) == ''
    assert stored_texts.render({'parts': ['a'], 'limit': 'x'}) == 'a'
    assert stored_texts.render({'parts': ['a'], 'limit': True}) == 'a'
    assert stored_texts.render('{"code": "maxmind.invalid"}') == '{"code": "maxmind.invalid"}'


def test_encode_keeps_a_title_within_its_column():
    name = '\\"' * 128
    entry = text('maxmind.status', name)
    raw = stored_texts.encode(entry, size=255)
    assert len(raw) <= 255
    shortened = stored_texts.stored(raw)
    assert shortened['code'] == 'maxmind.status'
    assert name.startswith(shortened['values'][0]) and shortened['values'][0]
    assert stored_texts.encode(entry) == json.dumps(entry, ensure_ascii=False, separators=(',', ':'))
    assert stored_texts.encode(text('maxmind.invalid'), size=10) == '{"code":"maxmind.invalid"}'
    nested = stored_texts.joined(text('maxmind.status', 'x' * 300), ' ', 'y' * 10)
    assert len(stored_texts.encode(nested, size=255)) <= 255


def test_english_and_errors_ignore_the_current_language(german):
    entry = text('maxmind.connection_error')
    with i18n.speaking('de'):
        assert stored_texts.render(entry) == 'DE:Connection error'
        assert stored_texts.english(entry) == 'Connection error'
        error = stored_texts.TextError(entry)
        assert str(error) == 'Connection error'
        assert stored_texts.render(stored_texts.error_text(error)) == 'DE:Connection error'
        assert stored_texts.error_text(ValueError('boom')) == {'parts': ['boom']}
        assert i18n.current_language() == 'de'


@pytest.fixture
def maxmind_rows(app_schema):
    with database.get_db_context() as db:
        before = {row.key: row.value for row in db.query(SystemSetting).filter(SystemSetting.key.like('maxmind.%'))}
    yield
    with database.get_db_context() as db:
        db.query(SystemSetting).filter(SystemSetting.key.like('maxmind.%')).delete(synchronize_session=False)
        db.add_all(SystemSetting(key=key, value=value) for key, value in before.items())
        db.commit()


def _maxmind_error(saved_error, language='en'):
    with database.get_db_context() as db:
        settings_store.save_maxmind_validation_status(db, {'configured': True, 'valid': False, 'error': saved_error})
        with i18n.speaking(language):
            return settings_store.get_maxmind_validation_status(db)['error']


@pytest.mark.parametrize('old,new', [('Invalid', text('maxmind.invalid')),
                                     ('Status 500', text('maxmind.status', 500)),
                                     ('Connection error', text('maxmind.connection_error'))])
def test_maxmind_status_is_the_same_for_old_and_new_rows(german, maxmind_rows, old, new):
    assert _maxmind_error(old) == _maxmind_error(new) == old
    assert _maxmind_error(old, 'de') == old
    assert _maxmind_error(new, 'de') == 'DE:' + old
    with database.get_db_context() as db:
        raw = db.query(SystemSetting).filter(SystemSetting.key == 'maxmind.license_error').one().value
    assert json.loads(raw) == new
    assert _maxmind_error(None) is None


class _MaxMind:
    status = 401

    def __init__(self, **kwargs):
        pass

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        pass

    async def post(self, url, **kwargs):
        return httpx.Response(self.status, request=httpx.Request('POST', url))


def test_maxmind_check_answers_in_the_reader_language(open_app, maxmind_rows, monkeypatch):
    _set(monkeypatch, 'maxmind_license_key', secrets.token_hex(16))
    monkeypatch.setattr(settings_router, 'httpx', types.SimpleNamespace(AsyncClient=_MaxMind, Timeout=httpx.Timeout))
    assert open_app.post('/api/settings/maxmind/validate').json()['error'] == 'Invalid'
    assert open_app.post('/api/settings/maxmind/validate', headers=GERMAN_HEADER).json()['error'] == 'DE:Invalid'
    monkeypatch.setattr(_MaxMind, 'status', 204)
    assert open_app.post('/api/settings/maxmind/validate', headers=GERMAN_HEADER).json()['error'] is None
