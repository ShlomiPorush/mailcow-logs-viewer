import contextlib
import hashlib
import logging
import os
import shutil
import tarfile
import threading
import zipfile
from pathlib import Path
from datetime import datetime, timedelta, timezone
from typing import Optional
from urllib.parse import quote, quote_plus
import requests

logger = logging.getLogger(__name__)

from ..config import settings
from ..utils import format_datetime_for_api

def get_maxmind_license_key() -> str:
    return settings.maxmind_license_key or ''

def get_maxmind_account_id() -> str:
    return settings.maxmind_account_id or ''

GEOIP_DB_DIR = os.getenv('GEOIP_DB_DIR', '/app/data')

GEOIP_CITY_DB_PATH = os.path.join(GEOIP_DB_DIR, 'GeoLite2-City.mmdb')
GEOIP_ASN_DB_PATH = os.path.join(GEOIP_DB_DIR, 'GeoLite2-ASN.mmdb')

MAXMIND_DOWNLOAD_URL = "https://download.maxmind.com/geoip/databases/{edition_id}/download"
MAXMIND_LEGACY_DOWNLOAD_URL = "https://download.maxmind.com/app/geoip_download"

IP2LOCATION_DOWNLOAD_URLS = {
    'City': "https://download.ip2location.com/lite/ip2location/db11/IP2LOCATION-LITE-DB11.MMDB.ZIP",
    'ASN': "https://download.ip2location.com/lite/ip2location/asn/IP2LOCATION-LITE-ASN.MMDB.ZIP",
}

SOURCE_NAMES = {'maxmind': 'MaxMind', 'ip2location': 'IP2Location'}
ARCHIVE_SUFFIXES = {'maxmind': 'tar.gz', 'ip2location': 'zip'}

UPDATE_CHECK_DAYS = 7

_download_lock = threading.Lock()

DATABASES = {
    'City': {
        'edition_id': 'GeoLite2-City',
        'path': GEOIP_CITY_DB_PATH,
        'description': 'Country + City + Coordinates'
    },
    'ASN': {
        'edition_id': 'GeoLite2-ASN',
        'path': GEOIP_ASN_DB_PATH,
        'description': 'ASN + ISP information'
    }
}


def is_license_configured() -> bool:
    license_key = get_maxmind_license_key()
    account_id = get_maxmind_account_id()
    return bool(license_key and account_id)


def is_geoip_configured() -> bool:
    source = settings.active_geoip_source
    return source == 'ip2location' or (source == 'maxmind' and is_license_configured())


def _source_marker_path(db_path: str) -> str:
    return f"{db_path}.source"


def _installed_release(db_name: str) -> tuple[str, str]:
    try:
        marker = Path(_source_marker_path(DATABASES[db_name]['path'])).read_text(encoding='utf-8')
    except FileNotFoundError:
        marker = ''
    source, _, version = marker.partition('\n')
    return source.strip() or 'maxmind', version.strip()


def installed_source(db_name: str) -> Optional[str]:
    if not Path(DATABASES[db_name]['path']).exists():
        return None
    return _installed_release(db_name)[0]


def _move_database(from_path: str, to_path: str) -> None:
    with contextlib.suppress(FileNotFoundError):
        os.replace(_source_marker_path(from_path), _source_marker_path(to_path))
    os.replace(from_path, to_path)


def _kept_path(db_name: str, source: str) -> str:
    return f"{DATABASES[db_name]['path']}.{source}"


def _keep_database_of_another_source(db_name: str, source: str) -> None:
    installed = installed_source(db_name)
    if installed and installed != source:
        _move_database(DATABASES[db_name]['path'], _kept_path(db_name, installed))


def _bring_back_kept_database(db_name: str, source: str) -> bool:
    kept = _kept_path(db_name, source)
    with _download_lock:
        if installed_source(db_name) == source or not Path(kept).exists():
            return False
        _keep_database_of_another_source(db_name, source)
        _move_database(kept, DATABASES[db_name]['path'])
    logger.info(f"Using the {db_name} database kept from {SOURCE_NAMES[source]}")
    return True


def _published_version(db_name: str, source: str) -> str:
    try:
        if source == 'ip2location':
            response = requests.get(f"{IP2LOCATION_DOWNLOAD_URLS[db_name]}.md5", timeout=30)
            version = response.text.partition(' ')[0]
        else:
            response = requests.head(
                MAXMIND_DOWNLOAD_URL.format(edition_id=DATABASES[db_name]['edition_id']),
                params={'suffix': 'tar.gz'},
                auth=(get_maxmind_account_id(), get_maxmind_license_key()),
                allow_redirects=True,
                timeout=30,
            )
            version = response.headers.get('last-modified', '')
    except requests.exceptions.RequestException as e:
        logger.warning(f"Could not check for a new {db_name} database: {_redact(str(e), get_maxmind_license_key())}")
        return ''
    return version.strip() if response.status_code == 200 else ''


def _downloaded_version(archive_path: str, headers, source: str) -> str:
    if source == 'maxmind':
        return headers.get('last-modified', '')
    with open(archive_path, 'rb') as archive:
        return hashlib.file_digest(archive, 'md5').hexdigest()


def _has_latest_release(db_name: str, source: str) -> bool:
    from .geoip_service import get_geoip_db_valid

    version = _installed_release(db_name)[1]
    if not version or get_geoip_db_valid() is False:
        return False
    return version == _published_version(db_name, source)


def get_db_age_days(db_path: str) -> int:
    path = Path(db_path)
    
    if not path.exists():
        return -1
    
    mtime = path.stat().st_mtime
    modified_date = datetime.fromtimestamp(mtime, timezone.utc)
    age_days = (datetime.now(timezone.utc) - modified_date).days
    
    return age_days


def should_update_database(db_name: str, source: str) -> bool:
    db_path = DATABASES[db_name]['path']
    age_days = get_db_age_days(db_path)
    
    if age_days == -1:
        logger.info(f"{db_name} database not found, download required")
        return True

    if installed_source(db_name) != source:
        logger.info(f"{db_name} database comes from another GeoIP source, download required")
        return True

    if age_days >= UPDATE_CHECK_DAYS:
        if _has_latest_release(db_name, source):
            logger.info(f"{db_name} database is {age_days} days old and still the latest release, no update needed")
            return False
        logger.info(f"{db_name} database is {age_days} days old, update required")
        return True
    
    logger.info(f"{db_name} database is {age_days} days old, no update needed")
    return False


def _redact(text: str, secret: str) -> str:
    if not secret:
        return text
    for form in {secret, quote(secret, safe=''), quote_plus(secret)}:
        text = text.replace(form, '***')
    return text


def download_single_database(db_name: str, source: str) -> bool:
    with _download_lock:
        return _download_into_data_dir(db_name, source)


def _request_maxmind(db_info: dict, account_id: str, license_key: str):
    response = requests.get(
        MAXMIND_DOWNLOAD_URL.format(edition_id=db_info['edition_id']),
        params={'suffix': 'tar.gz'},
        auth=(account_id, license_key),
        stream=True,
        timeout=300,
    )

    if response.status_code == 401:
        response.close()
        response = requests.get(
            MAXMIND_LEGACY_DOWNLOAD_URL,
            params={'edition_id': db_info['edition_id'],
                    'license_key': license_key,
                    'suffix': 'tar.gz'},
            stream=True,
            timeout=300,
        )
        if response.status_code == 200:
            logger.warning("MaxMind rejected the account ID and license key pair; downloaded "
                           "with the license key alone. Check the MaxMind account ID.")

    if response.status_code == 401:
        logger.error("MaxMind license key is invalid or expired")
    return response


def _extract_mmdb(archive_path: str, staged_path: str, source: str) -> Optional[float]:
    if source == 'ip2location':
        with zipfile.ZipFile(archive_path) as archive:
            member = next((m for m in archive.infolist()
                           if not m.is_dir() and m.filename.lower().endswith('.mmdb')), None)
            if member is None:
                return None
            with archive.open(member) as packed, open(staged_path, 'wb') as staged:
                shutil.copyfileobj(packed, staged)
            return datetime(*member.date_time, tzinfo=timezone.utc).timestamp()

    with tarfile.open(archive_path, 'r:gz') as tar:
        member = next((m for m in tar.getmembers() if m.isfile() and m.name.endswith('.mmdb')), None)
        if member is None:
            return None
        with tar.extractfile(member) as packed, open(staged_path, 'wb') as staged:
            shutil.copyfileobj(packed, staged)
        return member.mtime


def _download_into_data_dir(db_name: str, source: str) -> bool:
    db_info = DATABASES[db_name]
    archive_path = f"{db_info['path']}.download.{ARCHIVE_SUFFIXES[source]}"
    staged_path = f"{db_info['path']}.new"
    license_key = ''

    try:
        logger.info(f"Downloading the {db_name} database from {SOURCE_NAMES[source]}...")
        logger.info(f"  ({db_info['description']})")

        if source == 'ip2location':
            response = requests.get(IP2LOCATION_DOWNLOAD_URLS[db_name], stream=True, timeout=300)
        else:
            license_key = get_maxmind_license_key()
            account_id = get_maxmind_account_id()

            if not license_key or not account_id:
                logger.error("MaxMind license key or account ID not configured")
                return False

            response = _request_maxmind(db_info, account_id, license_key)
            if response.status_code == 401:
                return False

        if response.status_code != 200:
            logger.error(f"Failed to download {db_name} database: HTTP {response.status_code}")
            return False
        
        os.makedirs(os.path.dirname(db_info['path']), exist_ok=True)

        with open(archive_path, 'wb') as archive:
            total_size = int(response.headers.get('content-length', 0))
            downloaded = 0

            for chunk in response.iter_content(chunk_size=8192):
                archive.write(chunk)
                downloaded += len(chunk)

                if total_size > 0 and downloaded % (5 * 1024 * 1024) == 0:
                    progress = (downloaded / total_size) * 100
                    logger.info(f"  Download progress: {progress:.1f}%")

        size_mb = downloaded / (1024 * 1024)
        logger.info(f"  Downloaded {size_mb:.1f}MB")

        logger.info(f"  Extracting the {db_name} database...")

        built_at = _extract_mmdb(archive_path, staged_path, source)
        if built_at is None:
            logger.error(f"No .mmdb file found in downloaded {db_name} archive")
            return False

        version = _downloaded_version(archive_path, response.headers, source)
        os.utime(staged_path, (built_at, built_at))
        _keep_database_of_another_source(db_name, source)
        os.replace(staged_path, db_info['path'])
        Path(_source_marker_path(db_info['path'])).write_text(f"{source}\n{version}\n", encoding='utf-8')

        logger.info(f"✓ {db_name} database from {SOURCE_NAMES[source]} installed at {db_info['path']}")

        db_size = Path(db_info['path']).stat().st_size / (1024 * 1024)
        logger.info(f"  Database size: {db_size:.1f}MB")
        
        return True
        
    except requests.exceptions.RequestException as e:
        logger.error(f"Network error downloading {db_name} database: {_redact(str(e), license_key)}")
        return False
    except Exception as e:
        logger.error(f"Error downloading {db_name} database: {_redact(str(e), license_key)}")
        return False
    finally:
        for leftover in (archive_path, staged_path):
            with contextlib.suppress(FileNotFoundError):
                os.unlink(leftover)


def update_geoip_database_if_needed(source: str) -> dict:
    if not is_geoip_configured():
        logger.info("MaxMind license key not configured, GeoIP features will be disabled")
        return {
            'City': {'available': False, 'updated': False, 'failed': False},
            'ASN': {'available': False, 'updated': False, 'failed': False}
        }
    
    status = {}
    
    for db_name in ['City', 'ASN']:
        db_path = DATABASES[db_name]['path']
        brought_back = _bring_back_kept_database(db_name, source)
        needs_update = should_update_database(db_name, source)
        
        if not needs_update:
            status[db_name] = {
                'available': True,
                'updated': brought_back,
                'failed': False
            }
            continue
        
        success = download_single_database(db_name, source)
        
        if success:
            status[db_name] = {
                'available': True,
                'updated': True,
                'failed': False
            }
        else:
            if Path(db_path).exists():
                logger.info(f"Using existing (outdated) {db_name} database")
                status[db_name] = {
                    'available': True,
                    'updated': brought_back,
                    'failed': True
                }
            else:
                logger.error(f"No {db_name} database available")
                status[db_name] = {
                    'available': False,
                    'updated': False,
                    'failed': True
                }
    
    return status


def get_geoip_status() -> dict:
    from .geoip_service import get_geoip_db_valid
    
    status = {
        'configured': is_geoip_configured(),
        'db_valid': get_geoip_db_valid(),
        'source': settings.active_geoip_source,
        'City': {
            'available': False,
            'source': None,
            'age_days': -1,
            'size_mb': 0,
            'last_modified': None
        },
        'ASN': {
            'available': False,
            'source': None,
            'age_days': -1,
            'size_mb': 0,
            'last_modified': None
        }
    }

    for db_name in ['City', 'ASN']:
        db_path = Path(DATABASES[db_name]['path'])

        if db_path.exists():
            status[db_name]['available'] = True
            status[db_name]['source'] = installed_source(db_name)
            status[db_name]['age_days'] = get_db_age_days(str(db_path))
            status[db_name]['size_mb'] = round(db_path.stat().st_size / (1024 * 1024), 1)
            
            mtime = db_path.stat().st_mtime
            status[db_name]['last_modified'] = format_datetime_for_api(datetime.fromtimestamp(mtime, timezone.utc))
    
    return status