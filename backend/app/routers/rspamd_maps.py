import hashlib
import re
import logging
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel
from typing import Optional, List, Dict, Any, Union

from .. import i18n
from ..config import settings
from ..mailcow_api import mailcow_api, MailcowAPIError
from ..services.rspamd_map_lock import MapBusyError, map_write_lock_async
from ..utils import internal_error
from ..api_models import ErrorDetail, Invalid, documented
from ..api_models import rspamd as m

logger = logging.getLogger(__name__)

router = APIRouter()

RSPAMD_MAPS = [
    {
        "filename": "global_mime_from_blacklist.map",
        "name": i18n.mark("Header-From: Denylist"),
        "category": "sender",
        "description": i18n.mark("Block emails by From header address"),
        "supports_regex": True,
    },
    {
        "filename": "global_mime_from_whitelist.map",
        "name": i18n.mark("Header-From: Allowlist"),
        "category": "sender",
        "description": i18n.mark("Allow emails by From header address"),
        "supports_regex": True,
    },
    {
        "filename": "global_smtp_from_blacklist.map",
        "name": i18n.mark("Envelope Sender Denylist"),
        "category": "sender",
        "description": i18n.mark("Block by envelope sender address"),
        "supports_regex": True,
    },
    {
        "filename": "global_smtp_from_whitelist.map",
        "name": i18n.mark("Envelope Sender Allowlist"),
        "category": "sender",
        "description": i18n.mark("Allow by envelope sender address"),
        "supports_regex": True,
    },
    {
        "filename": "global_rcpt_blacklist.map",
        "name": i18n.mark("Recipient Denylist"),
        "category": "recipient",
        "description": i18n.mark("Block sending to these recipient addresses"),
        "supports_regex": True,
        "managed_by_suppression": True,
    },
    {
        "filename": "global_rcpt_whitelist.map",
        "name": i18n.mark("Recipient Allowlist"),
        "category": "recipient",
        "description": i18n.mark("Allow sending to these recipient addresses"),
        "supports_regex": True,
    },
    {
        "filename": "fishy_tlds.map",
        "name": i18n.mark("Fishy TLDs"),
        "category": "content",
        "description": i18n.mark("Suspicious TLDs (only fired in combination with bad words)"),
        "supports_regex": True,
    },
    {
        "filename": "bad_words.map",
        "name": i18n.mark("Bad Words"),
        "category": "content",
        "description": i18n.mark("Bad words (only fired in combination with fishy TLDs)"),
        "supports_regex": True,
    },
    {
        "filename": "bad_words_de.map",
        "name": i18n.mark("Bad Words DE"),
        "category": "content",
        "description": i18n.mark("German bad words (only fired in combination with fishy TLDs)"),
        "supports_regex": True,
    },
    {
        "filename": "bad_languages.map",
        "name": i18n.mark("Bad Languages"),
        "category": "content",
        "description": i18n.mark("Blocked languages"),
        "supports_regex": True,
    },
    {
        "filename": "bulk_header.map",
        "name": i18n.mark("Bulk Mail Headers"),
        "category": "content",
        "description": i18n.mark("Bulk/mass mail header patterns"),
        "supports_regex": True,
    },
    {
        "filename": "bad_header.map",
        "name": i18n.mark("Bad Mail Headers"),
        "category": "content",
        "description": i18n.mark("Junk mail header patterns"),
        "supports_regex": True,
    },
    {
        "filename": "monitoring_nolog.map",
        "name": i18n.mark("Monitoring Hosts"),
        "category": "system",
        "description": i18n.mark("Hosts excluded from logging"),
        "supports_regex": True,
    },
]

_MAP_METADATA = {m["filename"]: m for m in RSPAMD_MAPS}


def _shown(metadata: Dict[str, Any]) -> Dict[str, Any]:
    return {**metadata, "name": i18n.t(metadata["name"]), "description": i18n.t(metadata["description"])}


def _shown_maps() -> List[Dict[str, Any]]:
    return [_shown(metadata) for metadata in RSPAMD_MAPS]


class MapContentRequest(BaseModel):
    content: str
    base_hash: Optional[str] = None


MAP_CHANGED_TEXT = i18n.mark("The map changed since you opened it. Your edits were not saved.")


def content_hash(content: str) -> str:
    return hashlib.sha256((content or "").encode("utf-8")).hexdigest()


async def _read_map(filename: str) -> str:
    map_id = await mailcow_api.find_rspamd_map_id(filename)
    return "" if map_id is None else await mailcow_api.get_rspamd_map_content(map_id)


class MapValidationRequest(BaseModel):
    content: str
    filename: Optional[str] = None


def validate_map_content(content: str) -> List[Dict[str, Any]]:
    from .suppressions import migrate_manual_map_line
    errors = []
    lines = content.replace('\r\n', '\n').replace('\r', '\n').split('\n')
    
    for i, line in enumerate(lines, 1):
        stripped = line.strip()
        
        if not stripped or stripped.startswith('#'):
            continue
        
        regex_match = re.match(r'^/(.+)/([a-zA-Z]*)$', stripped)
        if regex_match:
            pattern = regex_match.group(1)
            flags_str = regex_match.group(2)
            try:
                flags = 0
                if 'i' in flags_str:
                    flags |= re.IGNORECASE
                re.compile(pattern, flags)
            except re.error as e:
                errors.append({
                    "line": i,
                    "content": stripped,
                    "severity": "error",
                    "error": i18n.t("Invalid regex: {0}", str(e))
                })
            except (OverflowError, RecursionError) as e:
                errors.append({
                    "line": i,
                    "content": stripped,
                    "severity": "error",
                    "error": i18n.t("Pattern cannot be checked: {0}", str(e))
                })
            continue

        if migrate_manual_map_line(stripped) != stripped:
            errors.append({
                "line": i,
                "content": stripped,
                "severity": "warning",
                "error": i18n.t("A bare address matches as a substring: mail to every recipient containing it is affected. It is anchored automatically when saved (for example /^user@example\\.com$/i)")
            })
            continue


    return errors


@router.get("/rspamd/config", responses=documented(m.RspamdConfig))
def get_rspamd_config():
    """
    Check Rspamd integration configuration status.
    Returns whether Rspamd password and RW key are configured.
    """
    return {
        "rspamd_configured": settings.is_rspamd_configured,
        "rw_key_configured": mailcow_api.has_rw_key,
        "suppression_enabled": settings.suppression_enabled,
        "suppression_configured": settings.is_suppression_configured,
    }


@router.get("/rspamd/maps", responses=documented(Union[m.RspamdMapsNotConfigured, m.RspamdMapsLive, m.RspamdMapsUnreadable], description="The known maps; with the Rspamd password set, also their state in Rspamd, or an error when Rspamd could not be read"))
async def list_rspamd_maps():
    """
    List all 13 Rspamd map files with metadata.
    
    If Rspamd is configured, also fetches the map IDs and entry counts
    from the Rspamd API for live status.
    """
    if not settings.is_rspamd_configured:
        return {
            "configured": False,
            "message": i18n.t("Rspamd password not configured. Set RSPAMD_PASSWORD in Settings."),
            "maps": _shown_maps(),
        }
    
    try:
        live_maps = await mailcow_api.get_rspamd_maps()
        
        live_lookup = {}
        for lm in live_maps:
            uri = lm.get("uri", "")
            for known in RSPAMD_MAPS:
                if known["filename"] in uri:
                    live_lookup[known["filename"]] = {
                        "map_id": lm.get("map"),
                        "loaded": lm.get("loaded", False),
                        "editable": lm.get("editable", False),
                        "rspamd_description": lm.get("description", ""),
                    }
                    break
        
        result_maps = []
        for m in RSPAMD_MAPS:
            entry = _shown(m)
            live = live_lookup.get(m["filename"])
            if live:
                entry.update(live)
            else:
                entry["map_id"] = None
                entry["loaded"] = False
            result_maps.append(entry)
        
        return {
            "configured": True,
            "rw_key_configured": mailcow_api.has_rw_key,
            "maps": result_maps,
        }
        
    except MailcowAPIError as e:
        logger.error(f"Failed to list Rspamd maps: {e}")
        return {
            "configured": True,
            "error": i18n.t("Unable to load Rspamd maps. Check the application logs."),
            "maps": _shown_maps(),
        }


@router.get("/rspamd/maps/{filename}", responses=documented(Union[m.RspamdMapContent, m.RspamdMapNotLoaded], description="The map's content, or an empty map when Rspamd does not list it", errors={400: None, 404: None, 502: None}))
async def get_map_content(filename: str):
    """
    Get the content of a specific Rspamd map file.
    
    Reads via Rspamd API using the map ID.
    """
    if filename not in _MAP_METADATA:
        raise HTTPException(status_code=404, detail=i18n.t("Unknown map file: {0}", filename))
    
    if not settings.is_rspamd_configured:
        raise HTTPException(status_code=400, detail=i18n.t("Rspamd password not configured"))
    
    try:
        map_id = await mailcow_api.find_rspamd_map_id(filename)
        if map_id is None:
            return {
                "filename": filename,
                "content": "",
                "content_hash": content_hash(""),
                "entry_count": 0,
                "message": "Map file not found in Rspamd. It may not be loaded yet.",
            }

        content = await mailcow_api.get_rspamd_map_content(map_id)

        lines = [l.strip() for l in content.split('\n') if l.strip() and not l.strip().startswith('#')]

        return {
            "filename": filename,
            "content": content,
            "content_hash": content_hash(content),
            "entry_count": len(lines),
            "metadata": _shown(_MAP_METADATA[filename]),
        }
        
    except MailcowAPIError as e:
        logger.error(f"Failed to read map {filename}: {e}")
        raise internal_error(e, status_code=502)


@router.put("/rspamd/maps/{filename}", responses=documented(m.RspamdMapSaved, errors={400: m.MapInvalid, 403: None, 404: None, 409: Union[m.MapChanged, ErrorDetail], 422: Invalid, 502: None}))
async def update_map_content(filename: str, body: MapContentRequest):
    """
    Update the content of a specific Rspamd map file.
    
    Validates content (including regex syntax), then writes via mailcow API.
    Requires MAILCOW_API_KEY_RW.
    """
    if filename not in _MAP_METADATA:
        raise HTTPException(status_code=404, detail=i18n.t("Unknown map file: {0}", filename))
    
    if not mailcow_api.has_rw_key:
        raise HTTPException(
            status_code=403,
            detail=i18n.t("Read-Write API key (MAILCOW_API_KEY_RW) is not configured. Cannot save map changes.")
        )
    
    from .suppressions import migrate_manual_map_line
    raw_lines = body.content.split('\n')
    normalized_lines = [migrate_manual_map_line(l) for l in raw_lines]
    normalized_count = sum(1 for a, b in zip(raw_lines, normalized_lines) if a != b)
    content_to_save = '\n'.join(normalized_lines)

    findings = validate_map_content(content_to_save)
    errors = [f for f in findings if f.get('severity', 'error') == 'error']
    warnings = [f for f in findings if f.get('severity') == 'warning']
    if errors:
        raise HTTPException(
            status_code=400,
            detail={
                "message": i18n.t("Map content contains invalid entries"),
                "validation_errors": errors,
            }
        )

    try:
        saved, saved_hash = content_to_save, None
        async with map_write_lock_async():
            readable = settings.is_rspamd_configured
            if body.base_hash is not None and readable \
                    and content_hash(await _read_map(filename)) != body.base_hash:
                raise HTTPException(status_code=409, detail={"code": "map_changed", "message": i18n.t(MAP_CHANGED_TEXT)})
            result = await mailcow_api.edit_rspamd_map(filename, content_to_save)
            if readable:
                try:
                    saved = await _read_map(filename)
                    saved_hash = content_hash(saved)
                except MailcowAPIError as e:
                    logger.warning(f"Saved map {filename} could not be read back: {e}")
                    saved = content_to_save

        lines = [l.strip() for l in saved.split('\n') if l.strip() and not l.strip().startswith('#')]

        return {
            "success": True,
            "filename": filename,
            "entry_count": len(lines),
            "normalized_entries": normalized_count,
            "content": saved,
            "content_hash": saved_hash,
            "warnings": warnings,
            "api_response": result,
        }

    except HTTPException:
        raise
    except MapBusyError as e:
        raise HTTPException(status_code=409, detail=i18n.t(str(e)))
    except MailcowAPIError as e:
        logger.error(f"Failed to update map {filename}: {e}")
        raise internal_error(e, status_code=502)


@router.post("/rspamd/validate", responses=documented(m.MapValidation, errors={422: Invalid}))
def validate_map(body: MapValidationRequest):
    """
    Validate map content without saving.
    Returns validation errors if any regex patterns are invalid.
    """
    findings = validate_map_content(body.content)
    errors = [f for f in findings if f.get('severity', 'error') == 'error']
    warnings = [f for f in findings if f.get('severity') == 'warning']

    lines = [l.strip() for l in body.content.split('\n') if l.strip() and not l.strip().startswith('#')]

    return {
        "valid": len(errors) == 0,
        "entry_count": len(lines),
        "errors": errors,
        "warnings": warnings,
    }
