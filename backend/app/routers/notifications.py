import asyncio
import logging
from datetime import datetime
from typing import Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from .. import i18n, stored_texts
from ..database import get_db
from ..models import NotificationChannel
from ..services import notification_channels as nc
from ..services.app_address import page_link, with_link
from ..utils import internal_error, format_datetime_for_api
from ..api_models import Invalid, documented
from ..api_models import notifications as m

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/notifications")


class ChannelRequest(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    channel_type: str
    config: Dict = Field(default_factory=dict)
    alert_types: Optional[List[str]] = None
    enabled: bool = True


class ChannelTestRequest(BaseModel):
    """Test an unsaved channel (the Test button in the editor)."""
    channel_type: str
    config: Dict = Field(default_factory=dict)


def _clean_alert_types(alert_types: Optional[List[str]]) -> Optional[List[str]]:
    if not alert_types:
        return None
    cleaned = [t for t in alert_types if t in nc.ALERT_TYPE_IDS]
    unknown = set(alert_types) - nc.ALERT_TYPE_IDS
    if unknown:
        raise HTTPException(status_code=422, detail=i18n.t("Unknown alert type(s): {0}", ', '.join(sorted(unknown))))
    return None if len(cleaned) == len(nc.ALERT_TYPE_IDS) else cleaned


def _check_config(channel_type: str, config: Dict) -> None:
    problem = nc.config_problem(channel_type, config)
    if problem:
        raise HTTPException(status_code=422, detail=stored_texts.render(problem))


def _shown_field(field: Dict) -> Dict:
    return {**field, **{k: i18n.t(field[k]) for k in ("label", "placeholder", "hint") if k in field}}


def _test_message():
    link = page_link("dashboard")
    with i18n.speaking(i18n.system_language()):
        return (i18n.t("Test notification"),
                with_link(i18n.t("This is a test notification from mailcow Logs Viewer. "
                                 "If you can read this, the channel is working."), link))


def _serialize(c: NotificationChannel) -> Dict:
    return {
        "id": c.id,
        "name": c.name,
        "channel_type": c.channel_type,
        "config": nc.mask_config(c.channel_type, c.config),
        "alert_types": c.alert_types or [],
        "enabled": c.enabled,
        "last_status": c.last_status,
        "last_error": stored_texts.render_stored(c.last_error),
        "last_sent_at": format_datetime_for_api(c.last_sent_at),
    }


@router.get("/types", responses=documented(m.NotificationTypes))
def get_channel_types():
    """Field specs per channel type - drives the settings UI."""
    return {
        "types": [
            {"id": ctype, "label": i18n.t(spec["label"]), "help": i18n.t(spec["help"]),
             "fields": [_shown_field(f) for f in spec["fields"]]}
            for ctype, spec in nc.CHANNEL_TYPES.items()
        ],
        "alert_types": [{**t, "label": i18n.t(t["label"]), "description": i18n.t(t["description"])}
                        for t in nc.ALERT_TYPES],
    }


@router.get("/channels", responses=documented(m.NotificationChannels, errors={500: None}))
def list_channels(db: Session = Depends(get_db)):
    """All configured channels (secrets masked)."""
    try:
        rows = db.query(NotificationChannel).order_by(NotificationChannel.id).all()
        return {"channels": [_serialize(c) for c in rows]}
    except Exception as e:
        logger.error(f"Error listing notification channels: {e}")
        raise internal_error(e)


@router.post("/channels", responses=documented(m.NotificationChannel, errors={422: Invalid, 500: None}))
def create_channel(request: ChannelRequest, db: Session = Depends(get_db)):
    """Add a channel."""
    if request.channel_type not in nc.CHANNEL_TYPES:
        raise HTTPException(status_code=422, detail=i18n.t("Unknown destination service: {0}. Select a service from the list.", request.channel_type))
    config = {k: ("" if v == nc.MASK else v) for k, v in (request.config or {}).items()}
    _check_config(request.channel_type, config)
    alert_types = _clean_alert_types(request.alert_types)
    try:
        channel = NotificationChannel(
            name=request.name.strip(),
            channel_type=request.channel_type,
            config=config,
            alert_types=alert_types,
            enabled=request.enabled,
            created_at=datetime.utcnow(),
        )
        db.add(channel)
        db.commit()
        db.refresh(channel)
        return _serialize(channel)
    except Exception as e:
        db.rollback()
        logger.error(f"Error creating notification channel: {e}")
        raise internal_error(e)


@router.put("/channels/{channel_id}", responses=documented(m.NotificationChannel, errors={404: None, 422: Invalid, 500: None}))
def update_channel(channel_id: int, request: ChannelRequest, db: Session = Depends(get_db)):
    """Update a channel. Masked secrets left untouched keep their stored value."""
    if request.channel_type not in nc.CHANNEL_TYPES:
        raise HTTPException(status_code=422, detail=i18n.t("Unknown destination service: {0}. Select a service from the list.", request.channel_type))
    try:
        channel = db.query(NotificationChannel).filter(NotificationChannel.id == channel_id).first()
        if not channel:
            raise HTTPException(status_code=404, detail=i18n.t("This destination no longer exists. Reload the destination list."))

        stored = (channel.config or {}) if request.channel_type == channel.channel_type else {}
        try:
            merged = nc.merge_config(request.channel_type, stored, request.config)
        except nc.SecretEndpointChanged as e:
            raise HTTPException(status_code=422, detail=i18n.t(nc.SECRET_MOVED, *(i18n.t(label) for label in e.labels)))
        _check_config(request.channel_type, merged)

        channel.name = request.name.strip()
        channel.channel_type = request.channel_type
        channel.config = merged
        channel.alert_types = _clean_alert_types(request.alert_types)
        channel.enabled = request.enabled
        db.commit()
        db.refresh(channel)
        return _serialize(channel)
    except HTTPException:
        raise
    except Exception as e:
        db.rollback()
        logger.error(f"Error updating notification channel: {e}")
        raise internal_error(e)


@router.delete("/channels/{channel_id}", responses=documented(m.NotificationChannelDeleted, errors={404: None, 422: Invalid, 500: None}))
def delete_channel(channel_id: int, db: Session = Depends(get_db)):
    """Remove a channel."""
    try:
        channel = db.query(NotificationChannel).filter(NotificationChannel.id == channel_id).first()
        if not channel:
            raise HTTPException(status_code=404, detail=i18n.t("This destination no longer exists. Reload the destination list."))
        db.delete(channel)
        db.commit()
        return {"status": "success"}
    except HTTPException:
        raise
    except Exception as e:
        db.rollback()
        logger.error(f"Error deleting notification channel: {e}")
        raise internal_error(e)


@router.post("/channels/{channel_id}/test", responses=documented(m.NotificationTest, description="Sent; success says whether the service accepted it", errors={404: None, 422: Invalid, 500: None}))
async def test_saved_channel(channel_id: int):
    """Send a test notification to a saved channel."""
    from ..database import get_db_context

    def _load():
        with get_db_context() as db:
            c = db.query(NotificationChannel).filter(NotificationChannel.id == channel_id).first()
            if not c:
                return None
            return {"id": c.id, "type": c.channel_type, "config": c.config or {}, "name": c.name}

    channel = await asyncio.to_thread(_load)
    if not channel:
        raise HTTPException(status_code=404, detail=i18n.t("This destination no longer exists. Reload the destination list."))

    ok, error = await asyncio.to_thread(nc.send_to_config, channel["type"], channel["config"], *await asyncio.to_thread(_test_message))
    await asyncio.to_thread(nc._record_result, channel["id"], ok, error)
    return {
        "success": ok,
        "logs": [
            i18n.t("Destination: {0} ({1})", channel['name'], channel['type']),
            i18n.t("Sending test notification..."),
            i18n.t("The service accepted the test notification") if ok else i18n.t("Failed: {0}", stored_texts.render(error)),
        ],
    }


@router.post("/test", responses=documented(m.NotificationTest, description="Tried; success says whether the service accepted it", errors={422: Invalid}))
async def test_unsaved_channel(request: ChannelTestRequest):
    """Test a channel configuration before saving it."""
    if request.channel_type not in nc.CHANNEL_TYPES:
        raise HTTPException(status_code=422, detail=i18n.t("Unknown destination service: {0}. Select a service from the list.", request.channel_type))
    ok, error = await asyncio.to_thread(nc.send_to_config, request.channel_type, request.config, *await asyncio.to_thread(_test_message))
    return {
        "success": ok,
        "logs": [
            i18n.t("Service: {0}", request.channel_type),
            i18n.t("Sending test notification..."),
            i18n.t("The service accepted the test notification") if ok else i18n.t("Failed: {0}", stored_texts.render(error)),
        ],
    }
