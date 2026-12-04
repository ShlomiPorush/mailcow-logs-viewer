from fastapi import APIRouter, HTTPException
from fastapi.responses import PlainTextResponse
import httpx
import logging

from .. import i18n
from ..api_models import documented

logger = logging.getLogger(__name__)

router = APIRouter()

GITHUB_DOCS_BASE_URL = "https://raw.githubusercontent.com/ShlomiPorush/mailcow-logs-viewer/main/documentation/HelpDocs"

ALLOWED_DOCS = {
    "Domains": "Domains.md",
    "DMARC": "DMARC.md",
    "Mailbox_Stats": "Mailbox_Stats.md",
    "IP_Blacklist_Monitor": "IP_Blacklist_Monitor.md",
    "Quarantine": "Quarantine.md",
    "Abuse_Protection": "Abuse_Protection.md",
    "Rate_Limits": "Rate_Limits.md",
    "Devices": "Devices.md",
    "Dashboard": "Dashboard.md",
    "Messages": "Messages.md",
    "Security": "Security.md",
    "Outbound": "Outbound.md",
    "Rspamd": "Rspamd.md",
    "Status": "Status.md",
    "Logs": "Logs.md",
    "Settings": "Settings.md",
    "About": "About.md",
}

@router.get("/docs/{doc_name}", response_class=PlainTextResponse,
            responses=documented(None, description="The help page, in Markdown", errors={404: None, 503: None}))
async def get_documentation(doc_name: str):
    if doc_name not in ALLOWED_DOCS:
        raise HTTPException(status_code=404, detail=i18n.t("Documentation not found"))
    
    filename = ALLOWED_DOCS[doc_name]
    url = f"{GITHUB_DOCS_BASE_URL}/{filename}"
    
    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            response = await client.get(url)
            response.raise_for_status()
            return response.text
    except httpx.HTTPStatusError as e:
        logger.error(f"Failed to fetch documentation {doc_name}: HTTP {e.response.status_code}")
        raise HTTPException(status_code=404, detail=i18n.t("Documentation not found"))
    except httpx.RequestError as e:
        logger.error(f"Failed to fetch documentation {doc_name}: {e}")
        raise HTTPException(status_code=503, detail=i18n.t("Failed to fetch documentation"))