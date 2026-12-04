"""urlscan.io client — SEARCH and existing-result retrieval only.

Scan submissions are disabled. This module must never POST /api/v1/scan/
and must never cause URLScan to crawl a discovered candidate.
"""

from __future__ import annotations

import json
import logging
import time
from pathlib import Path
from typing import Any

from app.config import DATA_DIR, get_settings
from app.net import RequestException, http

logger = logging.getLogger(__name__)

URLSCAN_API = "https://urlscan.io/api/v1"
SCAN_SUBMIT_PATH = "/api/v1/scan/"
DEFAULT_TIMEOUT = 60
POLL_INTERVAL = 5
POLL_MAX_WAIT = 120
SCREENSHOTS_DIR = DATA_DIR / "screenshots"
SUBMIT_DISABLED_REASON = "passive_only: URLScan scan submission disabled"


def submit_url(url: str) -> dict[str, Any]:
    """Disabled. Never POSTs to URLScan scan API."""
    logger.warning("urlscan submit_url blocked (passive-only) url=%s", url)
    return {
        "skipped": True,
        "error": SUBMIT_DISABLED_REASON,
        "url": url,
    }


def scan_domain(domain: str) -> dict[str, Any]:
    """Disabled. Never submits a candidate URL for crawling."""
    logger.warning("urlscan scan_domain blocked (passive-only) domain=%s", domain)
    return {
        "skipped": True,
        "error": SUBMIT_DISABLED_REASON,
        "domain": domain,
    }


def wait_for_result(uuid: str, max_wait: int = POLL_MAX_WAIT) -> dict[str, Any]:
    """Poll an already-submitted scan. Not used for new candidates.

    Kept so historically stored UUIDs can still be read. Does not POST /scan/.
    """
    settings = get_settings()
    deadline = time.time() + min(max_wait, 15)
    while time.time() < deadline:
        fetched = fetch_existing_result(uuid)
        if fetched.get("data"):
            return fetched
        if fetched.get("error") and fetched["error"] != "not_found":
            return fetched
        time.sleep(POLL_INTERVAL)
    return {"error": "timeout"}


def fetch_existing_result(uuid: str) -> dict[str, Any]:
    """One-shot GET of an existing public/private result. Never submits a scan."""
    settings = get_settings()
    if not uuid:
        return {"error": "no_uuid"}
    try:
        resp = http.get(
            f"{URLSCAN_API}/result/{uuid}/",
            headers={"API-Key": settings.urlscan_api_key},
            timeout=DEFAULT_TIMEOUT,
        )
        if resp.status_code == 404:
            return {"error": "not_found"}
        if resp.status_code == 429:
            return {"error": "rate_limited"}
        resp.raise_for_status()
        return {"data": resp.json()}
    except RequestException as exc:
        logger.debug("urlscan existing result: %s", exc)
        return {"error": str(exc)}



def extract_page_signals(result: dict[str, Any]) -> dict[str, Any]:
    """urlscan sonuç JSON'undan dashboard/Gemini için sinyaller çıkarır."""
    page = result.get("page") or {}
    task = result.get("task") or {}
    lists = result.get("lists") or {}
    data = result.get("data") or {}

    requests_list = data.get("requests") or []
    redirect_chain: list[str] = []
    for req in requests_list[:20]:
        req_info = req.get("request") or {}
        doc_url = req_info.get("documentURL") or req_info.get("url")
        if doc_url and doc_url not in redirect_chain:
            redirect_chain.append(doc_url)

    page_text_parts: list[str] = []
    title = page.get("title") or ""
    if title:
        page_text_parts.append(title)

    dom = data.get("dom") or {}
    if isinstance(dom, dict) and dom.get("text"):
        page_text_parts.append(str(dom["text"])[:8000])
    elif isinstance(dom, str):
        page_text_parts.append(dom[:8000])

    for link in (lists.get("urls") or [])[:30]:
        if isinstance(link, str):
            page_text_parts.append(link)

    task_uuid = task.get("uuid")
    screenshot = f"https://urlscan.io/screenshots/{task_uuid}.png" if task_uuid else None

    return {
        "http_status": page.get("status"),
        "final_url": page.get("url") or task.get("url"),
        "page_title": title,
        "redirect_chain": redirect_chain,
        "page_text": "\n".join(page_text_parts)[:12000],
        "screenshot_url": screenshot,
        "country": page.get("country"),
        "ip": page.get("ip"),
        "server": page.get("server"),
    }


def download_screenshot_bytes(screenshot_url: str) -> bytes | None:
    """Ekran görüntüsünü indir (yalnızca urlscan CDN — aday siteye değil)."""
    if not screenshot_url or not _is_urlscan_asset_url(screenshot_url):
        logger.warning("Screenshot URL reddedildi (urlscan CDN değil): %s", screenshot_url)
        return None
    settings = get_settings()
    try:
        headers = {}
        if settings.urlscan_api_key:
            headers["API-Key"] = settings.urlscan_api_key
        resp = http.get(screenshot_url, headers=headers, timeout=DEFAULT_TIMEOUT)
        resp.raise_for_status()
        if not resp.content or len(resp.content) < 100:
            return None
        return resp.content
    except Exception as exc:  # noqa: BLE001
        logger.warning("Screenshot indirme hatası: %s", exc)
        return None


def persist_screenshot(uuid: str | None, screenshot_url: str | None) -> str | None:
    """Screenshot'ı data/screenshots altına kaydet; göreli yolu döndür."""
    if not uuid and not screenshot_url:
        return None
    SCREENSHOTS_DIR.mkdir(parents=True, exist_ok=True)
    name = f"{uuid or 'unknown'}.png"
    dest = SCREENSHOTS_DIR / name
    if dest.exists() and dest.stat().st_size > 100:
        return f"screenshots/{name}"

    url = screenshot_url or (f"https://urlscan.io/screenshots/{uuid}.png" if uuid else None)
    if not url:
        return None
    # Private taramalarda CDN biraz gecikebilir
    for attempt in range(1, 4):
        data = download_screenshot_bytes(url)
        if data:
            dest.write_bytes(data)
            logger.info("Screenshot kaydedildi: %s (%d byte)", dest, len(data))
            return f"screenshots/{name}"
        time.sleep(2 * attempt)
    return None


def resolve_local_path(relative: str | None) -> Path | None:
    if not relative:
        return None
    path = DATA_DIR / relative
    if path.is_file() and path.stat().st_size > 0:
        return path
    return None


def dumps(obj: Any) -> str | None:
    if obj is None:
        return None
    return json.dumps(obj, ensure_ascii=False, default=str)


def _is_urlscan_asset_url(url: str) -> bool:
    try:
        from urllib.parse import urlparse

        host = (urlparse(url).hostname or "").lower()
        return host == "urlscan.io" or host.endswith(".urlscan.io")
    except Exception:  # noqa: BLE001
        return False


def apply_passive_search_evidence(candidate, records: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """Build a UrlscanResult payload from search evidence already stored on the candidate.

    Never submits a scan. GET /result/{uuid}/ only if a uuid came from search.
    """
    from app.services.source_evidence import candidate_source_records

    recs = records if records is not None else candidate_source_records(candidate)
    uuid = None
    title = None
    page_status = None
    for rec in recs:
        if rec.get("source") != "urlscan_search":
            continue
        ev = rec.get("evidence") if isinstance(rec.get("evidence"), dict) else {}
        uuid = ev.get("uuid") or uuid
        title = ev.get("page_title") or title
        page_status = ev.get("page_status") or page_status

    if not uuid:
        return {"status": "not_checked"}

    payload: dict[str, Any] = {
        "uuid": uuid,
        "result_url": f"https://urlscan.io/result/{uuid}/",
        "screenshot_url": f"https://urlscan.io/screenshots/{uuid}.png",
        "page_title": title,
        "http_status": page_status if isinstance(page_status, int) else None,
        "status": "completed",
        "source": "urlscan_search",
    }
    fetched = fetch_existing_result(uuid)
    if fetched.get("data"):
        signals = extract_page_signals(fetched["data"])
        payload.update({k: v for k, v in signals.items() if v is not None})
        payload["raw"] = fetched["data"]
        payload["status"] = "completed"
    return payload
