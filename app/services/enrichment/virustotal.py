"""VirusTotal Domain Report API (ücretsiz kota)."""

from __future__ import annotations

import logging
from typing import Any

from app.config import get_settings
from app.net import http

logger = logging.getLogger(__name__)

VT_DOMAIN_URL = "https://www.virustotal.com/api/v3/domains/{domain}"
DEFAULT_TIMEOUT = 30


def lookup_domain(domain: str) -> dict[str, Any]:
    """Domain reputasyonu. API key yoksa skipped döner."""
    settings = get_settings()
    if not settings.virustotal_api_key:
        return {"skipped": True, "reason": "VIRUSTOTAL_API_KEY tanımlı değil"}

    try:
        resp = http.get(
            VT_DOMAIN_URL.format(domain=domain),
            headers={"x-apikey": settings.virustotal_api_key},
            timeout=DEFAULT_TIMEOUT,
        )
        if resp.status_code == 404:
            return {
                "malicious": 0,
                "suspicious": 0,
                "harmless": 0,
                "undetected": 0,
                "raw": {"status": 404},
            }
        if resp.status_code == 429:
            logger.warning("VirusTotal kota aşıldı")
            return {"error": "rate_limited", "raw": None}
        resp.raise_for_status()
        data = resp.json()
        stats = (
            data.get("data", {})
            .get("attributes", {})
            .get("last_analysis_stats", {})
        )
        return {
            "malicious": int(stats.get("malicious") or 0),
            "suspicious": int(stats.get("suspicious") or 0),
            "harmless": int(stats.get("harmless") or 0),
            "undetected": int(stats.get("undetected") or 0),
            "raw": data,
        }
    except Exception as exc:  # noqa: BLE001
        logger.error("VirusTotal hata domain=%s: %s", domain, exc)
        return {"error": str(exc), "raw": None}
