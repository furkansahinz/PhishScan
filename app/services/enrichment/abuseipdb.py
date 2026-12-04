"""AbuseIPDB IP reputasyonu (ücretsiz kota)."""

from __future__ import annotations

import logging
from typing import Any

from app.config import get_settings
from app.net import http

logger = logging.getLogger(__name__)

ABUSE_URL = "https://api.abuseipdb.com/api/v2/check"
DEFAULT_TIMEOUT = 30


def lookup_ip(ip_address: str, max_age_days: int = 90) -> dict[str, Any]:
    """IP abuse skoru. API key yoksa skipped döner."""
    settings = get_settings()
    if not settings.abuseipdb_api_key:
        return {"skipped": True, "reason": "ABUSEIPDB_API_KEY tanımlı değil"}

    if not ip_address:
        return {"skipped": True, "reason": "IP yok"}

    try:
        resp = http.get(
            ABUSE_URL,
            headers={
                "Key": settings.abuseipdb_api_key,
                "Accept": "application/json",
            },
            params={"ipAddress": ip_address, "maxAgeInDays": max_age_days},
            timeout=DEFAULT_TIMEOUT,
        )
        if resp.status_code == 429:
            logger.warning("AbuseIPDB kota aşıldı")
            return {"error": "rate_limited", "raw": None}
        resp.raise_for_status()
        data = resp.json()
        info = data.get("data") or {}
        return {
            "abuse_score": int(info.get("abuseConfidenceScore") or 0),
            "total_reports": int(info.get("totalReports") or 0),
            "country_code": info.get("countryCode"),
            "raw": data,
        }
    except Exception as exc:  # noqa: BLE001
        logger.error("AbuseIPDB hata ip=%s: %s", ip_address, exc)
        return {"error": str(exc), "raw": None}
