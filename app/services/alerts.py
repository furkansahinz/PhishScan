"""Kritik / yüksek risk uyarıları — webhook (Slack/Teams/Discord uyumlu)."""

from __future__ import annotations

import logging
from typing import Any

from app.config import get_settings
from app.net import http
from app.models import Candidate, RiskScore

logger = logging.getLogger(__name__)

_LEVEL_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def should_alert(risk_level: str | None) -> bool:
    settings = get_settings()
    if not settings.alert_webhook_url:
        return False
    min_level = (settings.alert_min_level or "high").lower()
    return _LEVEL_RANK.get((risk_level or "").lower(), -1) >= _LEVEL_RANK.get(min_level, 3)


def notify_candidate(candidate: Candidate, risk: RiskScore) -> bool:
    """Webhook'a tek satırlık uyarı gönderir. Başarı True."""
    if not should_alert(risk.risk_level):
        return False

    settings = get_settings()
    band = candidate.relevance.band if candidate.relevance else "?"
    rel = candidate.relevance.total_score if candidate.relevance else "?"
    text = (
        f"[PhishFind] {risk.risk_level.upper()} {band} — `{candidate.domain}` "
        f"malice={risk.total_score} relevans={rel} kaynak={candidate.source} "
        f"dns={candidate.dns_status} ip={candidate.ip_address or '—'}"
    )
    payload: dict[str, Any] = {
        "text": text,
        "content": text,  # Discord
    }
    try:
        resp = http.post(
            settings.alert_webhook_url,
            json=payload,
            timeout=15,
        )
        if resp.status_code >= 400:
            logger.warning("Alert webhook HTTP %s: %s", resp.status_code, resp.text[:200])
            return False
        logger.info("Alert gönderildi: %s %s", risk.risk_level, candidate.domain)
        return True
    except Exception as exc:  # noqa: BLE001
        logger.warning("Alert gönderilemedi: %s", exc)
        return False
