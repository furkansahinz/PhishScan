"""WHOIS / RDAP ile domain kayıt tarihi.

Önce RDAP (HTTP, ücretsiz), başarısız olursa python-whois.
Registrant bilgisi genelde redakte — asıl ihtiyaç: creation date.
"""

from __future__ import annotations

import json
import logging
from datetime import datetime
from typing import Any

from app.net import http

logger = logging.getLogger(__name__)

RDAP_BOOTSTRAP = "https://rdap.org/domain/{domain}"
DEFAULT_TIMEOUT = 20


def lookup_registration(domain: str) -> dict[str, Any]:
    """Kayıt bilgisini döndürür: {created_at, raw, source, error?}."""
    rdap = _lookup_rdap(domain)
    if rdap.get("created_at") or not rdap.get("error"):
        if rdap.get("created_at") or rdap.get("raw"):
            return rdap

    whois = _lookup_whois(domain)
    return whois


def _lookup_rdap(domain: str) -> dict[str, Any]:
    try:
        resp = http.get(
            RDAP_BOOTSTRAP.format(domain=domain),
            timeout=DEFAULT_TIMEOUT,
            headers={"Accept": "application/rdap+json, application/json"},
            allow_redirects=True,
        )
        if resp.status_code == 404:
            return {"created_at": None, "raw": None, "source": "rdap", "error": "not_found"}
        resp.raise_for_status()
        data = resp.json()
        created = _parse_rdap_events(data)
        return {
            "created_at": created,
            "raw": data,
            "source": "rdap",
        }
    except Exception as exc:  # noqa: BLE001
        logger.debug("RDAP hata domain=%s: %s", domain, exc)
        return {"created_at": None, "raw": None, "source": "rdap", "error": str(exc)}


def _parse_rdap_events(data: dict[str, Any]) -> datetime | None:
    events = data.get("events") or []
    for event in events:
        if event.get("eventAction") in ("registration", "registered"):
            return _parse_datetime(event.get("eventDate"))
    # Fallback: ilk registration benzeri
    for event in events:
        action = (event.get("eventAction") or "").lower()
        if "regist" in action:
            return _parse_datetime(event.get("eventDate"))
    return None


def _lookup_whois(domain: str) -> dict[str, Any]:
    try:
        import whois

        w = whois.whois(domain)
        created = w.creation_date
        if isinstance(created, list):
            created = created[0] if created else None
        if isinstance(created, datetime):
            pass
        elif created:
            created = _parse_datetime(str(created))
        else:
            created = None

        raw = {}
        try:
            raw = {k: _json_safe(v) for k, v in dict(w).items()}
        except Exception:  # noqa: BLE001
            raw = {"repr": str(w)}

        return {
            "created_at": created,
            "raw": raw,
            "source": "whois",
        }
    except Exception as exc:  # noqa: BLE001
        logger.debug("WHOIS hata domain=%s: %s", domain, exc)
        return {"created_at": None, "raw": None, "source": "whois", "error": str(exc)}


def _parse_datetime(value: str | None) -> datetime | None:
    if not value:
        return None
    text = value.strip()
    try:
        return datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        pass
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d"):
        try:
            return datetime.strptime(text[:19] if fmt.startswith("%Y-%m-%d %H") else text[:10], fmt)
        except ValueError:
            continue
    logger.debug("Tarih parse edilemedi: %s", value)
    return None


def _json_safe(value: Any) -> Any:
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, list):
        return [_json_safe(v) for v in value]
    if isinstance(value, dict):
        return {k: _json_safe(v) for k, v in value.items()}
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return str(value)


def dumps_raw(raw: Any) -> str | None:
    if raw is None:
        return None
    try:
        return json.dumps(raw, ensure_ascii=False, default=str)
    except (TypeError, ValueError):
        return json.dumps({"error": "serialize_failed"}, ensure_ascii=False)
