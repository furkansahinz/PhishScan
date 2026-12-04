"""urlscan.io search API — keyword içeren daha önce taranmış domain'ler.

Private submission değil; public search indeksi (ücretsiz kota, API key ile).
Aday siteye doğrudan istek yok.
"""

from __future__ import annotations

import logging
import re
import time
from typing import Any
from urllib.parse import urlparse

from app.config import get_settings
from app.net import http

logger = logging.getLogger(__name__)

URLSCAN_SEARCH = "https://urlscan.io/api/v1/search/"
DEFAULT_TIMEOUT = 40
MAX_PER_QUERY = 50
MAX_TOTAL = 200
MIN_NEEDLE = 4


def discover_from_urlscan_search(
    keywords: list[str],
    target_domain: str | None = None,
) -> tuple[list[dict[str, str]], dict[str, Any]]:
    settings = get_settings()
    if not settings.urlscan_api_key:
        return [], {"count": 0, "errors": ["URLSCAN_API_KEY yok"], "queries": [], "needles": []}

    needles = _needles(keywords, target_domain)
    if not needles:
        return [], {"count": 0, "errors": ["no_needles"], "queries": [], "needles": []}

    headers = {"API-Key": settings.urlscan_api_key, "User-Agent": "PhishFind/0.1"}
    combined: dict[str, dict[str, str]] = {}
    errors: list[str] = []
    queries_run: list[str] = []
    exclude = set()
    if target_domain:
        td = target_domain.lower().rstrip(".")
        exclude.add(td)
        exclude.add(f"www.{td}")

    for needle in needles:
        for q in (f"domain:{needle}*", f"page.domain:{needle}*"):
            queries_run.append(q)
            try:
                resp = http.get(
                    URLSCAN_SEARCH,
                    headers=headers,
                    params={"q": q, "size": MAX_PER_QUERY},
                    timeout=DEFAULT_TIMEOUT,
                )
                if resp.status_code == 429:
                    errors.append(f"429:{q}")
                    time.sleep(5)
                    continue
                resp.raise_for_status()
                data = resp.json()
                for result in data.get("results") or []:
                    page = result.get("page") or {}
                    task = result.get("task") or {}
                    host = (page.get("domain") or "").lower().rstrip(".")
                    if not host:
                        host = _host(task.get("url") or page.get("url") or "")
                    if not host or host in combined:
                        continue
                    if _is_legit_target_host(host, target_domain):
                        continue
                    if not _needle_in_host(needle, host):
                        continue
                    combined[host] = {
                        "domain": host,
                        "source": "urlscan_search",
                        "source_detail": f"q:{q}",
                        "url": page.get("url") or task.get("url"),
                        "match_locus": "host",
                        "evidence": _urlscan_evidence(result, q),
                    }
                    if len(combined) >= MAX_TOTAL:
                        break
            except Exception as exc:  # noqa: BLE001
                errors.append(f"{q}:{exc}")
                logger.warning("urlscan search hata q=%s: %s", q, exc)
            time.sleep(1.2)
            if len(combined) >= MAX_TOTAL:
                break
        if len(combined) >= MAX_TOTAL:
            break

    meta = {
        "count": len(combined),
        "errors": errors,
        "queries": queries_run,
        "needles": needles,
    }
    logger.info("urlscan search: hosts=%d errors=%d", len(combined), len(errors))
    return list(combined.values()), meta


def _is_legit_target_host(host: str, target_domain: str | None) -> bool:
    """Hedef domain ve tüm alt alanlarını ele (portal.example.com vb.)."""
    if not target_domain:
        return False
    td = target_domain.lower().rstrip(".")
    host = host.lower().rstrip(".")
    return host == td or host.endswith("." + td)


def _needles(keywords: list[str], target_domain: str | None) -> list[str]:
    out: list[str] = []
    for k in keywords:
        k = re.sub(r"\s+", "", (k or "").strip().lower())
        if len(k) >= MIN_NEEDLE:
            out.append(k)
    if target_domain:
        label = target_domain.split(".")[0].lower()
        if len(label) >= MIN_NEEDLE:
            out.append(label)
    return list(dict.fromkeys(out))


def _needle_in_host(needle: str, host: str) -> bool:
    host = host.lower()
    if needle in host:
        return True
    return any(needle in lab for lab in re.split(r"[.\-_]", host) if lab)


def _host(url: str) -> str:
    try:
        if "://" not in url:
            url = "http://" + url
        return (urlparse(url).hostname or "").lower().rstrip(".")
    except Exception:  # noqa: BLE001
        return ""


def _urlscan_evidence(result: dict[str, Any], query: str) -> dict[str, Any]:
    page = result.get("page") or {}
    task = result.get("task") or {}
    verdicts = result.get("verdicts") or {}
    overall = verdicts.get("overall") or {}
    ev: dict[str, Any] = {
        "query": query,
        "page_title": page.get("title") or None,
        "page_status": page.get("status"),
        "uuid": task.get("uuid") or result.get("_id"),
        "verdict_malicious": overall.get("malicious"),
        "verdict_score": overall.get("score"),
    }
    return {k: v for k, v in ev.items() if v not in (None, "")}
