"""crt.sh Certificate Transparency log sorgusu (ücretsiz JSON API)."""

from __future__ import annotations

import logging
import time
from typing import Any

from app.net import RequestException, Timeout, http

logger = logging.getLogger(__name__)

CRT_SH_URL = "https://crt.sh/"
DEFAULT_TIMEOUT = 35
MIN_KEYWORD_LEN = 4
MAX_DOMAINS_PER_KEYWORD = 400
MAX_RAW_ENTRIES = 2000
CRT_RETRIES = 2
CRT_RETRY_BASE_SEC = 2.0
CRT_KEYWORD_GAP_SEC = 4.0  # rate-limit dostu boşluk
USER_AGENT = "PhishFind/0.1 (+local phishing detection; crt.sh client)"


def query_crtsh(keyword: str, timeout: int = DEFAULT_TIMEOUT) -> tuple[list[dict[str, Any]], str | None]:
    """Keyword içeren sertifikalanmış domain'leri döndürür.

    Dönüş: (entries, error_message|None)
    """
    keyword = keyword.strip()
    if not keyword:
        return [], None
    if len(keyword) < MIN_KEYWORD_LEN:
        logger.warning(
            "crt.sh atlandı: keyword çok kısa (%s, min=%d).",
            keyword,
            MIN_KEYWORD_LEN,
        )
        return [], f"short_keyword:{keyword}"

    # Odaklı sorgular: genel wildcard + etiket sınırı (daha az gürültü)
    query_patterns = [f"%{keyword}%", f"%.{keyword}.%"]
    headers = {
        "User-Agent": USER_AGENT,
        "Accept": "application/json,text/plain,*/*",
    }
    merged: list[dict[str, Any]] = []
    seen_ids: set[Any] = set()
    last_error: str | None = None

    for pattern in query_patterns:
        params = {"q": pattern, "output": "json"}
        batch, err = _fetch_crtsh(params, headers, timeout, keyword)
        if err:
            last_error = err
        for entry in batch:
            eid = entry.get("id")
            key = eid if eid is not None else id(entry)
            if key in seen_ids:
                continue
            seen_ids.add(key)
            merged.append(entry)
        time.sleep(1.0)  # pattern arası kısa bekleme

    if merged:
        return merged[:MAX_RAW_ENTRIES], None
    return [], last_error


def _fetch_crtsh(
    params: dict[str, str],
    headers: dict[str, str],
    timeout: int,
    keyword: str,
) -> tuple[list[dict[str, Any]], str | None]:
    last_error: str | None = None

    for attempt in range(1, CRT_RETRIES + 1):
        try:
            resp = http.get(
                CRT_SH_URL,
                params=params,
                headers=headers,
                timeout=timeout,
            )
            if resp.status_code == 429:
                wait = CRT_RETRY_BASE_SEC * (2 ** attempt)
                last_error = "429 rate_limited"
                logger.warning(
                    "crt.sh 429 (deneme %d/%d), %.0fs bekleniyor… keyword=%s",
                    attempt,
                    CRT_RETRIES,
                    wait,
                    keyword,
                )
                if attempt < CRT_RETRIES:
                    time.sleep(wait)
                    continue
                break
            if resp.status_code in (502, 503, 504):
                wait = CRT_RETRY_BASE_SEC * attempt
                last_error = f"{resp.status_code}"
                logger.warning(
                    "crt.sh %s (deneme %d/%d), %.0fs bekleniyor… keyword=%s",
                    resp.status_code,
                    attempt,
                    CRT_RETRIES,
                    wait,
                    keyword,
                )
                if attempt < CRT_RETRIES:
                    time.sleep(wait)
                    continue
                break
            resp.raise_for_status()
            # Bazen HTML hata sayfası döner
            ctype = (resp.headers.get("content-type") or "").lower()
            if "json" not in ctype and not resp.text.strip().startswith("["):
                last_error = "non_json_response"
                logger.warning("crt.sh JSON değil: keyword=%s ctype=%s", keyword, ctype)
                return [], last_error
            data = resp.json()
            if not isinstance(data, list):
                return [], "unexpected_type"
            return data[:MAX_RAW_ENTRIES], None
        except Timeout:
            last_error = "timeout"
            logger.error("crt.sh zaman aşımı: keyword=%s deneme=%d", keyword, attempt)
            if attempt < CRT_RETRIES:
                time.sleep(CRT_RETRY_BASE_SEC * attempt)
                continue
        except RequestException as exc:
            last_error = str(exc)
            logger.warning(
                "crt.sh hata (deneme %d/%d) keyword=%s: %s",
                attempt,
                CRT_RETRIES,
                keyword,
                exc,
            )
            if attempt < CRT_RETRIES:
                time.sleep(CRT_RETRY_BASE_SEC * attempt)
                continue
        except ValueError as exc:
            last_error = f"json_parse:{exc}"
            logger.error("crt.sh JSON parse hatası: keyword=%s err=%s", keyword, exc)
            return [], last_error

    return [], last_error


def extract_domains_from_crt(entries: list[dict[str, Any]], keyword: str) -> list[dict[str, str]]:
    """crt.sh kayıtlarından benzersiz domain listesi üretir."""
    keyword_lower = keyword.lower()
    seen: set[str] = set()
    results: list[dict[str, str]] = []

    for entry in entries:
        if len(results) >= MAX_DOMAINS_PER_KEYWORD:
            break
        name_value = entry.get("name_value") or ""
        entry_id = entry.get("id")
        for raw in name_value.splitlines():
            if len(results) >= MAX_DOMAINS_PER_KEYWORD:
                break
            domain = _normalize_domain(raw)
            if not domain:
                continue
            if domain.startswith("*."):
                domain = domain[2:]
            if not domain or domain in seen:
                continue
            if keyword_lower not in domain.lower():
                continue
            seen.add(domain)
            detail = f"crtsh:{entry_id}" if entry_id is not None else f"crtsh:kw:{keyword}"
            related = []
            for other in name_value.splitlines():
                od = _normalize_domain(other)
                if od.startswith("*."):
                    od = od[2:]
                if od and od != domain:
                    related.append(od)
            evidence = {
                "crtsh_id": entry_id,
                "issuer": entry.get("issuer_name"),
                "not_before": entry.get("not_before"),
                "not_after": entry.get("not_after"),
                "common_name": entry.get("common_name"),
                "related_sans": related[:20],
            }
            results.append(
                {
                    "domain": domain,
                    "source_detail": detail,
                    "evidence": {k: v for k, v in evidence.items() if v not in (None, "", [])},
                }
            )

    return results


def discover_from_ct_logs(keywords: list[str]) -> tuple[list[dict[str, str]], dict[str, Any]]:
    """CT taraması + meta (hatalar / sayılar)."""
    combined: dict[str, dict[str, str]] = {}
    errors: list[str] = []
    per_kw: dict[str, int] = {}

    for i, kw in enumerate(keywords):
        if i > 0:
            time.sleep(CRT_KEYWORD_GAP_SEC)
        entries, err = query_crtsh(kw)
        if err and not entries:
            errors.append(f"{kw}:{err}")
        items = extract_domains_from_crt(entries, kw)
        per_kw[kw] = len(items)
        for item in items:
            domain = item["domain"]
            if domain not in combined:
                combined[domain] = {
                    "domain": domain,
                    "source": "ct_log",
                    "source_detail": item["source_detail"],
                    "evidence": item.get("evidence") or {},
                }

    meta = {
        "count": len(combined),
        "per_keyword": per_kw,
        "errors": errors,
        "ok": len(errors) == 0 or len(combined) > 0,
    }
    return list(combined.values()), meta


def _normalize_domain(raw: str) -> str:
    d = raw.strip().lower().rstrip(".")
    if not d or "@" in d or "/" in d or " " in d:
        return ""
    if d.startswith("*."):
        return d
    return d
