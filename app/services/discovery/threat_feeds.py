"""Ücretsiz tehdit feed'leri: OpenPhish + URLhaus.

Aday siteye doğrudan istek yok — yalnızca feed sağlayıcılarından URL listesi çekilir,
keyword/marka eşleşen host'lar aday olarak döner.
"""

from __future__ import annotations

import csv
import io
import logging
import re
from typing import Any
from urllib.parse import urlparse

from app.net import http

logger = logging.getLogger(__name__)

OPENPHISH_FEED = "https://openphish.com/feed.txt"
URLHAUS_CSV_RECENT = "https://urlhaus.abuse.ch/downloads/csv_recent/"
USER_AGENT = "PhishFind/0.1 (+local phishing detection)"
DEFAULT_TIMEOUT = 45
MAX_HITS = 300
# "ex" → booking/phishing false-positive; marka keyword'leri en az 4 karakter
MIN_NEEDLE_LEN = 4


def discover_from_threat_feeds(
    keywords: list[str],
    brand_texts: list[str] | None = None,
    target_domain: str | None = None,
) -> tuple[list[dict[str, str]], dict[str, Any]]:
    """OpenPhish + URLhaus'tan keyword eşleşen domain'leri toplar."""
    needles = _build_needles(keywords, brand_texts, target_domain)
    if not needles:
        return [], {"openphish": 0, "urlhaus": 0, "errors": ["no_needles"], "needles": []}

    combined: dict[str, dict[str, str]] = {}
    meta: dict[str, Any] = {
        "openphish": 0,
        "urlhaus": 0,
        "errors": [],
        "needles": needles,
    }

    op_hits, op_err = _from_openphish(needles)
    if op_err:
        meta["errors"].append(f"openphish:{op_err}")
    for item in op_hits:
        if item["domain"] not in combined:
            combined[item["domain"]] = item
            meta["openphish"] += 1

    uh_hits, uh_err = _from_urlhaus(needles)
    if uh_err:
        meta["errors"].append(f"urlhaus:{uh_err}")
    for item in uh_hits:
        if item["domain"] not in combined:
            combined[item["domain"]] = item
            meta["urlhaus"] += 1
        else:
            extra = combined[item["domain"]].setdefault("additional_sources", [])
            extra.append(
                {
                    "source": item["source"],
                    "source_detail": item.get("source_detail"),
                    "url": item.get("url"),
                    "match_locus": item.get("match_locus"),
                }
            )
            meta["urlhaus"] += 1

    meta["count"] = len(combined)
    return list(combined.values())[:MAX_HITS], meta


def _build_needles(
    keywords: list[str],
    brand_texts: list[str] | None,
    target_domain: str | None,
) -> list[str]:
    needles: list[str] = []
    for k in keywords:
        k = re.sub(r"\s+", "", (k or "").strip().lower())
        if len(k) >= MIN_NEEDLE_LEN:
            needles.append(k)
    for b in brand_texts or []:
        b = re.sub(r"\s+", "", (b or "").strip().lower())
        if len(b) >= MIN_NEEDLE_LEN:
            needles.append(b)
    if target_domain:
        label = target_domain.split(".")[0].lower()
        if len(label) >= MIN_NEEDLE_LEN:
            needles.append(label)
    seen: set[str] = set()
    out: list[str] = []
    for n in needles:
        if n not in seen:
            seen.add(n)
            out.append(n)
    return out


def _host_matches(host: str, needles: list[str]) -> str | None:
    """Host'ta marka eşleşmesi — kısa substring false-positive'lerini azaltır."""
    host = host.lower().rstrip(".")
    if not host:
        return None
    # etiketler: example-brand.example.com → example, brand, example, com
    labels = re.split(r"[.\-_+]", host)

    for n in needles:
        if len(n) < MIN_NEEDLE_LEN:
            continue
        # Tam etiket veya etiket içinde net geçiş (examplebrand, login-examplebrand, examplebrand-tr)
        for lab in labels:
            if not lab:
                continue
            if lab == n or lab.startswith(n) or lab.endswith(n) or n in lab:
                # "ex" in "booking" benzeri: needle kısa ve lab needle'dan uzunsa
                # yalnızca lab'ın makul marka parçası olmasına izin ver
                if len(n) <= 4 and len(lab) > len(n) + 2 and n not in (lab[: len(n)], lab[-len(n) :]):
                    # 4 char: sadece prefix/suffix/exact
                    if not (lab.startswith(n) or lab.endswith(n) or lab == n):
                        continue
                return n
        # FQDN genel substring (examplebrand.com.evil.com)
        if len(n) >= 5 and n in host:
            return n
    return None


def _host_from_url(url: str) -> str:
    try:
        if "://" not in url:
            url = "http://" + url
        host = urlparse(url).hostname or ""
        return host.lower().rstrip(".")
    except Exception:  # noqa: BLE001
        return ""


def _from_openphish(needles: list[str]) -> tuple[list[dict[str, str]], str | None]:
    try:
        resp = http.get(
            OPENPHISH_FEED,
            headers={"User-Agent": USER_AGENT},
            timeout=DEFAULT_TIMEOUT,
        )
        resp.raise_for_status()
        hits: list[dict[str, str]] = []
        seen: set[str] = set()
        for line in resp.text.splitlines():
            url = line.strip()
            if not url or url.startswith("#"):
                continue
            host = _host_from_url(url)
            locus = None
            matched = _host_matches(host, needles)
            if matched:
                locus = "host"
            path = urlparse(url if "://" in url else "http://" + url).path.lower()
            path_hit = None
            if not matched:
                for n in needles:
                    if len(n) >= 5 and n in path:
                        path_hit = n
                        break
                if path_hit:
                    matched = path_hit
                    locus = "path"
            elif any(len(n) >= 5 and n in path for n in needles):
                locus = "both"
            if not matched or not host or host in seen:
                continue
            seen.add(host)
            hits.append(
                {
                    "domain": host,
                    "source": "openphish",
                    "source_detail": f"kw:{matched}",
                    "url": url,
                    "match_locus": locus or "host",
                }
            )
            if len(hits) >= MAX_HITS:
                break
        logger.info("OpenPhish: matched_hosts=%d", len(hits))
        return hits, None
    except Exception as exc:  # noqa: BLE001
        logger.error("OpenPhish hata: %s", exc)
        return [], str(exc)


def _from_urlhaus(needles: list[str]) -> tuple[list[dict[str, str]], str | None]:
    """URLhaus recent CSV — yalnızca URL/host eşleşmesi (tag'lerdeki 'phishing' gürültüsü yok)."""
    try:
        resp = http.get(
            URLHAUS_CSV_RECENT,
            headers={"User-Agent": USER_AGENT},
            timeout=DEFAULT_TIMEOUT,
        )
        resp.raise_for_status()
        text = resp.text
        lines = [ln for ln in text.splitlines() if ln and not ln.startswith("#")]
        if not lines:
            return [], "empty_feed"

        reader = csv.reader(io.StringIO("\n".join(lines)))
        hits: list[dict[str, str]] = []
        seen: set[str] = set()

        for row in reader:
            if not row:
                continue
            url = None
            for cell in row:
                if isinstance(cell, str) and (
                    cell.startswith("http://") or cell.startswith("https://")
                ):
                    url = cell
                    break
            if not url:
                continue
            host = _host_from_url(url)
            if not host or host in seen:
                continue
            if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host):
                continue
            path = urlparse(url).path.lower()
            matched = _host_matches(host, needles)
            locus = "host" if matched else None
            if not matched:
                for n in needles:
                    if len(n) >= 5 and n in path:
                        matched = n
                        locus = "path"
                        break
            elif any(len(n) >= 5 and n in path for n in needles):
                locus = "both"
            if not matched:
                continue
            seen.add(host)
            hits.append(
                {
                    "domain": host,
                    "source": "urlhaus",
                    "source_detail": f"kw:{matched}",
                    "url": url,
                    "match_locus": locus or "host",
                }
            )
            if len(hits) >= MAX_HITS:
                break

        logger.info("URLhaus: matched_hosts=%d", len(hits))
        return hits, None
    except Exception as exc:  # noqa: BLE001
        logger.error("URLhaus hata: %s", exc)
        return [], str(exc)
