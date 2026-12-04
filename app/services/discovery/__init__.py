"""Keşif motoru orkestrasyonu: CT + dnstwist + OpenPhish/URLhaus → filtre → DB."""

from __future__ import annotations

import json
import logging
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy.orm import Session

from app.models import Candidate, Target
from app.services.discovery.ct_logs import MIN_KEYWORD_LEN, discover_from_ct_logs
from app.services.discovery.filter import partition_discovered, persist_and_merge
from app.services.discovery.permutator import discover_from_dnstwist
from app.services.discovery.threat_feeds import discover_from_threat_feeds
from app.services.discovery.urlscan_search import discover_from_urlscan_search

logger = logging.getLogger(__name__)

ProgressFn = Callable[[str, str], None]  # (level, message)


@dataclass
class DiscoveryResult:
    candidates: list[Candidate]
    updated: list[Candidate] = field(default_factory=list)
    summary: dict[str, Any] = field(default_factory=dict)

    def summary_text(self) -> str:
        s = self.summary
        parts = [
            f"ct={s.get('ct', {}).get('count', 0)}",
            f"dnstwist={s.get('dnstwist', 0)}",
            f"openphish={s.get('feeds', {}).get('openphish', 0)}",
            f"urlhaus={s.get('feeds', {}).get('urlhaus', 0)}",
            f"urlscan={s.get('urlscan_search', {}).get('count', 0)}",
            f"yeni={len(self.candidates)}",
            f"güncellenen={len(self.updated)}",
        ]
        errors = []
        errors.extend(s.get("ct", {}).get("errors") or [])
        errors.extend(s.get("feeds", {}).get("errors") or [])
        errors.extend(s.get("urlscan_search", {}).get("errors") or [])
        if errors:
            parts.append(f"uyarı={len(errors)}")
        return "Keşif: " + ", ".join(parts)


def run_discovery(
    db: Session,
    target: Target,
    on_progress: ProgressFn | None = None,
) -> DiscoveryResult:
    """Tek hedef için tam keşif döngüsü.

    Hızlı kaynaklar önce (urlscan/feed/dnstwist), crt.sh en sonda.
    """

    def note(level: str, msg: str) -> None:
        logger.info("%s", msg)
        if on_progress:
            on_progress(level, msg)

    keywords = json.loads(target.keywords_json or "[]")
    brand_texts = json.loads(target.brand_texts_json or "[]")
    if not keywords:
        label = target.domain.split(".")[0]
        keywords = [label]

    short = [k for k in keywords if len(k.strip()) < MIN_KEYWORD_LEN]
    usable = [k.strip() for k in keywords if len(k.strip()) >= MIN_KEYWORD_LEN]
    if short:
        note("warn", f"Kısa keyword'ler CT'de atlanacak: {short}")
    if not usable:
        label = target.domain.split(".")[0]
        if len(label) >= MIN_KEYWORD_LEN:
            usable = [label]
            note("info", f"CT için domain etiketi: {label}")

    feed_keywords = [k.strip() for k in keywords if len(k.strip()) >= 4] or usable

    note("info", f"Keşif başladı — hedef={target.domain}")

    _t = time.time()
    note("info", "urlscan search başlıyor…")
    urlscan_hits, urlscan_meta = discover_from_urlscan_search(
        feed_keywords,
        target_domain=target.domain,
    )
    note(
        "info",
        f"urlscan search bitti: {urlscan_meta.get('count', 0)} host ({time.time()-_t:.1f}s)",
    )
    for err in urlscan_meta.get("errors") or []:
        note("warn", f"urlscan search: {err}")

    _t = time.time()
    note("info", "OpenPhish + URLhaus taranıyor…")
    feed_hits, feed_meta = discover_from_threat_feeds(
        feed_keywords,
        brand_texts=brand_texts,
        target_domain=target.domain,
    )
    note(
        "info",
        f"Feed bitti: openphish={feed_meta.get('openphish', 0)} "
        f"urlhaus={feed_meta.get('urlhaus', 0)} ({time.time()-_t:.1f}s)",
    )
    for err in feed_meta.get("errors") or []:
        note("warn", f"feed: {err}")

    _t = time.time()
    note("info", "dnstwist permütasyon + DNS kontrolü…")
    twist_hits = discover_from_dnstwist(target.domain)
    note("info", f"dnstwist bitti: {len(twist_hits)} kayıtlı ({time.time()-_t:.1f}s)")

    _t = time.time()
    note("info", f"crt.sh CT taraması başlıyor ({len(usable)} keyword)…")
    ct_hits, ct_meta = (
        discover_from_ct_logs(usable) if usable else ([], {"count": 0, "errors": []})
    )
    note(
        "info",
        f"crt.sh bitti: {ct_meta.get('count', 0)} domain ({time.time()-_t:.1f}s)",
    )
    for err in ct_meta.get("errors") or []:
        note("warn", f"crt.sh: {err}")

    combined = urlscan_hits + feed_hits + twist_hits + ct_hits
    exclude = {target.domain.lower(), f"www.{target.domain.lower()}"}
    td = target.domain.lower().rstrip(".")
    combined = [
        item
        for item in combined
        if item["domain"] != td and not item["domain"].endswith("." + td)
    ]

    note("info", f"Filtre / tekilleştirme — ham={len(combined)}")
    partitioned = partition_discovered(
        db,
        target.id,
        combined,
        exclude_domains=exclude,
        target_domain=target.domain,
    )
    persisted = persist_and_merge(db, target.id, partitioned, target=target)
    created = persisted.created
    note(
        "info",
        f"Keşif tamam — yeni aday={len(created)}, kaynak güncellenen={len(persisted.updated)}",
    )

    summary = {
        "ct": ct_meta,
        "dnstwist": len(twist_hits),
        "feeds": feed_meta,
        "urlscan_search": urlscan_meta,
        "discovered_raw": len(combined),
        "fresh": len(partitioned.fresh),
        "updated": len(persisted.updated),
    }
    return DiscoveryResult(candidates=created, updated=persisted.updated, summary=summary)
