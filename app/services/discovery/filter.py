"""Keşif sonuçlarını filtrele: whitelist + hedef alt alanları; kaynakları birleştir."""

from __future__ import annotations

import logging
from dataclasses import dataclass, field

from sqlalchemy.orm import Session, joinedload

from app.models import Candidate, Target, WhitelistEntry
from app.services.relevance_scorer import score_relevance
from app.services.source_evidence import apply_sources_to_candidate, utcnow

logger = logging.getLogger(__name__)


def load_whitelist_domains(db: Session) -> set[str]:
    rows = db.query(WhitelistEntry.domain).all()
    return {r[0].lower().strip() for r in rows}


def is_whitelisted(domain: str, whitelist: set[str]) -> bool:
    """Exact veya `*.example.com` / `.example.com` pattern eşleşmesi."""
    d = domain.lower().rstrip(".")
    if d in whitelist:
        return True
    for entry in whitelist:
        e = entry.lower().strip()
        if e.startswith("*."):
            suffix = e[1:]  # .example.com
            base = e[2:]
            if d == base or d.endswith(suffix):
                return True
        elif e.startswith(".") and len(e) > 1:
            if d == e[1:] or d.endswith(e):
                return True
    return False


def load_known_by_domain(db: Session, target_id: int) -> dict[str, Candidate]:
    rows = (
        db.query(Candidate)
        .options(
            joinedload(Candidate.relevance),
            joinedload(Candidate.enrichment),
            joinedload(Candidate.gemini),
            joinedload(Candidate.risk_score),
        )
        .filter(Candidate.target_id == target_id)
        .all()
    )
    return {r.domain.lower(): r for r in rows}


@dataclass
class FilterResult:
    fresh: list[dict]
    updates: list[tuple[Candidate, dict]]
    skipped_whitelist: int = 0
    skipped_target: int = 0


def filter_new_candidates(
    db: Session,
    target_id: int,
    discovered: list[dict[str, str]],
    *,
    exclude_domains: set[str] | None = None,
    target_domain: str | None = None,
) -> list[dict[str, str]]:
    """Backward-compatible: only brand-new domains (no known merge)."""
    partitioned = partition_discovered(
        db,
        target_id,
        discovered,
        exclude_domains=exclude_domains,
        target_domain=target_domain,
    )
    return partitioned.fresh


def partition_discovered(
    db: Session,
    target_id: int,
    discovered: list[dict],
    *,
    exclude_domains: set[str] | None = None,
    target_domain: str | None = None,
) -> FilterResult:
    whitelist = load_whitelist_domains(db)
    known = load_known_by_domain(db, target_id)
    exclude = {d.lower().rstrip(".") for d in (exclude_domains or set())}

    if target_domain:
        td = target_domain.lower().rstrip(".")
        exclude.add(td)
        exclude.add(f"www.{td}")

    result = FilterResult(fresh=[], updates=[])
    seen_batch: set[str] = set()
    # domain -> accumulated hit (merge additional_sources in-batch)
    batch_hits: dict[str, dict] = {}

    for item in discovered:
        domain = (item.get("domain") or "").strip().lower().rstrip(".")
        if not domain:
            continue
        if domain in exclude:
            result.skipped_target += 1
            continue
        if target_domain:
            td = target_domain.lower().rstrip(".")
            if domain == td or domain.endswith("." + td):
                result.skipped_target += 1
                continue
        if is_whitelisted(domain, whitelist):
            logger.debug("Whitelist elendi: %s", domain)
            result.skipped_whitelist += 1
            continue

        if domain in batch_hits:
            existing = batch_hits[domain]
            extra = existing.setdefault("additional_sources", [])
            extra.extend(_as_additional(item))
            continue
        batch_hits[domain] = dict(item)
        batch_hits[domain]["domain"] = domain
        seen_batch.add(domain)

    for domain, item in batch_hits.items():
        if domain in known:
            result.updates.append((known[domain], item))
        else:
            result.fresh.append(item)

    logger.info(
        "Filtre: discovered=%d whitelist=%d known=%d fresh=%d updates=%d",
        len(discovered),
        result.skipped_whitelist,
        len(known),
        len(result.fresh),
        len(result.updates),
    )
    return result


def persist_candidates(
    db: Session,
    target_id: int,
    fresh: list[dict[str, str]],
) -> list[Candidate]:
    """Yeni adayları DB'ye yazar; oluşturulan Candidate listesini döndürür."""
    created: list[Candidate] = []
    now = utcnow()
    for item in fresh:
        candidate = Candidate(
            target_id=target_id,
            domain=item["domain"],
            source=item.get("source", "unknown"),
            source_detail=item.get("source_detail"),
            dns_status="unknown",
            pipeline_status="pending",
            last_seen_at=now,
        )
        db.add(candidate)
        created.append(candidate)

    if created:
        db.commit()
        for c in created:
            db.refresh(c)
            apply_sources_to_candidate(c, next(i for i in fresh if i["domain"] == c.domain), seen_at=now)
        db.commit()

    return created


@dataclass
class PersistResult:
    created: list[Candidate] = field(default_factory=list)
    updated: list[Candidate] = field(default_factory=list)


def persist_and_merge(
    db: Session,
    target_id: int,
    partitioned: FilterResult,
    target: Target | None = None,
) -> PersistResult:
    """Create new rows and merge source evidence into existing ones; score relevance."""
    now = utcnow()
    out = PersistResult()

    for item in partitioned.fresh:
        candidate = Candidate(
            target_id=target_id,
            domain=item["domain"],
            source=item.get("source", "unknown"),
            source_detail=item.get("source_detail"),
            dns_status="unknown",
            pipeline_status="pending",
            last_seen_at=now,
        )
        db.add(candidate)
        out.created.append(candidate)

    if out.created:
        db.commit()
        fresh_by = {i["domain"]: i for i in partitioned.fresh}
        for c in out.created:
            db.refresh(c)
            hit = fresh_by.get(c.domain)
            if hit:
                apply_sources_to_candidate(c, hit, seen_at=now)
        db.commit()

    for candidate, item in partitioned.updates:
        changed = apply_sources_to_candidate(candidate, item, seen_at=now)
        candidate.last_seen_at = now
        if changed:
            out.updated.append(candidate)
        else:
            # still touch last_seen so recency is visible
            out.updated.append(candidate)

    if partitioned.updates:
        db.commit()

    tgt = target or db.get(Target, target_id)
    for cand in (*out.created, *out.updated):
        try:
            score_relevance(db, cand, tgt)
        except Exception as exc:  # noqa: BLE001
            logger.warning("Relevance skor hatası %s: %s", cand.domain, exc)

    return out


def _as_additional(item: dict) -> list[dict]:
    rec = {
        "source": item.get("source"),
        "source_detail": item.get("source_detail"),
    }
    for key in ("url", "match_locus", "fuzzer", "evidence"):
        if item.get(key) is not None:
            rec[key] = item[key]
    extras = [rec] if rec.get("source") else []
    extras.extend(item.get("additional_sources") or [])
    return extras
