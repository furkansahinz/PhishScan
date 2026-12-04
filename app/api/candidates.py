"""Aday domain listesi, detay, screenshot, istatistik ve export."""

from __future__ import annotations

import csv
import io
import json
from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import Response, StreamingResponse
from pydantic import BaseModel
from sqlalchemy import case, func, or_
from sqlalchemy.orm import Session, joinedload

from app.db import get_db
from app.models import Candidate, RelevanceScore, RiskScore, UrlscanResult
from app.schemas import CandidateDetail, CandidateListItem
from app.services import urlscan_client
from app.services.gemini_client import ensure_turkish_reasoning
from app.services.source_evidence import candidate_source_records, source_names

router = APIRouter(prefix="/api/candidates", tags=["candidates"])


def _safe_json(raw: str | None) -> Any:
    if not raw:
        return None
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return None


def _display_screenshot_url(candidate_id: int, urlscan: UrlscanResult | None) -> str | None:
    """Tarayıcıda gösterilecek yerel proxy URL (API key gerekmez)."""
    if not urlscan:
        return None
    if urlscan.screenshot_local_path or urlscan.screenshot_url or urlscan.uuid:
        return f"/api/candidates/{candidate_id}/screenshot"
    return None


def display_urlscan_status(urlscan: UrlscanResult | None) -> str:
    """Public status for UI. Never implies an in-flight scan submission."""
    if not urlscan:
        return "not_checked"
    if urlscan.status == "completed":
        return "completed"
    if urlscan.status in ("pending", "scanning"):
        return "not_checked"
    if urlscan.status == "skipped" and (
        not urlscan.uuid
        or "passive_only" in (urlscan.error_message or "")
    ):
        return "not_checked"
    return urlscan.status or "not_checked"


def serialize_urlscan(candidate_id: int, urlscan: UrlscanResult | None) -> dict[str, Any] | None:
    """API payload for stored URLScan evidence. None if never retrieved."""
    if not urlscan:
        return None
    status = display_urlscan_status(urlscan)
    if status == "not_checked" and not urlscan.uuid and not urlscan.page_title:
        return {
            "uuid": None,
            "result_url": None,
            "screenshot_url": None,
            "screenshot_remote": None,
            "http_status": None,
            "final_url": None,
            "redirect_chain": None,
            "page_title": None,
            "page_text": None,
            "status": "not_checked",
            "scanned_at": urlscan.scanned_at.isoformat() if urlscan.scanned_at else None,
            "error_message": None,
        }
    return {
        "uuid": urlscan.uuid,
        "result_url": urlscan.result_url,
        "screenshot_url": _display_screenshot_url(candidate_id, urlscan),
        "screenshot_remote": urlscan.screenshot_url,
        "http_status": urlscan.http_status,
        "final_url": urlscan.final_url,
        "redirect_chain": _safe_json(urlscan.redirect_chain_json),
        "page_title": urlscan.page_title,
        "page_text": urlscan.page_text,
        "status": status,
        "scanned_at": urlscan.scanned_at.isoformat() if urlscan.scanned_at else None,
        "error_message": urlscan.error_message,
    }


class CandidateStats(BaseModel):
    total: int
    resolving: int
    with_screenshot: int
    new_24h: int
    by_risk: dict[str, int]
    by_band: dict[str, int]


@router.get("/stats", response_model=CandidateStats)
def candidate_stats(db: Session = Depends(get_db)) -> CandidateStats:
    total = db.query(func.count(Candidate.id)).scalar() or 0
    resolving = (
        db.query(func.count(Candidate.id))
        .filter(Candidate.dns_status == "resolving")
        .scalar()
        or 0
    )
    with_shot = (
        db.query(func.count(UrlscanResult.id))
        .filter(
            (UrlscanResult.screenshot_local_path.isnot(None))
            | (UrlscanResult.screenshot_url.isnot(None))
        )
        .scalar()
        or 0
    )
    since = datetime.now(timezone.utc) - timedelta(hours=24)
    new_24h = (
        db.query(func.count(Candidate.id))
        .filter(Candidate.first_seen_at >= since)
        .scalar()
        or 0
    )
    by_risk: dict[str, int] = {
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
        "info": 0,
        "unscored": 0,
    }
    rows = (
        db.query(RiskScore.risk_level, func.count(RiskScore.id))
        .group_by(RiskScore.risk_level)
        .all()
    )
    scored = 0
    for level, cnt in rows:
        key = (level or "info").lower()
        if key in by_risk:
            by_risk[key] = cnt
        scored += cnt
    by_risk["unscored"] = max(0, total - scored)
    by_band = {"P0": 0, "P1": 0, "P2": 0, "P3": 0}
    band_rows = (
        db.query(RelevanceScore.band, func.count(RelevanceScore.id))
        .group_by(RelevanceScore.band)
        .all()
    )
    for band, cnt in band_rows:
        key = (band or "P2").upper()
        if key in by_band:
            by_band[key] = cnt
    banded = sum(by_band.values())
    by_band["P2"] += max(0, total - banded)
    return CandidateStats(
        total=total,
        resolving=resolving,
        with_screenshot=with_shot,
        new_24h=new_24h,
        by_risk=by_risk,
        by_band=by_band,
    )


@router.get("/export")
def export_candidates(
    db: Session = Depends(get_db),
    risk_level: str | None = None,
    dns_status: str | None = None,
) -> StreamingResponse:
    query = db.query(Candidate).options(
        joinedload(Candidate.risk_score),
        joinedload(Candidate.gemini),
        joinedload(Candidate.urlscan),
        joinedload(Candidate.relevance),
    )
    if dns_status:
        query = query.filter(Candidate.dns_status == dns_status)
    if risk_level:
        query = query.join(Candidate.risk_score).filter(RiskScore.risk_level == risk_level)

    rows = query.order_by(Candidate.first_seen_at.desc()).limit(2000).all()

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        [
            "id",
            "domain",
            "sources",
            "source_count",
            "risk_level",
            "malice_score",
            "dns_status",
            "ip_address",
            "brand_match",
            "first_seen_at",
            "last_seen_at",
            "screenshot",
        ]
    )
    for c in rows:
        names = source_names(candidate_source_records(c))
        writer.writerow(
            [
                c.id,
                c.domain,
                ";".join(names) or c.source,
                len(names) or 1,
                c.risk_score.risk_level if c.risk_score else "",
                c.risk_score.total_score if c.risk_score else "",
                c.dns_status,
                c.ip_address or "",
                "" if not c.gemini or c.gemini.brand_match is None else c.gemini.brand_match,
                c.first_seen_at.isoformat() if c.first_seen_at else "",
                (c.last_seen_at or c.first_seen_at).isoformat() if (c.last_seen_at or c.first_seen_at) else "",
                _display_screenshot_url(c.id, c.urlscan) or "",
            ]
        )

    data = buf.getvalue().encode("utf-8-sig")
    return StreamingResponse(
        io.BytesIO(data),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=phishfind-candidates.csv"},
    )


@router.get("", response_model=list[CandidateListItem])
def list_candidates(
    db: Session = Depends(get_db),
    q: str | None = Query(default=None, description="Domain araması"),
    dns_status: str | None = None,
    risk_level: str | None = None,
    source: str | None = None,
    band: str | None = Query(default=None, description="P0|P1|P2|P3"),
    sort_by: str = Query(default="priority"),
    sort_dir: str = Query(default="asc"),
    limit: int = Query(default=200, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
) -> list[CandidateListItem]:
    query = db.query(Candidate).options(
        joinedload(Candidate.risk_score),
        joinedload(Candidate.gemini),
        joinedload(Candidate.urlscan),
        joinedload(Candidate.relevance),
    )

    if q:
        query = query.filter(Candidate.domain.contains(q.strip().lower()))
    if dns_status:
        query = query.filter(Candidate.dns_status == dns_status)
    if source:
        query = query.filter(
            or_(
                Candidate.source == source,
                Candidate.sources_json.contains(source),
            )
        )
    if band:
        query = query.outerjoin(Candidate.relevance).filter(RelevanceScore.band == band.upper())
    # Whitelist'lenenleri varsayılan listeden gizle (risk filtresi whitelist değilse)
    if risk_level == "whitelist":
        query = query.join(Candidate.risk_score).filter(RiskScore.risk_level == "whitelist")
    elif risk_level:
        query = query.join(Candidate.risk_score).filter(RiskScore.risk_level == risk_level)
        query = query.filter(Candidate.pipeline_status != "skipped_whitelist")
    else:
        query = query.filter(Candidate.pipeline_status != "skipped_whitelist")

    desc = sort_dir.lower() != "asc"
    needs_risk = sort_by in ("risk", "score", "malice", "priority")
    needs_rel = sort_by in ("relevance", "band", "priority")
    if needs_risk and not risk_level:
        query = query.outerjoin(Candidate.risk_score)
    if needs_rel and not band:
        query = query.outerjoin(Candidate.relevance)

    band_order = case(
        (RelevanceScore.band == "P0", 0),
        (RelevanceScore.band == "P1", 1),
        (RelevanceScore.band == "P3", 3),
        else_=2,
    )

    if sort_by == "priority":
        # P0 → P1 → P2, then malice, relevance, first_seen
        query = query.order_by(
            band_order.asc() if not desc else band_order.desc(),
            RiskScore.total_score.desc(),
            RelevanceScore.total_score.desc(),
            Candidate.first_seen_at.desc(),
        )
    elif sort_by == "risk":
        col = RiskScore.risk_level
        query = query.order_by(col.desc() if desc else col.asc())
    elif sort_by in ("score", "malice"):
        col = RiskScore.total_score
        query = query.order_by(col.desc() if desc else col.asc())
    elif sort_by in ("relevance",):
        col = RelevanceScore.total_score
        query = query.order_by(col.desc() if desc else col.asc())
    elif sort_by == "band":
        query = query.order_by(band_order.desc() if desc else band_order.asc())
    elif sort_by == "domain":
        query = query.order_by(Candidate.domain.desc() if desc else Candidate.domain.asc())
    elif sort_by == "source":
        query = query.order_by(Candidate.source.desc() if desc else Candidate.source.asc())
    elif sort_by == "dns":
        query = query.order_by(
            Candidate.dns_status.desc() if desc else Candidate.dns_status.asc()
        )
    elif sort_by == "last_seen":
        query = query.order_by(
            Candidate.last_seen_at.desc() if desc else Candidate.last_seen_at.asc()
        )
    else:
        query = query.order_by(
            Candidate.first_seen_at.desc() if desc else Candidate.first_seen_at.asc()
        )

    candidates = query.offset(offset).limit(limit).all()

    items: list[CandidateListItem] = []
    for c in candidates:
        names = source_names(candidate_source_records(c))
        malice = c.risk_score.total_score if c.risk_score else None
        items.append(
            CandidateListItem(
                id=c.id,
                domain=c.domain,
                source=c.source,
                sources=names,
                source_count=len(names) or (1 if c.source else 0),
                first_seen_at=c.first_seen_at,
                last_seen_at=c.last_seen_at or c.first_seen_at,
                last_checked_at=c.last_checked_at,
                dns_status=c.dns_status,
                ip_address=c.ip_address,
                whois_created_at=c.whois_created_at,
                pipeline_status=c.pipeline_status,
                risk_level=c.risk_score.risk_level if c.risk_score else None,
                total_score=malice,
                malice_score=malice,
                relevance_score=c.relevance.total_score if c.relevance else None,
                relevance_band=c.relevance.band if c.relevance else None,
                brand_match=c.gemini.brand_match if c.gemini else None,
                screenshot_url=_display_screenshot_url(c.id, c.urlscan),
            )
        )


    if sort_by == "brand":
        items.sort(
            key=lambda x: (x.brand_match is not True, x.brand_match is not False, x.domain),
            reverse=desc,
        )

    return items


@router.post("/backfill-screenshots")
def backfill_screenshots(
    db: Session = Depends(get_db),
    limit: int = Query(default=50, ge=1, le=200),
) -> dict[str, Any]:
    """Eksik yerel screenshot'ları urlscan CDN'den indir."""
    rows = (
        db.query(UrlscanResult)
        .filter(
            UrlscanResult.uuid.isnot(None),
            UrlscanResult.screenshot_local_path.is_(None),
        )
        .limit(limit)
        .all()
    )
    saved = 0
    failed = 0
    for u in rows:
        path = urlscan_client.persist_screenshot(u.uuid, u.screenshot_url)
        if path:
            u.screenshot_local_path = path
            if not u.screenshot_url:
                u.screenshot_url = f"https://urlscan.io/screenshots/{u.uuid}.png"
            saved += 1
        else:
            failed += 1
    db.commit()
    return {"checked": len(rows), "saved": saved, "failed": failed}


@router.get("/{candidate_id}/screenshot")
def get_screenshot(candidate_id: int, db: Session = Depends(get_db)) -> Response:
    """Yerel veya urlscan CDN'den screenshot (API key ile); tarayıcıya PNG döner."""
    candidate = (
        db.query(Candidate)
        .options(joinedload(Candidate.urlscan))
        .filter(Candidate.id == candidate_id)
        .first()
    )
    if not candidate or not candidate.urlscan:
        raise HTTPException(status_code=404, detail="Screenshot yok")

    u = candidate.urlscan
    local = urlscan_client.resolve_local_path(u.screenshot_local_path)
    if local:
        return Response(content=local.read_bytes(), media_type="image/png")

    url = u.screenshot_url
    if not url and u.uuid:
        url = f"https://urlscan.io/screenshots/{u.uuid}.png"
    if not url:
        raise HTTPException(status_code=404, detail="Screenshot URL yok")

    data = urlscan_client.download_screenshot_bytes(url)
    if not data:
        raise HTTPException(status_code=404, detail="Screenshot indirilemedi")

    # Cache locally for next time
    path = urlscan_client.persist_screenshot(u.uuid, url)
    if path:
        u.screenshot_local_path = path
        db.commit()

    return Response(content=data, media_type="image/png")


@router.get("/{candidate_id}", response_model=CandidateDetail)
def get_candidate(candidate_id: int, db: Session = Depends(get_db)) -> CandidateDetail:
    candidate = (
        db.query(Candidate)
        .options(
            joinedload(Candidate.enrichment),
            joinedload(Candidate.urlscan),
            joinedload(Candidate.gemini),
            joinedload(Candidate.risk_score),
            joinedload(Candidate.relevance),
        )
        .filter(Candidate.id == candidate_id)
        .first()
    )
    if not candidate:
        raise HTTPException(status_code=404, detail="Aday bulunamadı")

    enrichment = None
    if candidate.enrichment:
        e = candidate.enrichment
        enrichment = {
            "vt_malicious": e.vt_malicious,
            "vt_suspicious": e.vt_suspicious,
            "vt_harmless": e.vt_harmless,
            "vt_undetected": e.vt_undetected,
            "abuse_score": e.abuse_score,
            "abuse_total_reports": e.abuse_total_reports,
            "abuse_country_code": e.abuse_country_code,
            "geo_country": e.geo_country,
            "enriched_at": e.enriched_at.isoformat() if e.enriched_at else None,
            "error_message": e.error_message,
        }

    urlscan = serialize_urlscan(candidate.id, candidate.urlscan)

    gemini = None
    if candidate.gemini:
        g = candidate.gemini
        reasoning = ensure_turkish_reasoning(g.reasoning)
        if reasoning and reasoning != (g.reasoning or ""):
            g.reasoning = reasoning
            db.commit()
        gemini = {
            "brand_match": g.brand_match,
            "confidence": g.confidence,
            "matched_elements": _safe_json(g.matched_elements_json),
            "reasoning": reasoning,
            "model_name": g.model_name,
            "status": g.status,
            "analyzed_at": g.analyzed_at.isoformat() if g.analyzed_at else None,
            "error_message": g.error_message,
        }

    risk = None
    if candidate.risk_score:
        r = candidate.risk_score
        risk = {
            "total_score": r.total_score,
            "malice_score": r.total_score,
            "risk_level": r.risk_level,
            "age_score": r.age_score,
            "match_score": r.match_score,
            "threat_score": r.match_score,
            "reputation_score": r.reputation_score,
            "gemini_score": r.gemini_score,
            "explanation": _safe_json(r.explanation_json),
            "scored_at": r.scored_at.isoformat() if r.scored_at else None,
        }

    relevance = None
    if candidate.relevance:
        rel = candidate.relevance
        relevance = {
            "total_score": rel.total_score,
            "band": rel.band,
            "features": _safe_json(rel.features_json),
            "explanation": _safe_json(rel.explanation_json),
            "scored_at": rel.scored_at.isoformat() if rel.scored_at else None,
        }

    records = candidate_source_records(candidate)
    names = source_names(records)

    return CandidateDetail(
        id=candidate.id,
        domain=candidate.domain,
        source=candidate.source,
        source_detail=candidate.source_detail,
        sources=records,
        source_count=len(names) or (1 if candidate.source else 0),
        first_seen_at=candidate.first_seen_at,
        last_seen_at=candidate.last_seen_at or candidate.first_seen_at,
        last_checked_at=candidate.last_checked_at,
        dns_status=candidate.dns_status,
        ip_address=candidate.ip_address,
        whois_created_at=candidate.whois_created_at,
        whois_raw=_safe_json(candidate.whois_raw_json),
        pipeline_status=candidate.pipeline_status,
        enrichment=enrichment,
        urlscan=urlscan,
        gemini=gemini,
        risk=risk,
        relevance=relevance,
    )
