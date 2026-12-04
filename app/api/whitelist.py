"""Whitelist yönetimi API."""

from __future__ import annotations

import json
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session, joinedload

from app.db import get_db
from app.models import Candidate, RiskScore, WhitelistEntry
from app.schemas import WhitelistCreate, WhitelistOut
from app.services.discovery.filter import is_whitelisted

router = APIRouter(prefix="/api/whitelist", tags=["whitelist"])


def _mark_candidate_whitelisted(db: Session, candidate: Candidate, reason: str) -> None:
    """Pipeline + risk seviyesini whitelist olarak işaretle."""
    candidate.pipeline_status = "skipped_whitelist"
    risk = candidate.risk_score
    if risk is None:
        risk = RiskScore(candidate_id=candidate.id)
        db.add(risk)
    risk.total_score = 0.0
    risk.risk_level = "whitelist"
    risk.explanation_json = json.dumps(
        [reason or "Analist tarafından zararsız / whitelist işaretlendi"],
        ensure_ascii=False,
    )
    risk.scored_at = datetime.now(timezone.utc)

    from app.models.relevance import RelevanceScore

    rel = candidate.relevance
    if rel is None:
        rel = RelevanceScore(candidate_id=candidate.id)
        db.add(rel)
    rel.total_score = 0.0
    rel.band = "P3"
    rel.explanation_json = json.dumps(
        [reason or "Whitelist / hariç"],
        ensure_ascii=False,
    )
    rel.scored_at = datetime.now(timezone.utc)


def _unmark_candidate(db: Session, candidate: Candidate) -> None:
    """Whitelist kaldırılınca adayı normale döndür; mümkünse skoru yeniden hesapla."""
    if candidate.pipeline_status == "skipped_whitelist":
        candidate.pipeline_status = "analyzed"
    risk = candidate.risk_score
    if risk and risk.risk_level == "whitelist":
        try:
            from app.services.relevance_scorer import score_relevance
            from app.services.risk_scorer import score_candidate

            db.refresh(candidate)
            score_relevance(db, candidate)
            score_candidate(db, candidate)
        except Exception:  # noqa: BLE001
            risk.risk_level = "info"
            risk.total_score = 0.0
            risk.explanation_json = json.dumps(
                ["Whitelist kaldırıldı — yeniden skorlanmalı"],
                ensure_ascii=False,
            )
            risk.scored_at = datetime.now(timezone.utc)


def _candidates_for_domain(db: Session, domain: str) -> list[Candidate]:
    """Exact domain + *.suffix pattern eşleşen adaylar."""
    domain = domain.lower().rstrip(".")
    rows = (
        db.query(Candidate)
        .options(joinedload(Candidate.risk_score))
        .all()
    )
    if domain.startswith("*."):
        return [c for c in rows if is_whitelisted(c.domain, {domain})]
    return [c for c in rows if c.domain.lower().rstrip(".") == domain]


@router.get("", response_model=list[WhitelistOut])
def list_whitelist(db: Session = Depends(get_db)) -> list[WhitelistEntry]:
    return db.query(WhitelistEntry).order_by(WhitelistEntry.created_at.desc()).all()


@router.post("", response_model=WhitelistOut, status_code=status.HTTP_201_CREATED)
def add_whitelist(payload: WhitelistCreate, db: Session = Depends(get_db)) -> WhitelistEntry:
    domain = payload.domain.strip().lower().rstrip(".")
    if not domain:
        raise HTTPException(status_code=400, detail="Domain boş olamaz")

    reason_text = payload.reason or "Whitelist'e eklendi"
    entry = db.query(WhitelistEntry).filter(WhitelistEntry.domain == domain).first()
    created = False
    if entry is None:
        entry = WhitelistEntry(
            domain=domain,
            reason=reason_text,
            added_by=payload.added_by or "dashboard",
        )
        db.add(entry)
        created = True
    else:
        # Idempotent: mevcut kaydı güncelle (409 yerine)
        entry.reason = reason_text
        if payload.added_by:
            entry.added_by = payload.added_by

    for c in _candidates_for_domain(db, domain):
        _mark_candidate_whitelisted(db, c, reason_text)


    db.commit()
    db.refresh(entry)
    return entry


@router.delete("/{entry_id}", status_code=status.HTTP_200_OK, response_model=None)
def remove_whitelist(entry_id: int, db: Session = Depends(get_db)) -> None:
    entry = db.get(WhitelistEntry, entry_id)
    if not entry:
        raise HTTPException(status_code=404, detail="Kayıt bulunamadı")

    domain = entry.domain

    affected = _candidates_for_domain(db, domain)
    db.delete(entry)
    db.flush()

    # Başka whitelist kuralı hâlâ kapsıyorsa dokunma
    remaining = {r[0] for r in db.query(WhitelistEntry.domain).all()}
    unmarked = 0
    for c in affected:
        if is_whitelisted(c.domain, remaining):
            continue
        _unmark_candidate(db, c)
        unmarked += 1

    db.commit()



@router.post(
    "/from-candidate/{candidate_id}",
    response_model=WhitelistOut,
)
def whitelist_from_candidate(
    candidate_id: int,
    reason: str | None = None,
    include_subdomains: bool = False,
    db: Session = Depends(get_db),
) -> WhitelistEntry:
    """Detay ekranından zararsız işaretleme — risk seviyesi whitelist olur."""
    candidate = (
        db.query(Candidate)
        .options(joinedload(Candidate.risk_score))
        .filter(Candidate.id == candidate_id)
        .first()
    )
    if not candidate:
        raise HTTPException(status_code=404, detail="Aday bulunamadı")

    domain = candidate.domain.lower().rstrip(".")
    reason_text = reason or "Analist tarafından zararsız işaretlendi"

    entry = db.query(WhitelistEntry).filter(WhitelistEntry.domain == domain).first()
    if entry is None:
        entry = WhitelistEntry(
            domain=domain,
            reason=reason_text,
            added_by="dashboard",
        )
        db.add(entry)
    else:
        entry.reason = reason_text
        entry.added_by = entry.added_by or "dashboard"

    _mark_candidate_whitelisted(db, candidate, reason_text)

    if include_subdomains and "." in domain:
        pattern = "*." + domain
        if not db.query(WhitelistEntry).filter(WhitelistEntry.domain == pattern).first():
            db.add(
                WhitelistEntry(
                    domain=pattern,
                    reason=f"Alt alanlar: {domain}",
                    added_by="dashboard",
                )
            )

    db.commit()
    db.refresh(entry)
    return entry
