"""Hedef domain / keyword / marka profili API."""

import json

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.db import get_db
from app.models import Target
from app.schemas import TargetCreate, TargetOut, TargetUpdate

router = APIRouter(prefix="/api/targets", tags=["targets"])


def _target_to_out(target: Target) -> TargetOut:
    return TargetOut(
        id=target.id,
        domain=target.domain,
        keywords=json.loads(target.keywords_json or "[]"),
        brand_texts=json.loads(target.brand_texts_json or "[]"),
        logo_reference_path=target.logo_reference_path,
        scan_interval_hours=target.scan_interval_hours,
        notes=target.notes,
        created_at=target.created_at,
        updated_at=target.updated_at,
    )


@router.get("", response_model=list[TargetOut])
def list_targets(db: Session = Depends(get_db)) -> list[TargetOut]:
    targets = db.query(Target).order_by(Target.id.asc()).all()
    return [_target_to_out(t) for t in targets]


@router.get("/{target_id}", response_model=TargetOut)
def get_target(target_id: int, db: Session = Depends(get_db)) -> TargetOut:
    target = db.get(Target, target_id)
    if not target:
        raise HTTPException(status_code=404, detail="Hedef bulunamadı")
    return _target_to_out(target)


@router.post("", response_model=TargetOut, status_code=status.HTTP_201_CREATED)
def create_target(payload: TargetCreate, db: Session = Depends(get_db)) -> TargetOut:
    domain = payload.domain.strip().lower().rstrip(".")
    existing = db.query(Target).filter(Target.domain == domain).first()
    if existing:
        raise HTTPException(status_code=409, detail="Bu domain zaten kayıtlı")

    target = Target(
        domain=domain,
        keywords_json=json.dumps([k.strip() for k in payload.keywords if k.strip()], ensure_ascii=False),
        brand_texts_json=json.dumps(
            [b.strip() for b in payload.brand_texts if b.strip()], ensure_ascii=False
        ),
        logo_reference_path=payload.logo_reference_path,
        scan_interval_hours=payload.scan_interval_hours,
        notes=payload.notes,
    )
    db.add(target)
    db.commit()
    db.refresh(target)
    return _target_to_out(target)


@router.put("/{target_id}", response_model=TargetOut)
def update_target(
    target_id: int, payload: TargetUpdate, db: Session = Depends(get_db)
) -> TargetOut:
    target = db.get(Target, target_id)
    if not target:
        raise HTTPException(status_code=404, detail="Hedef bulunamadı")

    if payload.domain is not None:
        domain = payload.domain.strip().lower().rstrip(".")
        clash = (
            db.query(Target)
            .filter(Target.domain == domain, Target.id != target_id)
            .first()
        )
        if clash:
            raise HTTPException(status_code=409, detail="Bu domain zaten kayıtlı")
        target.domain = domain

    if payload.keywords is not None:
        target.keywords_json = json.dumps(
            [k.strip() for k in payload.keywords if k.strip()], ensure_ascii=False
        )
    if payload.brand_texts is not None:
        target.brand_texts_json = json.dumps(
            [b.strip() for b in payload.brand_texts if b.strip()], ensure_ascii=False
        )
    if payload.logo_reference_path is not None:
        target.logo_reference_path = payload.logo_reference_path or None
    if payload.scan_interval_hours is not None:
        target.scan_interval_hours = payload.scan_interval_hours
    if payload.notes is not None:
        target.notes = payload.notes

    db.commit()
    db.refresh(target)
    return _target_to_out(target)


@router.delete("/{target_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_target(target_id: int, db: Session = Depends(get_db)) -> None:
    target = db.get(Target, target_id)
    if not target:
        raise HTTPException(status_code=404, detail="Hedef bulunamadı")
    db.delete(target)
    db.commit()
