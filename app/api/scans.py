"""Tarama tetikleme ve durum API'si.

Uzun pipeline dashboard process'ini kilitlemesin diye ayrı subprocess olarak çalışır.
"""

from __future__ import annotations

import json
import logging
import os
import signal
import subprocess
import sys
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.config import BASE_DIR
from app.db import get_db
from app.models import ScanRun, Target
from app.schemas import ScanRunOut, ScanStartResponse

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api/scans", tags=["scans"])


def _parse_logs(raw: str | None) -> list[dict[str, Any]]:
    if not raw:
        return []
    try:
        data = json.loads(raw)
        return data if isinstance(data, list) else []
    except json.JSONDecodeError:
        return []


def _to_out(run: ScanRun) -> ScanRunOut:
    return ScanRunOut(
        id=run.id,
        target_id=run.target_id,
        trigger=run.trigger,
        status=run.status,
        started_at=run.started_at,
        finished_at=run.finished_at,
        duration_seconds=run.duration_seconds,
        new_candidates_count=run.new_candidates_count,
        enriched_count=run.enriched_count,
        scanned_count=run.scanned_count,
        analyzed_count=run.analyzed_count,
        current_stage=run.current_stage,
        progress_pct=run.progress_pct,
        message=run.message,
        error_message=run.error_message,
        logs=_parse_logs(getattr(run, "log_json", None)),
        created_at=run.created_at,
    )


def _spawn_scan_process(scan_run_id: int) -> int:
    """scan.py'yi ayrı process'te başlat; PID döndür."""
    scan_script = BASE_DIR / "scan.py"
    log_path = BASE_DIR / "data" / "scan.log"
    log_path.parent.mkdir(parents=True, exist_ok=True)
    log_f = open(log_path, "a", encoding="utf-8")  # noqa: SIM115 — child'a miras
    try:
        proc = subprocess.Popen(
            [sys.executable, str(scan_script), "--resume-id", str(scan_run_id)],
            cwd=str(BASE_DIR),
            stdout=log_f,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        logger.info("Scan subprocess PID=%s scan_run_id=%s", proc.pid, scan_run_id)
        return proc.pid
    finally:
        log_f.close()


def _kill_scan_pid(pid: int | None) -> str:
    """Process group'u sonlandır. Dönüş: kısa durum mesajı."""
    if not pid:
        return "PID yok"
    try:
        os.killpg(pid, signal.SIGTERM)
    except ProcessLookupError:
        return f"PID {pid} zaten yok"
    except PermissionError as exc:
        return f"PID {pid} kill izni yok: {exc}"
    except Exception as exc:  # noqa: BLE001
        try:
            os.kill(pid, signal.SIGTERM)
        except Exception as exc2:  # noqa: BLE001
            return f"kill başarısız: {exc} / {exc2}"
        return f"PID {pid} SIGTERM (tek process)"

    # Hâlâ yaşıyorsa SIGKILL
    try:
        import time

        time.sleep(0.4)
        os.killpg(pid, 0)  # yaşayıp yaşamadığını kontrol
        os.killpg(pid, signal.SIGKILL)
        return f"PID {pid} SIGKILL"
    except ProcessLookupError:
        return f"PID {pid} sonlandırıldı"
    except Exception:
        return f"PID {pid} SIGTERM gönderildi"


@router.post("/start", response_model=ScanStartResponse)
def start_scan(
    target_id: int | None = None,
    db: Session = Depends(get_db),
) -> ScanStartResponse:
    active = (
        db.query(ScanRun)
        .filter(ScanRun.status.in_(["queued", "running"]))
        .first()
    )
    if active:
        raise HTTPException(
            status_code=409,
            detail=f"Zaten devam eden bir tarama var (id={active.id}). Bitmesini bekleyin veya iptal edin.",
        )

    if target_id is not None:
        target = db.get(Target, target_id)
        if not target:
            raise HTTPException(status_code=404, detail="Hedef bulunamadı")
    else:
        target = db.query(Target).order_by(Target.id.asc()).first()
        if not target:
            raise HTTPException(
                status_code=400,
                detail="Tarama için önce bir hedef tanımlayın",
            )
        target_id = target.id

    run = ScanRun(
        target_id=target_id,
        trigger="dashboard",
        status="queued",
        current_stage="queued",
        progress_pct=0,
        message="Alt process başlatılıyor",
        log_json=json.dumps(
            [
                {
                    "ts": datetime.now(timezone.utc).isoformat(),
                    "level": "info",
                    "stage": "queued",
                    "message": "Tarama kuyruğa alındı, process başlatılıyor",
                }
            ],
            ensure_ascii=False,
        ),
    )
    db.add(run)
    db.commit()
    db.refresh(run)

    try:
        pid = _spawn_scan_process(run.id)
        run.pid = pid
        logs = _parse_logs(run.log_json)
        logs.append(
            {
                "ts": datetime.now(timezone.utc).isoformat(),
                "level": "info",
                "stage": "queued",
                "message": f"Process başlatıldı (PID={pid})",
            }
        )
        run.log_json = json.dumps(logs, ensure_ascii=False)
        db.commit()
    except Exception as exc:  # noqa: BLE001
        run.status = "failed"
        run.error_message = f"Process başlatılamadı: {exc}"
        run.finished_at = datetime.now(timezone.utc)
        db.commit()
        raise HTTPException(status_code=500, detail=str(exc)) from exc

    return ScanStartResponse(
        scan_run_id=run.id,
        status=run.status,
        message="Tarama ayrı process olarak başlatıldı",
    )


@router.post("/{scan_run_id}/cancel", response_model=ScanRunOut)
def cancel_scan(scan_run_id: int, db: Session = Depends(get_db)) -> ScanRunOut:
    run = db.get(ScanRun, scan_run_id)
    if not run:
        raise HTTPException(status_code=404, detail="Tarama bulunamadı")
    if run.status not in ("queued", "running"):
        raise HTTPException(status_code=400, detail=f"Tarama zaten bitti: {run.status}")

    kill_msg = _kill_scan_pid(run.pid)

    run.status = "failed"
    run.error_message = "Kullanıcı tarafından iptal edildi"
    run.message = "İptal edildi"
    run.current_stage = "cancelled"
    run.finished_at = datetime.now(timezone.utc)
    logs = _parse_logs(run.log_json)
    logs.append(
        {
            "ts": datetime.now(timezone.utc).isoformat(),
            "level": "error",
            "stage": "cancelled",
            "message": f"Kullanıcı tarafından iptal edildi ({kill_msg})",
        }
    )
    run.log_json = json.dumps(logs, ensure_ascii=False)
    db.commit()
    db.refresh(run)
    return _to_out(run)


@router.get("/latest", response_model=ScanRunOut | None)
def latest_scan(db: Session = Depends(get_db)) -> ScanRunOut | None:
    run = db.query(ScanRun).order_by(ScanRun.id.desc()).first()
    return _to_out(run) if run else None


@router.get("/{scan_run_id}", response_model=ScanRunOut)
def get_scan(scan_run_id: int, db: Session = Depends(get_db)) -> ScanRunOut:
    run = db.get(ScanRun, scan_run_id)
    if not run:
        raise HTTPException(status_code=404, detail="Tarama bulunamadı")
    return _to_out(run)


@router.get("", response_model=list[ScanRunOut])
def list_scans(db: Session = Depends(get_db), limit: int = 20) -> list[ScanRunOut]:
    runs = db.query(ScanRun).order_by(ScanRun.id.desc()).limit(limit).all()
    return [_to_out(r) for r in runs]
