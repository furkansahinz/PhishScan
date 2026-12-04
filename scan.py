#!/usr/bin/env python3
"""CLI tarama giriş noktası — cron / Task Scheduler / dashboard subprocess.

Kullanım:
  python scan.py
  python scan.py --target-id 1
  python scan.py --trigger cron
  python scan.py --resume-id 42
"""

from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app.db import SessionLocal, init_db
from app.models import ScanRun, Target
from app.services.pipeline import run_scan

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("scan")


def main() -> int:
    parser = argparse.ArgumentParser(description="PhishFind CLI tarama")
    parser.add_argument("--target-id", type=int, default=None, help="Hedef ID (yoksa ilk hedef)")
    parser.add_argument(
        "--trigger",
        choices=["cli", "cron"],
        default="cli",
        help="Çalıştırma kaynağı etiketi",
    )
    parser.add_argument(
        "--resume-id",
        type=int,
        default=None,
        help="Önceden oluşturulmuş ScanRun id (dashboard subprocess)",
    )
    args = parser.parse_args()

    init_db()

    if args.resume_id is not None:
        scan_run_id = args.resume_id
        db = SessionLocal()
        try:
            run = db.get(ScanRun, scan_run_id)
            if not run:
                print(f"[phishfind] ScanRun bulunamadı: {scan_run_id}", file=sys.stderr)
                return 1
            if run.status == "failed":
                print(f"[phishfind] ScanRun iptal edilmiş: {scan_run_id}", file=sys.stderr)
                return 1
            import os

            run.pid = os.getpid()
            db.commit()
        finally:
            db.close()
        print(f"[phishfind] Resume scan_run_id={scan_run_id}")
    else:
        db = SessionLocal()
        try:
            active = (
                db.query(ScanRun)
                .filter(ScanRun.status.in_(["queued", "running"]))
                .first()
            )
            if active:
                print(
                    f"[phishfind] Zaten devam eden tarama var: id={active.id}",
                    file=sys.stderr,
                )
                return 1

            if args.target_id is not None:
                target = db.get(Target, args.target_id)
            else:
                target = db.query(Target).order_by(Target.id.asc()).first()

            if not target:
                print(
                    "[phishfind] Hedef tanımlı değil. Dashboard'dan hedef ekleyin.",
                    file=sys.stderr,
                )
                return 1

            run = ScanRun(
                target_id=target.id,
                trigger=args.trigger,
                status="queued",
                current_stage="queued",
                progress_pct=0,
                message="CLI kuyruğa alındı",
            )
            db.add(run)
            db.commit()
            db.refresh(run)
            scan_run_id = run.id
            print(
                f"[phishfind] Tarama başlıyor: scan_run_id={scan_run_id} target={target.domain}"
            )
        finally:
            db.close()

    run_scan(scan_run_id)

    db = SessionLocal()
    try:
        run = db.get(ScanRun, scan_run_id)
        if run and run.status == "completed":
            print(
                f"[phishfind] Tamamlandı. yeni={run.new_candidates_count} "
                f"süre={run.duration_seconds:.1f}s"
            )
            return 0
        print(
            f"[phishfind] Bitti: status={run.status if run else '?'} "
            f"err={run.error_message if run else ''}",
            file=sys.stderr,
        )
        return 1 if not run or run.status == "failed" else 0
    finally:
        db.close()


if __name__ == "__main__":
    raise SystemExit(main())
