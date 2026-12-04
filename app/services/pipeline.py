"""Uçtan uca tarama pipeline — CLI ve dashboard ortak giriş noktası."""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy.orm import Session, joinedload

from app.config import BASE_DIR, get_settings
from app.db import SessionLocal
from app.models import Candidate, GeminiAnalysis, ScanRun, Target, UrlscanResult
from app.services.discovery import run_discovery
from app.services.enrichment import enrich_candidates
from app.services.gemini_client import analyze_brand_impersonation
from app.services.relevance_scorer import score_relevance
from app.services.risk_scorer import score_candidate
from app.services import alerts, urlscan_client

logger = logging.getLogger(__name__)


def _aware(dt: datetime | None) -> datetime | None:
    """SQLite naive datetime'ları UTC aware yap (çıkarma hatasını önler)."""
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _duration_seconds(started_at: datetime | None, finished_at: datetime | None) -> float | None:
    start = _aware(started_at)
    end = _aware(finished_at)
    if start is None or end is None:
        return None
    return (end - start).total_seconds()


def run_scan(scan_run_id: int) -> None:
    """ScanRun kaydını işler; her aşamada progress günceller."""
    db = SessionLocal()
    try:
        run = db.get(ScanRun, scan_run_id)
        if not run:
            logger.error("ScanRun bulunamadı: %s", scan_run_id)
            return
        if run.status == "failed":
            logger.warning("ScanRun zaten failed, çıkılıyor: %s", scan_run_id)
            return

        target = db.get(Target, run.target_id) if run.target_id else None
        if not target:
            _fail(db, run, "Hedef bulunamadı")
            return

        try:
            _run_pipeline(db, run, target, scan_run_id)
        except Exception as exc:  # noqa: BLE001 — bitiş commit'i kaçmasın
            logger.exception("Pipeline beklenmeyen hata scan_run_id=%s", scan_run_id)
            # run henüz session'da olabilir; yeniden yükle
            run = db.get(ScanRun, scan_run_id)
            if run and run.status in ("queued", "running"):
                _fail(db, run, f"Beklenmeyen hata: {exc}")
    finally:
        db.close()


def _run_pipeline(db: Session, run: ScanRun, target: Target, scan_run_id: int) -> None:
    run.status = "running"
    run.started_at = datetime.now(timezone.utc)
    _log(db, run, "info", "discovery", f"Tarama başladı — hedef: {target.domain}")
    _progress(db, run, "discovery", 5, "Keşif başlıyor (urlscan → feed → dnstwist → crt.sh)")

    # 1) Keşif
    updated_candidates: list = []
    try:
        _t0 = __import__("time").time()

        def _disc_progress(level: str, msg: str) -> None:
            run.message = msg
            # Keşif alt adımlarında yüzdeyi ilerlet (crt.sh en sonda)
            low = msg.lower()
            if "urlscan search bitti" in low:
                run.progress_pct = 12
            elif "feed bitti" in low:
                run.progress_pct = 14
            elif "dnstwist bitti" in low:
                run.progress_pct = 16
            elif "crt.sh başlıyor" in low or "crt.sh ct" in low:
                run.progress_pct = 18
            elif "keşif tamam" in low:
                run.progress_pct = 22
            _log(db, run, level, "discovery", msg)

        discovery = run_discovery(db, target, on_progress=_disc_progress)
        new_candidates = discovery.candidates
        updated_candidates = discovery.updated
        run.new_candidates_count = len(new_candidates)
        _progress(db, run, "enrichment", 25, discovery.summary_text())
    except Exception as exc:  # noqa: BLE001
        _fail(db, run, f"Keşif hatası: {exc}")
        return

    # 2) Zenginleştirme
    to_enrich = list(new_candidates) if new_candidates else []
    if not to_enrich:
        to_enrich = (
            db.query(Candidate)
            .filter(
                Candidate.target_id == target.id,
                Candidate.pipeline_status == "pending",
            )
            .all()
        )
    _log(db, run, "info", "enrichment", f"Zenginleştirme başlıyor — {len(to_enrich)} aday")
    try:
        if to_enrich:
            enriched_n = enrich_candidates(db, to_enrich)
        else:
            enriched_n = 0
        run.enriched_count = enriched_n
        resolving = sum(1 for c in to_enrich if c.dns_status == "resolving")
        _log(
            db,
            run,
            "info",
            "enrichment",
            f"Tamam: {enriched_n} zenginleştirildi, DNS resolving={resolving}",
        )
        _progress(db, run, "enrichment", 45, f"Zenginleştirme: {enriched_n} (canlı DNS: {resolving})")
    except Exception as exc:  # noqa: BLE001
        _fail(db, run, f"Zenginleştirme hatası: {exc}")
        return

    # 3) URLScan — pasif: mevcut search kanıtını bağla; asla POST /scan/
    _log(db, run, "info", "urlscan", "URLScan submit kapalı — yalnızca mevcut sonuçlar")
    attach_pool = list(to_enrich) + list(updated_candidates)
    attached_n = 0
    for cand in attach_pool:
        try:
            if _attach_passive_urlscan(db, cand):
                attached_n += 1
        except Exception as exc:  # noqa: BLE001
            logger.debug("Pasif urlscan bağlama %s: %s", cand.domain, exc)
    run.scanned_count = 0
    _progress(
        db,
        run,
        "gemini",
        65,
        f"URLScan submit yok (pasif kanıt bağlandı: {attached_n})",
    )

    # 4) Gemini — bu turda urlscan olanlar + önceki error/skipped/eksik analizler
    brand_texts = json.loads(target.brand_texts_json or "[]")
    logo_bytes = _load_logo_bytes(target.logo_reference_path)
    analyzed_n = 0
    gemini_pool = (
        db.query(Candidate)
        .options(
            joinedload(Candidate.urlscan),
            joinedload(Candidate.gemini),
        )
        .filter(
            Candidate.target_id == target.id,
            Candidate.dns_status == "resolving",
            Candidate.pipeline_status != "skipped_whitelist",
        )
        .all()
    )
    gemini_targets = []
    for c in gemini_pool:
        if not c.urlscan or c.urlscan.status != "completed":
            continue
        g = c.gemini
        needs = (
            g is None
            or g.status in ("error", "skipped", "pending")
            or g.brand_match is None
        )
        if needs:
            gemini_targets.append(c)
    MAX_GEMINI_PER_RUN = 40
    gemini_targets = gemini_targets[:MAX_GEMINI_PER_RUN]
    _log(
        db,
        run,
        "info",
        "gemini",
        f"Marka analizi — {len(gemini_targets)} aday (model={get_settings().gemini_model})",
    )
    for cand in gemini_targets:
        try:
            _log(db, run, "info", "gemini", f"Analiz: {cand.domain}")
            _run_gemini(db, cand, target, brand_texts, logo_bytes)
            analyzed_n += 1
            db.refresh(cand, attribute_names=["gemini"])
            try:
                score_relevance(db, cand, target)
            except Exception as exc:  # noqa: BLE001
                logger.debug("Gemini sonrası relevance: %s", exc)
            g = cand.gemini
            if g and g.error_message:
                _log(db, run, "warn", "gemini", f"{cand.domain}: {g.error_message}")
            elif g:
                _log(
                    db,
                    run,
                    "info",
                    "gemini",
                    f"{cand.domain}: match={g.brand_match} conf={g.confidence}",
                )
        except Exception as exc:  # noqa: BLE001
            logger.error("Gemini hata %s: %s", cand.domain, exc)
            _log(db, run, "error", "gemini", f"{cand.domain}: {exc}")
    run.analyzed_count = analyzed_n
    _progress(db, run, "scoring", 85, f"Gemini: {analyzed_n}")

    # 5) Risk skorlama — bu turda işlenen + skoru olmayanlar
    scored_ids = {c.id for c in to_enrich} | {c.id for c in updated_candidates}
    unscored = (
        db.query(Candidate.id)
        .outerjoin(Candidate.risk_score)
        .filter(
            Candidate.target_id == target.id,
            Candidate.pipeline_status != "skipped_whitelist",
            Candidate.risk_score == None,  # noqa: E711
        )
        .limit(100)
        .all()
    )
    scored_ids |= {r[0] for r in unscored}
    missing_rel = (
        db.query(Candidate.id)
        .outerjoin(Candidate.relevance)
        .filter(
            Candidate.target_id == target.id,
            Candidate.pipeline_status != "skipped_whitelist",
            Candidate.relevance == None,  # noqa: E711
        )
        .limit(100)
        .all()
    )
    scored_ids |= {r[0] for r in missing_rel}
    if scored_ids:
        wl_ids = {
            row[0]
            for row in db.query(Candidate.id)
            .filter(
                Candidate.id.in_(scored_ids),
                Candidate.pipeline_status == "skipped_whitelist",
            )
            .all()
        }
        scored_ids -= wl_ids
    _log(db, run, "info", "scoring", f"Risk skorlama — {len(scored_ids)} aday")
    for cand in (
        db.query(Candidate)
        .options(
            joinedload(Candidate.enrichment),
            joinedload(Candidate.gemini),
            joinedload(Candidate.risk_score),
            joinedload(Candidate.relevance),
            joinedload(Candidate.target),
        )
        .filter(Candidate.id.in_(scored_ids))
        .all()
        if scored_ids
        else []
    ):
        try:
            risk = score_candidate(db, cand)
            if alerts.notify_candidate(cand, risk):
                _log(
                    db,
                    run,
                    "info",
                    "alert",
                    f"Webhook: {risk.risk_level} {cand.domain}",
                )
        except Exception as exc:  # noqa: BLE001
            logger.error("Skor hata %s: %s", cand.domain, exc)
            _log(db, run, "error", "scoring", f"{cand.domain}: {exc}")

    run.status = "completed"
    run.finished_at = datetime.now(timezone.utc)
    run.duration_seconds = _duration_seconds(run.started_at, run.finished_at)
    _log(
        db,
        run,
        "info",
        "done",
        f"Tamamlandı — yeni={run.new_candidates_count}, urlscan_submit=0, "
        f"gemini={analyzed_n}, süre={run.duration_seconds:.1f}s",
    )
    _progress(
        db,
        run,
        "done",
        100,
        f"Tamamlandı — yeni={run.new_candidates_count} (URLScan submit yok)",
    )
    logger.info("Pipeline tamam: scan_run_id=%s", scan_run_id)


def _attach_passive_urlscan(db: Session, candidate: Candidate) -> bool:
    """Bind an already-known URLScan result. Never POSTs /api/v1/scan/.

    Sources: stored uuid (historical) or uuid from urlscan_search evidence.
    If neither exists, leave urlscan unset (UI: not_checked).
    """
    row = candidate.urlscan
    if row and row.status == "completed" and row.uuid:
        return False

    payload: dict = {}
    uuid = row.uuid if row else None
    if uuid:
        fetched = urlscan_client.fetch_existing_result(uuid)
        if not fetched.get("data"):
            return False
        signals = urlscan_client.extract_page_signals(fetched["data"])
        payload = {
            "uuid": uuid,
            "result_url": (row.result_url if row else None)
            or f"https://urlscan.io/result/{uuid}/",
            "raw": fetched["data"],
            "status": "completed",
            **signals,
        }
    else:
        payload = urlscan_client.apply_passive_search_evidence(candidate)
        if payload.get("status") == "not_checked" or not payload.get("uuid"):
            return False

    if row is None:
        row = UrlscanResult(candidate_id=candidate.id)
        db.add(row)

    row.uuid = payload.get("uuid") or row.uuid
    row.result_url = payload.get("result_url") or row.result_url
    row.screenshot_url = payload.get("screenshot_url") or row.screenshot_url
    if payload.get("http_status") is not None:
        row.http_status = payload.get("http_status")
    if payload.get("final_url"):
        row.final_url = payload.get("final_url")
    if payload.get("redirect_chain") is not None:
        row.redirect_chain_json = urlscan_client.dumps(payload.get("redirect_chain"))
    if payload.get("page_title"):
        row.page_title = payload.get("page_title")
    if payload.get("page_text"):
        row.page_text = payload.get("page_text")
    if payload.get("raw") is not None:
        row.raw_json = urlscan_client.dumps(payload.get("raw"))
    row.status = payload.get("status") or "completed"
    row.error_message = None
    row.scanned_at = datetime.now(timezone.utc)

    local = urlscan_client.persist_screenshot(row.uuid, row.screenshot_url)
    if local:
        row.screenshot_local_path = local
    db.commit()
    return True


def _run_gemini(
    db: Session,
    candidate: Candidate,
    target: Target,
    brand_texts: list[str],
    logo_bytes: bytes | None,
) -> None:
    settings = get_settings()
    screenshot_bytes = None
    if candidate.urlscan:
        local = urlscan_client.resolve_local_path(candidate.urlscan.screenshot_local_path)
        if local:
            screenshot_bytes = local.read_bytes()
        elif candidate.urlscan.screenshot_url:
            screenshot_bytes = urlscan_client.download_screenshot_bytes(
                candidate.urlscan.screenshot_url
            )
            if screenshot_bytes and candidate.urlscan.uuid:
                path = urlscan_client.persist_screenshot(
                    candidate.urlscan.uuid, candidate.urlscan.screenshot_url
                )
                if path:
                    candidate.urlscan.screenshot_local_path = path
                    db.commit()

    analysis = analyze_brand_impersonation(
        domain=candidate.domain,
        page_title=candidate.urlscan.page_title if candidate.urlscan else None,
        page_text=candidate.urlscan.page_text if candidate.urlscan else None,
        screenshot_bytes=screenshot_bytes,
        brand_texts=brand_texts,
        target_domain=target.domain,
        logo_bytes=logo_bytes,
    )

    row = candidate.gemini
    if row is None:
        row = GeminiAnalysis(candidate_id=candidate.id)
        db.add(row)

    if analysis.get("skipped") or analysis.get("error"):
        row.status = "skipped" if analysis.get("skipped") else "error"
        row.error_message = analysis.get("error")
        row.model_name = settings.gemini_model
        db.commit()
        return

    row.brand_match = analysis.get("brand_match")
    row.confidence = analysis.get("confidence")
    row.matched_elements_json = json.dumps(
        analysis.get("matched_elements") or [], ensure_ascii=False
    )
    row.reasoning = analysis.get("reasoning")
    row.raw_response_json = json.dumps(
        analysis.get("raw_response") or analysis, ensure_ascii=False, default=str
    )
    row.model_name = analysis.get("model_name") or settings.gemini_model
    row.status = "completed"
    row.error_message = None
    row.analyzed_at = datetime.now(timezone.utc)
    db.commit()


def _load_logo_bytes(path: str | None) -> bytes | None:
    if not path:
        return None
    p = Path(path)
    if not p.is_absolute():
        p = BASE_DIR / p
    if not p.exists() or not p.is_file():
        logger.warning("Logo referansı bulunamadı: %s", path)
        return None
    return p.read_bytes()


def _log(
    db: Session,
    run: ScanRun,
    level: str,
    stage: str,
    message: str,
) -> None:
    """Canlı aktivite günlüğüne satır ekler (UI poll eder)."""
    entry = {
        "ts": datetime.now(timezone.utc).isoformat(),
        "level": level,
        "stage": stage,
        "message": message,
    }
    try:
        logs = json.loads(run.log_json) if run.log_json else []
        if not isinstance(logs, list):
            logs = []
    except json.JSONDecodeError:
        logs = []
    logs.append(entry)
    # Aşırı büyümeyi önle
    if len(logs) > 500:
        logs = logs[-500:]
    run.log_json = json.dumps(logs, ensure_ascii=False)
    db.commit()


def _progress(db: Session, run: ScanRun, stage: str, pct: int, message: str) -> None:
    run.current_stage = stage
    run.progress_pct = pct
    run.message = message
    db.commit()


def _fail(db: Session, run: ScanRun, message: str) -> None:
    logger.error("Pipeline fail scan_run_id=%s: %s", run.id, message)
    _log(db, run, "error", run.current_stage or "error", message)
    run.status = "failed"
    run.error_message = message
    run.message = message
    run.finished_at = datetime.now(timezone.utc)
    run.duration_seconds = _duration_seconds(run.started_at, run.finished_at)
    db.commit()
