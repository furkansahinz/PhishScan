"""Zenginleştirme orkestrasyonu: DNS + WHOIS/RDAP + VT + AbuseIPDB."""

from __future__ import annotations

import logging
from datetime import datetime, timezone

from sqlalchemy.orm import Session

from app.models import Candidate, EnrichmentResult
from app.services.enrichment.abuseipdb import lookup_ip
from app.services.enrichment.dns_lookup import resolve_a_record
from app.services.enrichment.virustotal import lookup_domain
from app.services.enrichment.whois_rdap import dumps_raw, lookup_registration

logger = logging.getLogger(__name__)


def enrich_candidate(db: Session, candidate: Candidate) -> EnrichmentResult:
    """Tek aday için tüm zenginleştirme adımlarını çalıştırır."""
    errors: list[str] = []

    # 1) DNS
    dns = resolve_a_record(candidate.domain)
    candidate.dns_status = dns["dns_status"]
    candidate.ip_address = dns.get("ip_address")
    candidate.last_checked_at = dns.get("checked_at") or datetime.now(timezone.utc)

    # 2) WHOIS/RDAP
    reg = lookup_registration(candidate.domain)
    if reg.get("created_at"):
        candidate.whois_created_at = reg["created_at"]
    candidate.whois_raw_json = dumps_raw(reg.get("raw"))
    if reg.get("error"):
        errors.append(f"whois:{reg['error']}")

    # 3) VirusTotal
    vt = lookup_domain(candidate.domain)
    if vt.get("error"):
        errors.append(f"vt:{vt['error']}")

    # 4) AbuseIPDB (yalnızca IP varsa)
    abuse: dict = {}
    if candidate.ip_address:
        abuse = lookup_ip(candidate.ip_address)
        if abuse.get("error"):
            errors.append(f"abuse:{abuse['error']}")

    # Enrichment kaydı upsert
    result = candidate.enrichment
    if result is None:
        result = EnrichmentResult(candidate_id=candidate.id)
        db.add(result)

    if not vt.get("skipped"):
        result.vt_malicious = vt.get("malicious")
        result.vt_suspicious = vt.get("suspicious")
        result.vt_harmless = vt.get("harmless")
        result.vt_undetected = vt.get("undetected")
        result.vt_raw_json = dumps_raw(vt.get("raw"))

    if abuse and not abuse.get("skipped"):
        result.abuse_score = abuse.get("abuse_score")
        result.abuse_total_reports = abuse.get("total_reports")
        result.abuse_country_code = abuse.get("country_code")
        result.geo_country = abuse.get("country_code")
        result.abuse_raw_json = dumps_raw(abuse.get("raw"))

    result.error_message = "; ".join(errors) if errors else None
    result.enriched_at = datetime.now(timezone.utc)
    candidate.pipeline_status = "enriched"

    db.commit()
    db.refresh(result)
    db.refresh(candidate)
    return result


def enrich_candidates(db: Session, candidates: list[Candidate]) -> int:
    """Liste halinde zenginleştir; başarılı sayısını döndür."""
    count = 0
    for candidate in candidates:
        try:
            enrich_candidate(db, candidate)
            count += 1
        except Exception as exc:  # noqa: BLE001
            logger.error("Zenginleştirme başarısız domain=%s: %s", candidate.domain, exc)
            candidate.pipeline_status = "error"
            candidate.notes = f"enrichment_error: {exc}"
            db.commit()
    return count
