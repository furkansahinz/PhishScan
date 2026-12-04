"""Malice scoring — likelihood a candidate is hostile.

Independent of brand similarity. Source enum is not a malice proxy.
Gemini can support a high score but cannot alone force Critical.
"""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone

from sqlalchemy.orm import Session

from app.models import Candidate, RiskScore
from app.services.relevance_scorer import collect_hostile_signals, compute_priority_band, score_relevance
from app.services.source_evidence import candidate_source_records, has_threat_feed

logger = logging.getLogger(__name__)

GEMINI_SUPPORT_CONFIDENCE = 70


def score_candidate(db: Session, candidate: Candidate) -> RiskScore:
    explanations: list[str] = []
    records = candidate_source_records(candidate)
    relevance_score = candidate.relevance.total_score if candidate.relevance else 0.0
    if candidate.relevance is None:
        try:
            rel = score_relevance(db, candidate)
            relevance_score = rel.total_score
        except Exception as exc:  # noqa: BLE001
            logger.debug("Relevance yok, malice devam: %s", exc)

    e = candidate.enrichment
    g = candidate.gemini
    hostile = collect_hostile_signals(
        source_records=records,
        dns_status=candidate.dns_status,
        vt_malicious=e.vt_malicious if e else None,
        abuse_score=e.abuse_score if e else None,
        gemini_brand_match=g.brand_match if g else None,
        gemini_confidence=g.confidence if g else None,
        relevance=relevance_score,
        urlscan_verdict_malicious=_passive_urlscan_malicious(records),
    )

    age_score = _score_age(candidate, relevance_score, explanations)
    threat_score = _score_threat(
        candidate,
        records,
        relevance_score,
        hostile,
        explanations,
    )
    reputation_score = _score_reputation(candidate, relevance_score, explanations)
    gemini_score = _score_gemini(candidate, hostile, explanations)

    total = (
        age_score * 0.20
        + threat_score * 0.30
        + reputation_score * 0.30
        + gemini_score * 0.20
    )

    # Threat-feed host match is proven-enough malice regardless of age.
    if hostile.get("threat_feed_host"):
        total = max(total, 72.0)
        explanations.insert(0, "Tehdit feed'inde host eşleşmesi — malice tabanı yükseltildi")
    elif hostile.get("threat_feed"):
        total = max(total, 55.0)

    if hostile.get("vt") and int((e.vt_malicious if e else 0) or 0) >= 2:
        total = max(total, 70.0)

    # Gemini may boost when supporting signals exist — never a solo Critical.
    if hostile.get("gemini_supported"):
        total = max(total, 68.0)
        explanations.append("Gemini taklit tespiti destekleyici sinyallerle birleşti")
        if hostile.get("threat_feed") or hostile.get("vt"):
            total = max(total, 82.0)

    # Contradictory: Gemini match but nothing else and weak relevance.
    if (
        g
        and g.brand_match
        and not (hostile.get("threat_feed") or hostile.get("vt") or hostile.get("abuse") or hostile.get("urlscan_verdict"))
        and relevance_score < 40
    ):
        total = min(total, 39.0)
        explanations.append("Gemini tek başına ve relevans zayıf — malice sınırlandı")

    total = round(min(100.0, max(0.0, total)), 1)
    risk_level = _level_from_score(total, hostile, candidate.pipeline_status)

    # Critical requires supporting hostile evidence beyond Gemini-only.
    if risk_level == "critical" and not _may_be_critical(hostile):
        risk_level = "high"
        total = min(total, 84.0)
        explanations.append("Critical için Gemini dışında destekleyici kanıt yok — high ile sınırlandı")

    if candidate.pipeline_status == "skipped_whitelist":
        risk_level = "whitelist"
        total = 0.0

    risk = candidate.risk_score
    if risk is None:
        risk = RiskScore(candidate_id=candidate.id)
        db.add(risk)

    risk.total_score = total
    risk.risk_level = risk_level
    risk.age_score = round(age_score, 1)
    risk.match_score = round(threat_score, 1)  # threat evidence (legacy column)
    risk.reputation_score = round(reputation_score, 1)
    risk.gemini_score = round(gemini_score, 1)
    risk.explanation_json = json.dumps(explanations, ensure_ascii=False)
    risk.scored_at = datetime.now(timezone.utc)

    if candidate.pipeline_status not in ("skipped_whitelist", "error"):
        candidate.pipeline_status = "analyzed"

    # Priority band depends on both dimensions.
    if candidate.relevance is not None:
        candidate.relevance.band = compute_priority_band(
            relevance=relevance_score,
            hostile=bool(hostile.get("any")),
            whitelisted=candidate.pipeline_status == "skipped_whitelist",
        )

    db.commit()
    db.refresh(risk)
    return risk


def _may_be_critical(hostile: dict[str, bool]) -> bool:
    return bool(
        hostile.get("threat_feed")
        or hostile.get("vt")
        or hostile.get("abuse")
        or hostile.get("urlscan_verdict")
    )


def _score_age(candidate: Candidate, relevance: float, explanations: list[str]) -> float:
    created = candidate.whois_created_at
    if not created:
        raw = 40.0
        explanations.append("Kayıt tarihi bilinmiyor")
    else:
        if created.tzinfo is None:
            created = created.replace(tzinfo=timezone.utc)
        age_days = (datetime.now(timezone.utc) - created).total_seconds() / 86400.0
        if age_days < 0:
            age_days = 0
        if age_days <= 7:
            explanations.append(f"Domain çok yeni ({age_days:.0f} gün)")
            raw = 95.0
        elif age_days <= 30:
            explanations.append(f"Domain yeni ({age_days:.0f} gün)")
            raw = 75.0
        elif age_days <= 90:
            explanations.append(f"Domain {age_days:.0f} günlük")
            raw = 50.0
        elif age_days <= 365:
            explanations.append(f"Domain {age_days:.0f} günlük")
            raw = 25.0
        else:
            explanations.append(f"Domain görece eski ({age_days:.0f} gün)")
            raw = 10.0

    # Strong lookalikes stay suspicious even when the registration is old.
    if relevance >= 80:
        if raw < 58:
            explanations.append("Güçlü lookalike — yaş skoru tabanı uygulandı")
        raw = max(raw, 58.0)
    elif relevance >= 70:
        raw = max(raw, 42.0)
    return raw


def _score_threat(
    candidate: Candidate,
    records: list[dict],
    relevance: float,
    hostile: dict[str, bool],
    explanations: list[str],
) -> float:
    score = 12.0
    if has_threat_feed(records, host_only=True):
        score = max(score, 92.0)
        explanations.append("OpenPhish/URLhaus host eşleşmesi")
    elif has_threat_feed(records, host_only=False):
        score = max(score, 58.0)
        explanations.append("Tehdit feed'inde path eşleşmesi")

    if hostile.get("urlscan_verdict"):
        score = max(score, 72.0)
        explanations.append("urlscan public verdict: malicious")

    # Live strong lookalike is suspicious, not "safe because old".
    if relevance >= 80 and candidate.dns_status == "resolving":
        score = max(score, 80.0)
        explanations.append("Çözümlenen güçlü lookalike")
    elif relevance >= 80:
        score = max(score, 52.0)
        explanations.append("Güçlü lookalike (DNS pasif)")
    elif relevance >= 70 and candidate.dns_status == "resolving":
        score = max(score, 48.0)

    return min(100.0, score)


def _score_reputation(candidate: Candidate, relevance: float, explanations: list[str]) -> float:
    e = candidate.enrichment
    if not e:
        explanations.append("Reputasyon verisi yok")
        base = 18.0
    else:
        base = 0.0
        vt_mal = e.vt_malicious or 0
        vt_sus = e.vt_suspicious or 0
        if vt_mal > 0:
            base += min(60.0, vt_mal * 15.0)
            explanations.append(f"VirusTotal malicious={vt_mal}")
        if vt_sus > 0:
            base += min(25.0, vt_sus * 8.0)
            explanations.append(f"VirusTotal suspicious={vt_sus}")

        abuse = e.abuse_score or 0
        if abuse >= 50:
            base += 40.0
            explanations.append(f"AbuseIPDB skoru yüksek ({abuse})")
        elif abuse >= 20:
            base += 20.0
            explanations.append(f"AbuseIPDB skoru orta ({abuse})")
        elif abuse > 0:
            base += 5.0

    if candidate.dns_status == "resolving":
        bump = 18.0 if relevance >= 70 else 10.0
        base += bump
        explanations.append("DNS çözümleniyor")
    elif candidate.dns_status == "nxdomain":
        explanations.append("DNS çözümlenmiyor (pasif)")

    return min(100.0, base)


def _score_gemini(candidate: Candidate, hostile: dict[str, bool], explanations: list[str]) -> float:
    g = candidate.gemini
    if not g or g.brand_match is None:
        return 0.0

    conf = g.confidence or 0
    if g.brand_match:
        explanations.append(
            f"Gemini brand_match=true (confidence={conf}) — destekleyici kanıt"
        )
        # Supporting contribution; Critical still requires other signals.
        return float(min(85.0, max(35.0, 30.0 + conf * 0.45)))

    explanations.append(f"Gemini brand_match=false (confidence={conf})")
    return float(max(0.0, 18.0 - conf * 0.15))


def _level_from_score(score: float, hostile: dict[str, bool], pipeline_status: str) -> str:
    if pipeline_status == "skipped_whitelist":
        return "whitelist"
    if score >= 85:
        return "critical"
    if score >= 65:
        return "high"
    if score >= 40:
        return "medium"
    if score >= 20:
        return "low"
    return "info"


def _passive_urlscan_malicious(records: list[dict]) -> bool:
    for rec in records:
        ev = rec.get("evidence") or {}
        if isinstance(ev, dict) and ev.get("verdict_malicious") is True:
            return True
    return False
