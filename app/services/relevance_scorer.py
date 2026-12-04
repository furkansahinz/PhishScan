"""Relevance scoring — how strongly a hostname relates to the protected brand.

All inputs are passive: hostname, keywords, already-fetched source evidence,
and optional Gemini/urlscan-search metadata. No requests to the candidate.
"""

from __future__ import annotations

import json
import logging
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any

from sqlalchemy.orm import Session

from app.models import Candidate, RelevanceScore, Target
from app.services.domain_util import (
    brand_tokens,
    decode_idna,
    fold_confusable,
    is_transposition,
    is_vowel_swap,
    levenshtein,
    parse_host,
)
from app.services.source_evidence import (
    candidate_source_records,
    has_threat_feed,
    source_names,
)

logger = logging.getLogger(__name__)

FUZZER_STRUCTURAL = {
    "homoglyph": 96.0,
    "replacement": 88.0,
    "insertion": 86.0,
    "omission": 86.0,
    "transposition": 88.0,
    "vowel-swap": 84.0,
    "hyphenation": 92.0,
    "bitsquatting": 82.0,
    "subdomain": 80.0,
    "repetition": 80.0,
}

SOURCE_STRENGTH = {
    ("openphish", "host"): 90.0,
    ("openphish", "both"): 90.0,
    ("urlhaus", "host"): 88.0,
    ("urlhaus", "both"): 88.0,
    ("openphish", "path"): 42.0,
    ("urlhaus", "path"): 40.0,
    ("dnstwist", None): 76.0,
    ("urlscan_search", None): 52.0,
    ("ct_log", None): 32.0,
}


@dataclass
class RelevanceFeatures:
    """Stored JSON vector so weights can change without dropping candidates."""

    structural: float = 0.0
    source_strength: float = 0.0
    corroboration: float = 0.0
    passive_context: float = 0.0
    gemini_support: float = 0.0
    infix_penalty: float = 0.0
    path_only: bool = False
    buried_only: bool = False
    tld_swap: bool = False
    homoglyph: bool = False
    hyphen_combo: bool = False
    independent_label: bool = False
    punycode: bool = False
    edit_distance: int | None = None
    fuzzer: str | None = None
    match_kind: str = "none"
    source_count: int = 0
    sources: list[str] = field(default_factory=list)
    brand_token_used: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class RelevanceResult:
    score: float
    band: str
    features: RelevanceFeatures
    explanations: list[str]


def compute_relevance(
    *,
    domain: str,
    target_domain: str,
    keywords: list[str] | None = None,
    brand_texts: list[str] | None = None,
    source_records: list[dict[str, Any]] | None = None,
    gemini_brand_match: bool | None = None,
    gemini_confidence: int | None = None,
    whitelisted: bool = False,
    hostile: bool = False,
) -> RelevanceResult:
    records = list(source_records or [])
    tokens = brand_tokens(target_domain, keywords, brand_texts)
    parsed = parse_host(domain)
    target_parsed = parse_host(target_domain)
    feats = RelevanceFeatures(
        sources=source_names(records),
        source_count=len(source_names(records)),
        punycode=parsed.is_punycode,
    )
    explanations: list[str] = []

    structural, kind, token_used, extra = _structural(parsed, target_parsed, tokens, records)
    feats.structural = structural
    feats.match_kind = kind
    feats.brand_token_used = token_used
    feats.tld_swap = extra.get("tld_swap", False)
    feats.homoglyph = extra.get("homoglyph", False)
    feats.hyphen_combo = extra.get("hyphen_combo", False)
    feats.independent_label = extra.get("independent_label", False)
    feats.buried_only = extra.get("buried_only", False)
    feats.path_only = extra.get("path_only", False)
    feats.edit_distance = extra.get("edit_distance")
    feats.fuzzer = extra.get("fuzzer")
    feats.infix_penalty = extra.get("infix_penalty", 0.0)
    if kind != "none":
        explanations.append(f"Yapısal eşleşme: {kind}" + (f" ({token_used})" if token_used else ""))

    feats.source_strength = _source_strength(records)
    if feats.source_strength:
        explanations.append(f"Kaynak gücü {feats.source_strength:.0f} ({', '.join(feats.sources) or '—'})")

    feats.corroboration = _corroboration(feats.source_count)
    if feats.source_count > 1:
        explanations.append(f"{feats.source_count} bağımsız kaynak")

    feats.passive_context = _passive_context(records, tokens)
    if feats.passive_context:
        explanations.append(f"Pasif sağlayıcı kanıtı {feats.passive_context:.0f}")

    feats.gemini_support = _gemini_support(gemini_brand_match, gemini_confidence)
    if feats.gemini_support >= 60:
        explanations.append("Gemini marka taklidi (destekleyici)")
    elif gemini_brand_match is False and (gemini_confidence or 0) >= 70:
        explanations.append("Gemini marka eşleşmesini reddetti")

    score = (
        feats.structural * 0.55
        + feats.source_strength * 0.18
        + feats.corroboration * 0.15
        + feats.passive_context * 0.07
        + feats.gemini_support * 0.05
    )

    # Strong structural lookalikes are high relevance regardless of a weak source.
    if feats.structural >= 90:
        score = max(score, 82.0)
    elif feats.structural >= 84:
        score = max(score, 74.0)

    if feats.buried_only:
        score = min(score, 32.0)
        explanations.append("Marka ilgisiz uzun etiketin içinde — düşük relevans")
    if feats.path_only and feats.structural < 40:
        score = min(max(score, 24.0), 46.0)
        explanations.append("Marka yalnızca URL yolunda")

    score = round(min(100.0, max(0.0, score)), 1)
    band = compute_priority_band(
        relevance=score,
        hostile=hostile,
        whitelisted=whitelisted,
    )
    return RelevanceResult(score=score, band=band, features=feats, explanations=explanations)


def compute_priority_band(*, relevance: float, hostile: bool, whitelisted: bool) -> str:
    if whitelisted:
        return "P3"
    if relevance >= 70 and hostile:
        return "P0"
    if relevance >= 70:
        return "P1"
    return "P2"


def collect_hostile_signals(
    *,
    source_records: list[dict[str, Any]],
    dns_status: str | None = None,
    vt_malicious: int | None = None,
    abuse_score: int | None = None,
    gemini_brand_match: bool | None = None,
    gemini_confidence: int | None = None,
    relevance: float = 0.0,
    urlscan_verdict_malicious: bool | None = None,
) -> dict[str, bool]:
    """Hostile evidence for P0 / critical — Gemini alone is never enough."""
    records = source_records
    feed_host = has_threat_feed(records, host_only=True)
    feed_any = has_threat_feed(records, host_only=False)
    vt = int(vt_malicious or 0) > 0
    abuse = int(abuse_score or 0) >= 50
    passive_verdict = bool(urlscan_verdict_malicious) or _urlscan_verdict(records)
    gemini_ok = bool(gemini_brand_match) and int(gemini_confidence or 0) >= 70
    supporting = feed_any or vt or abuse or passive_verdict
    live_lookalike = relevance >= 75 and dns_status == "resolving"
    gemini_supported = gemini_ok and (supporting or live_lookalike)
    return {
        "threat_feed_host": feed_host,
        "threat_feed": feed_any,
        "vt": vt,
        "abuse": abuse,
        "urlscan_verdict": passive_verdict,
        "gemini_supported": gemini_supported,
        "any": supporting or gemini_supported,
    }


def score_relevance(db: Session, candidate: Candidate, target: Target | None = None) -> RelevanceScore:
    target = target or candidate.target
    if target is None:
        target = db.get(Target, candidate.target_id)
    keywords = _json_list(target.keywords_json if target else None)
    brand_texts = _json_list(target.brand_texts_json if target else None)
    records = candidate_source_records(candidate)
    g = candidate.gemini
    e = candidate.enrichment
    hostile = collect_hostile_signals(
        source_records=records,
        dns_status=candidate.dns_status,
        vt_malicious=e.vt_malicious if e else None,
        abuse_score=e.abuse_score if e else None,
        gemini_brand_match=g.brand_match if g else None,
        gemini_confidence=g.confidence if g else None,
        relevance=0.0,
        urlscan_verdict_malicious=_urlscan_verdict(records),
    )["any"]
    # First pass without using relevance in hostile (avoid cycle); gemini+live uses 0.
    result = compute_relevance(
        domain=candidate.domain,
        target_domain=target.domain if target else candidate.domain,
        keywords=keywords,
        brand_texts=brand_texts,
        source_records=records,
        gemini_brand_match=g.brand_match if g else None,
        gemini_confidence=g.confidence if g else None,
        whitelisted=candidate.pipeline_status == "skipped_whitelist",
        hostile=hostile,
    )
    # Recompute hostile with actual relevance so Gemini+live lookalike can become P0.
    hostile = collect_hostile_signals(
        source_records=records,
        dns_status=candidate.dns_status,
        vt_malicious=e.vt_malicious if e else None,
        abuse_score=e.abuse_score if e else None,
        gemini_brand_match=g.brand_match if g else None,
        gemini_confidence=g.confidence if g else None,
        relevance=result.score,
        urlscan_verdict_malicious=_urlscan_verdict(records),
    )["any"]
    result.band = compute_priority_band(
        relevance=result.score,
        hostile=hostile,
        whitelisted=candidate.pipeline_status == "skipped_whitelist",
    )

    row = candidate.relevance
    if row is None:
        row = RelevanceScore(candidate_id=candidate.id)
        db.add(row)
    row.total_score = result.score
    row.band = result.band
    row.features_json = json.dumps(result.features.as_dict(), ensure_ascii=False)
    row.explanation_json = json.dumps(result.explanations, ensure_ascii=False)
    row.scored_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(row)
    return row


def _structural(
    parsed,
    target_parsed,
    tokens: list[str],
    records: list[dict[str, Any]],
) -> tuple[float, str, str | None, dict[str, Any]]:
    extra: dict[str, Any] = {}
    best = 0.0
    kind = "none"
    used: str | None = None

    fuzzer = _fuzzer_from_records(records)
    extra["fuzzer"] = fuzzer
    if fuzzer and fuzzer in FUZZER_STRUCTURAL:
        best = FUZZER_STRUCTURAL[fuzzer]
        kind = f"dnstwist:{fuzzer}"
        if fuzzer == "homoglyph":
            extra["homoglyph"] = True

    cand_name = parsed.name
    if (
        cand_name
        and target_parsed.name
        and fold_confusable(cand_name) == fold_confusable(target_parsed.name)
        and parsed.public_suffix != target_parsed.public_suffix
        and parsed.etld1 != target_parsed.etld1
    ):
        extra["tld_swap"] = True
        best, kind, used = 94.0, "tld_swap", target_parsed.name

    hyphen_hit = False
    independent = False
    buried = False
    prefix = False

    labels_and_tokens = list(dict.fromkeys([*parsed.tokens, *parsed.labels, parsed.name]))

    for tok in tokens:
        if len(tok) < 3:
            continue
        folded_tok = fold_confusable(tok)
        for lab in labels_and_tokens:
            if not lab or lab in {"www", "com", "net", "org", "tr", "io", "co"}:
                continue
            folded_lab = fold_confusable(lab)

            if lab == tok or folded_lab == folded_tok:
                independent = True
                # hyphenated host has multiple tokens; exact token match is hyphen combo
                if "-" in parsed.unicode or "_" in parsed.unicode:
                    hyphen_hit = True
                    extra["hyphen_combo"] = True
                extra["independent_label"] = True
                score = 96.0 if hyphen_hit else 93.0
                if parsed.is_punycode or (folded_lab == folded_tok and lab != tok):
                    extra["homoglyph"] = True
                    extra["punycode"] = parsed.is_punycode
                    score = max(score, 96.0)
                    kind_now = "homoglyph"
                else:
                    kind_now = "hyphen_combo" if hyphen_hit else "independent_label"
                if score >= best:
                    best = score
                    kind = kind_now
                    used = tok
                continue

            if lab.startswith(tok) and len(lab) <= len(tok) + 12:
                prefix = True
                score = 80.0 if len(lab) - len(tok) <= 8 else 68.0
                if score > best:
                    best, kind, used = score, "prefix_label", tok
            elif lab.endswith(tok) and len(lab) <= len(tok) + 8:
                score = 80.0
                if score > best:
                    best, kind, used = score, "suffix_label", tok

            if tok in lab and not lab.startswith(tok) and not lab.endswith(tok) and len(lab) > len(tok) + 2:
                buried = True
                extra["infix_penalty"] = 40.0
                score = 22.0
                if score > best:
                    best, kind, used = score, "buried_infix", tok

            dist = levenshtein(folded_lab, folded_tok)
            extra["edit_distance"] = dist if extra.get("edit_distance") is None else min(extra["edit_distance"], dist)
            max_len = max(len(lab), len(tok))
            if max_len >= 4 and dist == 1 and abs(len(lab) - len(tok)) <= 2:
                if is_transposition(folded_lab, folded_tok):
                    score, k = 88.0, "transposition"
                elif is_vowel_swap(folded_lab, folded_tok):
                    score, k = 84.0, "vowel_swap"
                elif len(lab) > len(tok):
                    score, k = 86.0, "insertion"
                elif len(lab) < len(tok):
                    score, k = 86.0, "omission"
                else:
                    score, k = 88.0, "replacement"
                if score > best:
                    best, kind, used = score, k, tok
                    extra["homoglyph"] = extra.get("homoglyph", False)
            elif max_len >= 5 and dist == 2 and abs(len(lab) - len(tok)) <= 2:
                if 72.0 > best:
                    best, kind, used = 72.0, "edit_distance_2", tok

            if folded_lab == folded_tok and lab != tok:
                extra["homoglyph"] = True
                if 96.0 >= best:
                    best, kind, used = 96.0, "homoglyph", tok

        # hyphen prefix/suffix on full hyphenated left part: examplebrand-login
        left = parsed.etld1.split(".")[0] if parsed.etld1 else parsed.unicode.split(".")[0]
        if tok in left.split("-") or tok in left.split("_"):
            hyphen_hit = True
            extra["hyphen_combo"] = True
            extra["independent_label"] = True
            if 92.0 > best:
                best, kind, used = 92.0, "hyphen_combo", tok

    path_only = _path_only(records, best)
    extra["path_only"] = path_only
    extra["buried_only"] = bool(buried and not independent and not hyphen_hit and not prefix and best <= 28)

    if path_only and best < 20:
        best, kind = 18.0, "path_only"

    if extra.get("homoglyph") and parsed.is_punycode:
        explanations_kind = "punycode_homoglyph"
        if 96.0 >= best:
            best, kind = 96.0, explanations_kind

    return best, kind, used, extra


def _source_strength(records: list[dict[str, Any]]) -> float:
    best = 0.0
    for rec in records:
        src = rec.get("source")
        locus = rec.get("match_locus")
        key = (src, locus if locus in {"host", "path", "both"} else None)
        if key in SOURCE_STRENGTH:
            best = max(best, SOURCE_STRENGTH[key])
        elif src in {"openphish", "urlhaus"}:
            best = max(best, 70.0 if locus != "path" else 42.0)
        elif src == "dnstwist":
            best = max(best, SOURCE_STRENGTH[("dnstwist", None)])
        elif src == "urlscan_search":
            best = max(best, SOURCE_STRENGTH[("urlscan_search", None)])
        elif src == "ct_log":
            best = max(best, SOURCE_STRENGTH[("ct_log", None)])
    return best


def _corroboration(n: int) -> float:
    if n <= 0:
        return 0.0
    if n == 1:
        return 18.0
    if n == 2:
        return 62.0
    if n == 3:
        return 85.0
    return 100.0


def _passive_context(records: list[dict[str, Any]], tokens: list[str]) -> float:
    score = 0.0
    for rec in records:
        ev = rec.get("evidence") or {}
        if not isinstance(ev, dict):
            continue
        title = str(ev.get("page_title") or "").lower()
        if title and any(t in title.replace(" ", "") for t in tokens if len(t) >= 4):
            score = max(score, 70.0)
        if ev.get("verdict_malicious") is True:
            score = max(score, 45.0)
        if ev.get("issuer") or ev.get("not_before"):
            score = max(score, 20.0)
        sans = ev.get("related_sans") or []
        if isinstance(sans, list) and len(sans) >= 2:
            score = max(score, 28.0)
    return score


def _gemini_support(match: bool | None, conf: int | None) -> float:
    if match is True:
        c = int(conf or 0)
        return float(min(100.0, max(40.0, 40.0 + c * 0.5)))
    if match is False and int(conf or 0) >= 70:
        return 0.0
    return 0.0


def _fuzzer_from_records(records: list[dict[str, Any]]) -> str | None:
    for rec in records:
        f = rec.get("fuzzer")
        if f:
            return str(f)
        detail = str(rec.get("source_detail") or "")
        if detail.startswith("fuzzer:"):
            return detail.split(":", 1)[-1]
    return None


def _path_only(records: list[dict[str, Any]], structural: float) -> bool:
    if structural >= 40:
        return False
    loci = [r.get("match_locus") for r in records]
    if any(x in {"host", "both"} for x in loci):
        return False
    return any(x == "path" for x in loci)


def _urlscan_verdict(records: list[dict[str, Any]]) -> bool:
    for rec in records:
        ev = rec.get("evidence") or {}
        if isinstance(ev, dict) and ev.get("verdict_malicious") is True:
            return True
    return False


def _json_list(raw: str | None) -> list[str]:
    if not raw:
        return []
    try:
        data = json.loads(raw)
        if isinstance(data, list):
            return [str(x) for x in data]
    except json.JSONDecodeError:
        pass
    return []
