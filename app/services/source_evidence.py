"""Multi-source evidence merge for a candidate hostname.

Discovery hits may carry one source plus optional additional_sources / evidence.
Later observations are merged; nothing is discarded because another source arrived first.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any

from app.models import Candidate

THREAT_FEED_SOURCES = frozenset({"openphish", "urlhaus"})
SOURCE_RANK = {
    "openphish": 0,
    "urlhaus": 1,
    "dnstwist": 2,
    "urlscan_search": 3,
    "ct_log": 4,
}


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def parse_sources_json(raw: str | None, *, fallback_source: str = "", fallback_detail: str | None = None) -> list[dict[str, Any]]:
    if raw:
        try:
            data = json.loads(raw)
            if isinstance(data, list):
                return [x for x in data if isinstance(x, dict) and x.get("source")]
        except json.JSONDecodeError:
            pass
    if fallback_source:
        rec: dict[str, Any] = {"source": fallback_source}
        if fallback_detail:
            rec["source_detail"] = fallback_detail
        return [rec]
    return []


def source_names(records: list[dict[str, Any]]) -> list[str]:
    seen: list[str] = []
    for rec in records:
        name = str(rec.get("source") or "")
        if name and name not in seen:
            seen.append(name)
    return seen


def _identity(rec: dict[str, Any]) -> tuple[str, str, str]:
    return (
        str(rec.get("source") or ""),
        str(rec.get("url") or rec.get("source_detail") or ""),
        str(rec.get("match_locus") or ""),
    )


def merge_source_records(
    existing: list[dict[str, Any]],
    incoming: list[dict[str, Any]],
    *,
    seen_at: datetime | None = None,
) -> list[dict[str, Any]]:
    """Preserve all distinct source observations; deepen evidence on repeat."""
    ts = (seen_at or utcnow()).isoformat()
    out = [dict(r) for r in existing]
    index = {_identity(r): i for i, r in enumerate(out)}

    for rec in incoming:
        if not rec.get("source"):
            continue
        item = dict(rec)
        item.setdefault("seen_at", ts)
        key = _identity(item)
        if key in index:
            prev = out[index[key]]
            prev_ev = prev.get("evidence") if isinstance(prev.get("evidence"), dict) else {}
            new_ev = item.get("evidence") if isinstance(item.get("evidence"), dict) else {}
            merged_ev = {**prev_ev, **{k: v for k, v in new_ev.items() if v not in (None, "", [], {})}}
            for field in ("source_detail", "url", "match_locus", "fuzzer"):
                if item.get(field) and not prev.get(field):
                    prev[field] = item[field]
            if merged_ev:
                prev["evidence"] = merged_ev
            prev["last_seen_at"] = ts
            continue
        out.append(item)
        index[key] = len(out) - 1
    return out


def hits_to_records(item: dict[str, Any]) -> list[dict[str, Any]]:
    """Flatten a discovery hit (possibly with additional_sources) into records."""
    records: list[dict[str, Any]] = []

    def _one(src: dict[str, Any]) -> dict[str, Any] | None:
        name = src.get("source") or item.get("source")
        if not name:
            return None
        rec: dict[str, Any] = {
            "source": name,
            "source_detail": src.get("source_detail", item.get("source_detail")),
        }
        for key in ("url", "match_locus", "fuzzer"):
            if src.get(key) is not None:
                rec[key] = src[key]
            elif item.get(key) is not None and key not in rec:
                rec[key] = item[key]
        ev = src.get("evidence")
        if ev is None and src is item:
            ev = item.get("evidence")
        if isinstance(ev, dict) and ev:
            rec["evidence"] = ev
        return rec

    primary = _one(item)
    if primary:
        records.append(primary)
    for extra in item.get("additional_sources") or []:
        if isinstance(extra, dict):
            rec = _one(extra)
            if rec:
                records.append(rec)
    return records


def primary_source(records: list[dict[str, Any]]) -> tuple[str, str | None]:
    if not records:
        return "unknown", None
    ranked = sorted(
        records,
        key=lambda r: SOURCE_RANK.get(str(r.get("source")), 50),
    )
    top = ranked[0]
    details = [str(r.get("source_detail")) for r in records if r.get("source_detail")]
    detail = "+".join(dict.fromkeys(details)) if details else None
    if detail and len(detail) > 250:
        detail = detail[:247] + "..."
    return str(top["source"]), detail


def apply_sources_to_candidate(
    candidate: Candidate,
    incoming_item: dict[str, Any],
    *,
    seen_at: datetime | None = None,
) -> bool:
    """Merge incoming discovery evidence. Returns True if sources changed."""
    ts = seen_at or utcnow()
    previous = parse_sources_json(
        candidate.sources_json,
        fallback_source=candidate.source,
        fallback_detail=candidate.source_detail,
    )
    incoming = hits_to_records(incoming_item)
    merged = merge_source_records(previous, incoming, seen_at=ts)
    changed = json.dumps(previous, sort_keys=True, default=str) != json.dumps(
        merged, sort_keys=True, default=str
    )
    candidate.sources_json = json.dumps(merged, ensure_ascii=False, default=str)
    src, detail = primary_source(merged)
    candidate.source = src
    candidate.source_detail = detail
    candidate.last_seen_at = ts
    return changed


def candidate_source_records(candidate: Candidate) -> list[dict[str, Any]]:
    return parse_sources_json(
        candidate.sources_json,
        fallback_source=candidate.source,
        fallback_detail=candidate.source_detail,
    )


def has_threat_feed(records: list[dict[str, Any]], *, host_only: bool = False) -> bool:
    for rec in records:
        if rec.get("source") not in THREAT_FEED_SOURCES:
            continue
        if host_only and rec.get("match_locus") == "path":
            continue
        return True
    return False


def dumps_sources(records: list[dict[str, Any]]) -> str:
    return json.dumps(records, ensure_ascii=False, default=str)
