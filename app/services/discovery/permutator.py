"""dnstwist tabanlı typosquatting / homoglyph permütasyon keşfi."""

from __future__ import annotations

import logging
from concurrent.futures import ThreadPoolExecutor, as_completed, TimeoutError as FuturesTimeout

logger = logging.getLogger(__name__)

_DNS_WORKERS = 24
# Tüm fuzzers binlerce domain üretir; phishing için en faydalı olanlar
_PREFERRED_FUZZERS = {
    "homoglyph",
    "hyphenation",
    "insertion",
    "omission",
    "repetition",
    "replacement",
    "subdomain",
    "transposition",
    "vowel-swap",
    "bitsquatting",
}
MAX_DNS_CHECKS = 800
DNS_BATCH_TIMEOUT_SEC = 180  # tüm DNS turu için üst süre


def discover_from_dnstwist(
    target_domain: str,
    max_workers: int = _DNS_WORKERS,
    max_checks: int = MAX_DNS_CHECKS,
) -> list[dict[str, str]]:
    """Hedef domain için dnstwist permütasyonları; DNS'te kayıtlı olanları döndürür.

    dnstwist HTTP/banner özelliklerini bilerek kullanmıyoruz (opsec).
    """
    target_domain = target_domain.strip().lower().rstrip(".")
    if not target_domain:
        return []

    try:
        import dnstwist
    except ImportError:
        logger.error("dnstwist yüklü değil")
        return []

    try:
        fuzzer = dnstwist.Fuzzer(target_domain)
        fuzzer.generate()
        permutations = list(fuzzer.domains) if fuzzer.domains else []
    except Exception as exc:  # noqa: BLE001
        logger.error("dnstwist generate hatası: %s", exc)
        return []

    candidates: dict[str, str] = {}
    for item in permutations:
        domain = (item.get("domain") or "").lower().rstrip(".")
        fuzzer_type = str(item.get("fuzzer") or "unknown")
        if not domain or domain == target_domain:
            continue
        if fuzzer_type not in _PREFERRED_FUZZERS:
            continue
        candidates[domain] = fuzzer_type

    # Homoglyph / replacement öncelikli kırpma
    if len(candidates) > max_checks:
        prioritized = sorted(
            candidates.items(),
            key=lambda kv: (0 if kv[1] in ("homoglyph", "replacement", "omission") else 1, kv[0]),
        )
        candidates = dict(prioritized[:max_checks])
        logger.info("dnstwist kırpıldı: max_checks=%d", max_checks)

    logger.info(
        "dnstwist: target=%s checks=%d DNS başlıyor (timeout=%ds)",
        target_domain,
        len(candidates),
        DNS_BATCH_TIMEOUT_SEC,
    )

    registered: list[dict[str, str]] = []
    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        future_map = {
            pool.submit(_has_dns_record, domain): domain for domain in candidates
        }
        try:
            for future in as_completed(future_map, timeout=DNS_BATCH_TIMEOUT_SEC):
                domain = future_map[future]
                try:
                    if future.result():
                        registered.append(
                            {
                                "domain": domain,
                                "source": "dnstwist",
                                "source_detail": f"fuzzer:{candidates[domain]}",
                                "fuzzer": candidates[domain],
                                "match_locus": "host",
                            }
                        )
                except Exception as exc:  # noqa: BLE001
                    logger.debug("DNS future hata domain=%s: %s", domain, exc)
        except FuturesTimeout:
            logger.warning(
                "dnstwist DNS zaman aşımı (%ds) — kısmi sonuç: %d",
                DNS_BATCH_TIMEOUT_SEC,
                len(registered),
            )
            for fut in future_map:
                fut.cancel()

    logger.info("dnstwist: target=%s registered=%d", target_domain, len(registered))
    return registered


def _has_dns_record(domain: str) -> bool:
    """A / AAAA / NS kaydı var mı."""
    try:
        import dns.exception
        import dns.resolver

        resolver = dns.resolver.Resolver()
        resolver.lifetime = 2.0
        resolver.timeout = 1.5
        for rdtype in ("A", "AAAA"):
            try:
                resolver.resolve(domain, rdtype)
                return True
            except (
                dns.resolver.NXDOMAIN,
                dns.resolver.NoAnswer,
                dns.resolver.NoNameservers,
                dns.exception.Timeout,
            ):
                continue
        return False
    except Exception as exc:  # noqa: BLE001
        logger.debug("DNS kontrol hatası domain=%s: %s", domain, exc)
        return False
