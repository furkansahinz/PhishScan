"""DNS A/AAAA çözümleme — aday siteye HTTP yok."""

from __future__ import annotations

import logging
from datetime import datetime, timezone

logger = logging.getLogger(__name__)


def resolve_a_record(domain: str) -> dict:
    """Domain için A kaydı çözümler.

    Dönüş: {dns_status, ip_address, checked_at}
    dns_status: resolving | nxdomain | timeout | noanswer | error
    """
    checked_at = datetime.now(timezone.utc)
    try:
        import dns.exception
        import dns.resolver

        resolver = dns.resolver.Resolver()
        resolver.lifetime = 5.0
        resolver.timeout = 3.0

        try:
            answers = resolver.resolve(domain, "A")
            ips = [rdata.to_text() for rdata in answers]
            return {
                "dns_status": "resolving",
                "ip_address": ips[0] if ips else None,
                "all_ips": ips,
                "checked_at": checked_at,
            }
        except dns.resolver.NXDOMAIN:
            return {
                "dns_status": "nxdomain",
                "ip_address": None,
                "all_ips": [],
                "checked_at": checked_at,
            }
        except dns.resolver.NoAnswer:
            # A yok, AAAA dene
            try:
                answers = resolver.resolve(domain, "AAAA")
                ips = [rdata.to_text() for rdata in answers]
                return {
                    "dns_status": "resolving",
                    "ip_address": ips[0] if ips else None,
                    "all_ips": ips,
                    "checked_at": checked_at,
                }
            except Exception:  # noqa: BLE001
                return {
                    "dns_status": "noanswer",
                    "ip_address": None,
                    "all_ips": [],
                    "checked_at": checked_at,
                }
        except dns.exception.Timeout:
            return {
                "dns_status": "timeout",
                "ip_address": None,
                "all_ips": [],
                "checked_at": checked_at,
            }
        except dns.resolver.NoNameservers:
            return {
                "dns_status": "error",
                "ip_address": None,
                "all_ips": [],
                "checked_at": checked_at,
            }
    except Exception as exc:  # noqa: BLE001
        logger.error("DNS çözümleme hatası domain=%s: %s", domain, exc)
        return {
            "dns_status": "error",
            "ip_address": None,
            "all_ips": [],
            "checked_at": checked_at,
            "error": str(exc),
        }
