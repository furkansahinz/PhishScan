"""ORM model exports — init_db için import noktası."""

from app.models.candidate import Candidate
from app.models.enrichment import EnrichmentResult
from app.models.gemini import GeminiAnalysis
from app.models.relevance import RelevanceScore
from app.models.risk import RiskScore
from app.models.scan_run import ScanRun
from app.models.target import Target
from app.models.urlscan import UrlscanResult
from app.models.whitelist import WhitelistEntry

__all__ = [
    "Target",
    "Candidate",
    "EnrichmentResult",
    "UrlscanResult",
    "GeminiAnalysis",
    "RelevanceScore",
    "RiskScore",
    "WhitelistEntry",
    "ScanRun",
]
