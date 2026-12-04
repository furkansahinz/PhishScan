"""Two-dimensional scoring: relevance vs malice, priority bands, source merge."""

from __future__ import annotations

import unittest
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

from app.services.domain_util import fold_confusable, split_etld1
from app.services.relevance_scorer import (
    compute_priority_band,
    compute_relevance,
    collect_hostile_signals,
)
from app.services.risk_scorer import (
    _level_from_score,
    _may_be_critical,
    _score_age,
    _score_gemini,
    _score_threat,
)
from app.services.source_evidence import merge_source_records, primary_source, source_names


TARGET = "examplebrand.com.tr"
KEYWORDS = ["examplebrand", "samplebrand"]
BRAND = ["EXAMPLE"]


def rel(domain, sources=None, **kwargs):
    return compute_relevance(
        domain=domain,
        target_domain=TARGET,
        keywords=KEYWORDS,
        brand_texts=BRAND,
        source_records=sources or [],
        **kwargs,
    )


def sort_key(row):
    order = {"P0": 0, "P1": 1, "P2": 2, "P3": 3}
    return (
        order.get(row["band"], 2),
        -float(row["malice"]),
        -float(row["relevance"]),
        row.get("first_seen") or "",
    )


class DomainUtilTests(unittest.TestCase):
    def test_etld1_com_tr(self):
        etld1, suffix, name = split_etld1("login.examplebrand.com.tr")
        self.assertEqual(etld1, "examplebrand.com.tr")
        self.assertEqual(suffix, "com.tr")
        self.assertEqual(name, "examplebrand")

    def test_idna_confusable_fold(self):
        self.assertEqual(fold_confusable("еxаmplebrand"), fold_confusable("examplebrand"))


class RelevanceCaseTests(unittest.TestCase):
    def test_1_hyphenated_brand_lookalike(self):
        r = rel("examplebrand-login.com", [{"source": "dnstwist", "fuzzer": "hyphenation"}])
        self.assertGreaterEqual(r.score, 80)
        self.assertIn(r.band, ("P0", "P1"))
        self.assertTrue(r.features.hyphen_combo or r.features.independent_label)

    def test_2_prefix_hyphen_lookalike(self):
        r = rel("secure-examplebrand.com", [{"source": "ct_log"}])
        self.assertGreaterEqual(r.score, 80)
        self.assertEqual(r.band, "P1")

    def test_3_homoglyph(self):
        r = rel("ingbаnk.com", [{"source": "dnstwist", "fuzzer": "homoglyph"}])  # cyrillic a
        self.assertGreaterEqual(r.score, 80)
        self.assertTrue(r.features.homoglyph or r.features.fuzzer == "homoglyph")

    def test_4_tld_swap(self):
        r = rel("examplebrand.com", [{"source": "ct_log"}])
        self.assertGreaterEqual(r.score, 74)
        self.assertTrue(r.features.tld_swap)
        self.assertEqual(r.band, "P1")

    def test_5_brand_buried_in_unrelated_word(self):
        r = rel("sprexamplebranding-unrelated.com", [{"source": "ct_log"}])
        self.assertLess(r.score, 40)
        self.assertTrue(r.features.buried_only)
        self.assertEqual(r.band, "P2")

    def test_6_brand_only_in_url_path(self):
        r = rel(
            "unrelated-cdn.net",
            [{"source": "openphish", "match_locus": "path", "url": "https://unrelated-cdn.net/examplebrand-login"}],
        )
        self.assertLess(r.score, 70)
        self.assertGreaterEqual(r.score, 20)
        self.assertTrue(r.features.path_only)
        self.assertEqual(r.band, "P2")

    def test_7_ct_only_weak(self):
        r = rel("sprexamplebranding-unrelated.com", [{"source": "ct_log"}])
        self.assertEqual(r.band, "P2")
        self.assertLess(r.features.source_strength, 50)

    def test_8_openphish_urlhaus_host(self):
        sources = [
            {"source": "openphish", "match_locus": "host", "url": "https://examplebrand-login.com/"},
            {"source": "urlhaus", "match_locus": "host", "url": "https://examplebrand-login.com/a"},
        ]
        r = rel("examplebrand-login.com", sources, hostile=True)
        self.assertGreaterEqual(r.score, 80)
        self.assertGreaterEqual(r.features.source_count, 2)
        self.assertEqual(r.band, "P0")

    def test_9_multiple_source_corroboration(self):
        sources = [
            {"source": "ct_log"},
            {"source": "urlscan_search", "match_locus": "host"},
            {"source": "dnstwist", "fuzzer": "omission"},
        ]
        r = rel("examplebrandk.com", sources)
        self.assertGreaterEqual(r.features.corroboration, 80)
        self.assertGreaterEqual(r.features.source_count, 3)

    def test_12_whitelisted(self):
        r = rel("examplebrand-login.com", [{"source": "openphish", "match_locus": "host"}], whitelisted=True, hostile=True)
        self.assertEqual(r.band, "P3")


class MaliceCaseTests(unittest.TestCase):
    def test_10_old_but_strong_lookalike_not_low(self):
        cand = SimpleNamespace(
            whois_created_at=datetime.now(timezone.utc) - timedelta(days=800),
            dns_status="resolving",
        )
        age_notes = []
        age = _score_age(cand, relevance=88.0, explanations=age_notes)
        self.assertGreaterEqual(age, 58)
        threat = _score_threat(cand, [{"source": "dnstwist", "fuzzer": "homoglyph"}], 88.0, {}, [])
        self.assertGreaterEqual(threat, 70)
        total = age * 0.20 + threat * 0.30 + 20 * 0.30 + 0.0
        self.assertGreaterEqual(total, 40)
        self.assertNotEqual(_level_from_score(total, {}, "analyzed"), "low")
        self.assertNotEqual(_level_from_score(total, {}, "analyzed"), "info")

    def test_11_new_unrelated_ct_not_p0(self):
        r = rel("sprexamplebranding-unrelated.com", [{"source": "ct_log"}])
        self.assertEqual(r.band, "P2")
        cand = SimpleNamespace(
            whois_created_at=datetime.now(timezone.utc) - timedelta(days=3),
            dns_status="resolving",
        )
        age = _score_age(cand, r.score, [])
        threat = _score_threat(cand, [{"source": "ct_log"}], r.score, {}, [])
        total = age * 0.20 + threat * 0.30 + 10 * 0.30
        self.assertLess(total, 85)
        self.assertEqual(compute_priority_band(relevance=r.score, hostile=False, whitelisted=False), "P2")

    def test_gemini_cannot_force_critical_alone(self):
        hostile = collect_hostile_signals(
            source_records=[{"source": "ct_log"}],
            gemini_brand_match=True,
            gemini_confidence=99,
            relevance=30.0,
        )
        self.assertFalse(hostile["gemini_supported"])
        self.assertFalse(_may_be_critical(hostile))
        g = SimpleNamespace(brand_match=True, confidence=99)
        cand = SimpleNamespace(gemini=g)
        score = _score_gemini(cand, hostile, [])
        self.assertLessEqual(score, 85)

    def test_gemini_supported_with_feed(self):
        hostile = collect_hostile_signals(
            source_records=[{"source": "openphish", "match_locus": "host"}],
            gemini_brand_match=True,
            gemini_confidence=90,
            relevance=85.0,
        )
        self.assertTrue(hostile["any"])
        self.assertTrue(_may_be_critical(hostile))


class SourceMergeTests(unittest.TestCase):
    def test_merge_preserves_all_sources(self):
        first = [{"source": "ct_log", "source_detail": "crtsh:1"}]
        second = [{"source": "openphish", "match_locus": "host", "url": "https://x"}]
        merged = merge_source_records(first, second)
        self.assertEqual(source_names(merged), ["ct_log", "openphish"])
        src, _ = primary_source(merged)
        self.assertEqual(src, "openphish")

    def test_merge_does_not_duplicate(self):
        a = [{"source": "urlhaus", "url": "https://x", "match_locus": "host"}]
        b = [{"source": "urlhaus", "url": "https://x", "match_locus": "host", "evidence": {"k": 1}}]
        merged = merge_source_records(a, b)
        self.assertEqual(len(merged), 1)
        self.assertEqual(merged[0]["evidence"]["k"], 1)


class RankingTests(unittest.TestCase):
    def test_twelve_cases_rank_logically(self):
        cases = {
            "hyphen": rel("examplebrand-login.com", [{"source": "dnstwist", "fuzzer": "hyphenation"}]),
            "secure": rel("secure-examplebrand.com", [{"source": "ct_log"}]),
            "homoglyph": rel("ingbаnk.com", [{"source": "dnstwist", "fuzzer": "homoglyph"}]),
            "tld": rel("examplebrand.com", [{"source": "ct_log"}]),
            "buried": rel("sprexamplebranding-unrelated.com", [{"source": "ct_log"}]),
            "path": rel(
                "unrelated-cdn.net",
                [{"source": "openphish", "match_locus": "path"}],
            ),
            "ct_only": rel("sprexamplebranding-unrelated.com", [{"source": "ct_log"}]),
            "feeds": rel(
                "examplebrand-login.com",
                [
                    {"source": "openphish", "match_locus": "host"},
                    {"source": "urlhaus", "match_locus": "host"},
                ],
                hostile=True,
            ),
            "multi": rel(
                "examplebrand-login.com",
                [
                    {"source": "ct_log"},
                    {"source": "urlscan_search", "match_locus": "host"},
                    {"source": "dnstwist", "fuzzer": "hyphenation"},
                ],
            ),
            "wl": rel("examplebrand-login.com", [{"source": "openphish", "match_locus": "host"}], whitelisted=True),
        }
        self.assertEqual(cases["feeds"].band, "P0")
        self.assertEqual(cases["hyphen"].band, "P1")
        self.assertEqual(cases["tld"].band, "P1")
        self.assertEqual(cases["buried"].band, "P2")
        self.assertEqual(cases["path"].band, "P2")
        self.assertEqual(cases["ct_only"].band, "P2")
        self.assertEqual(cases["wl"].band, "P3")
        self.assertGreater(cases["hyphen"].score, cases["buried"].score)
        self.assertGreater(cases["feeds"].score, cases["path"].score)
        self.assertGreaterEqual(cases["multi"].features.source_count, 3)
        rows = [
            {"domain": "buried", "band": "P2", "malice": 90, "relevance": 25, "first_seen": "3"},
            {"domain": "old-lookalike", "band": "P1", "malice": 45, "relevance": 88, "first_seen": "2"},
            {"domain": "feed-phish", "band": "P0", "malice": 80, "relevance": 90, "first_seen": "1"},
            {"domain": "whitelist", "band": "P3", "malice": 0, "relevance": 0, "first_seen": "0"},
            {"domain": "feed-phish-worse", "band": "P0", "malice": 95, "relevance": 85, "first_seen": "4"},
        ]
        ordered = sorted(rows, key=sort_key)
        self.assertEqual(
            [r["domain"] for r in ordered],
            ["feed-phish-worse", "feed-phish", "old-lookalike", "buried", "whitelist"],
        )


if __name__ == "__main__":
    unittest.main()
