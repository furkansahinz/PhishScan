"""URLScan is search/result GET only — never POST /api/v1/scan/."""

from __future__ import annotations

import inspect
import json
import unittest
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.api.candidates import display_urlscan_status, serialize_urlscan
from app.db import Base
from app.models import Candidate, ScanRun, Target, UrlscanResult
from app.services import pipeline, urlscan_client
from app.services.discovery import DiscoveryResult
from app.services.discovery.urlscan_search import discover_from_urlscan_search
from app.services.relevance_scorer import compute_relevance


SCAN_SUBMIT = "https://urlscan.io/api/v1/scan/"
SEARCH_URL = "https://urlscan.io/api/v1/search/"
ROOT = Path(__file__).resolve().parents[1]


def _is_scan_submit(url: str) -> bool:
    return "/api/v1/scan/" in (url or "")


class SubmitDisabledTests(unittest.TestCase):
    def test_submit_url_never_posts(self):
        with patch.object(urlscan_client.http, "post") as post:
            result = urlscan_client.submit_url("https://evil-candidate.example/")
        post.assert_not_called()
        self.assertTrue(result.get("skipped"))
        self.assertIn("passive_only", result.get("error", ""))

    def test_scan_domain_never_posts(self):
        with patch.object(urlscan_client.http, "post") as post:
            result = urlscan_client.scan_domain("evil-candidate.example")
        post.assert_not_called()
        self.assertTrue(result.get("skipped"))


class PipelinePathTests(unittest.TestCase):
    def test_run_pipeline_does_not_call_run_urlscan(self):
        src = inspect.getsource(pipeline._run_pipeline)
        self.assertNotIn("_run_urlscan", src)
        self.assertNotIn("scan_domain", src)
        self.assertNotIn("/api/v1/scan/", src)
        self.assertFalse(hasattr(pipeline, "_run_urlscan"))

    def test_run_pipeline_attaches_passively(self):
        src = inspect.getsource(pipeline._run_pipeline)
        self.assertIn("_attach_passive_urlscan", src)


class PassiveSearchTests(unittest.TestCase):
    def test_search_uses_get_not_post(self):
        gets: list[str] = []
        posts: list[str] = []

        def fake_get(url, **kwargs):
            gets.append(url)
            resp = MagicMock()
            resp.status_code = 200
            resp.raise_for_status = MagicMock()
            resp.json.return_value = {
                "results": [
                    {
                        "page": {
                            "domain": "examplebrand-login.com",
                            "url": "https://examplebrand-login.com/",
                            "title": "Example Brand",
                            "status": 200,
                        },
                        "task": {
                            "uuid": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
                            "url": "https://examplebrand-login.com/",
                        },
                        "verdicts": {"overall": {"malicious": False, "score": 0}},
                    }
                ]
            }
            return resp

        def fake_post(url, **kwargs):
            posts.append(url)
            raise AssertionError(f"unexpected POST {url}")

        fake_http = SimpleNamespace(get=fake_get, post=fake_post)
        settings = SimpleNamespace(urlscan_api_key="test-key")
        with (
            patch("app.services.discovery.urlscan_search.get_settings", return_value=settings),
            patch("app.services.discovery.urlscan_search.http", fake_http),
            patch("app.services.discovery.urlscan_search.time.sleep"),
        ):
            hits, meta = discover_from_urlscan_search(["examplebrand"], target_domain="example.com")

        self.assertTrue(gets)
        self.assertTrue(all(u.startswith(SEARCH_URL.rstrip("/")) or u == SEARCH_URL for u in gets))
        self.assertFalse(any(_is_scan_submit(u) for u in gets))
        self.assertEqual(posts, [])
        self.assertGreaterEqual(meta.get("count", 0), 1)
        self.assertEqual(hits[0]["source"], "urlscan_search")
        self.assertEqual(hits[0]["domain"], "examplebrand-login.com")
        self.assertEqual(hits[0]["evidence"]["uuid"], "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")


class StoredResultDisplayTests(unittest.TestCase):
    def test_completed_result_serializes(self):
        row = SimpleNamespace(
            uuid="aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
            result_url="https://urlscan.io/result/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee/",
            screenshot_url="https://urlscan.io/screenshots/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee.png",
            screenshot_local_path="screenshots/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee.png",
            http_status=200,
            final_url="https://examplebrand-login.com/",
            redirect_chain_json='["https://examplebrand-login.com/"]',
            page_title="Example Brand Portal",
            page_text="login",
            status="completed",
            scanned_at=datetime.now(timezone.utc),
            error_message=None,
        )
        payload = serialize_urlscan(42, row)
        self.assertIsNotNone(payload)
        self.assertEqual(payload["status"], "completed")
        self.assertEqual(payload["page_title"], "Example Brand Portal")
        self.assertEqual(payload["uuid"], row.uuid)
        self.assertEqual(payload["screenshot_url"], "/api/candidates/42/screenshot")

    def test_never_submitted_is_not_checked(self):
        row = SimpleNamespace(
            uuid=None,
            result_url=None,
            screenshot_url=None,
            screenshot_local_path=None,
            http_status=None,
            final_url=None,
            redirect_chain_json=None,
            page_title=None,
            page_text=None,
            status="pending",
            scanned_at=None,
            error_message=None,
        )
        self.assertEqual(display_urlscan_status(row), "not_checked")
        self.assertEqual(serialize_urlscan(1, row)["status"], "not_checked")
        self.assertEqual(display_urlscan_status(None), "not_checked")
        self.assertIsNone(serialize_urlscan(1, None))

    def test_ui_does_not_advertise_scanning(self):
        detail = (ROOT / "app/static/js/pages/detail.js").read_text(encoding="utf-8")
        self.assertNotIn("private tarama", detail)
        self.assertNotIn("URLScan pending", detail)
        self.assertIn("Kontrol edilmedi", detail)
        self.assertIn("yeni tarama yok", detail)


class ScoringWithoutSubmitTests(unittest.TestCase):
    def test_relevance_and_malice_without_urlscan_row(self):
        result = compute_relevance(
            domain="examplebrand-login.com",
            target_domain="examplebrand.com.tr",
            keywords=["examplebrand"],
            brand_texts=["Example Brand"],
            source_records=[{"source": "openphish", "match_locus": "host"}],
        )
        self.assertGreater(result.score, 0)
        self.assertIn(result.band, ("P0", "P1", "P2", "P3"))


class PipelineNoSubmitTests(unittest.TestCase):
    def setUp(self):
        self.engine = create_engine("sqlite:///:memory:")
        Base.metadata.create_all(self.engine)
        self.Session = sessionmaker(bind=self.engine, autoflush=False, future=True)
        self.db = self.Session()
        self.target = Target(
            domain="examplebrand.com.tr",
            keywords_json='["examplebrand"]',
            brand_texts_json='["Example Brand"]',
        )
        self.db.add(self.target)
        self.db.commit()
        self.run = ScanRun(target_id=self.target.id, trigger="test", status="queued")
        self.db.add(self.run)
        self.db.commit()
        self._gemini_patch = patch.object(pipeline, "_run_gemini")
        self._gemini_patch.start()
        self.addCleanup(self._gemini_patch.stop)

    def tearDown(self):
        self.db.close()
        self.engine.dispose()

    def test_new_candidate_never_posts_scan(self):
        cand = Candidate(
            target_id=self.target.id,
            domain="examplebrand-phish.com",
            source="openphish",
            source_detail="feed",
            sources_json=json.dumps(
                [{"source": "openphish", "match_locus": "host"}],
                ensure_ascii=False,
            ),
            pipeline_status="pending",
        )
        self.db.add(cand)
        self.db.commit()
        self.db.refresh(cand)

        posts: list[str] = []

        def record_post(url, *args, **kwargs):
            posts.append(str(url))
            raise AssertionError(f"unexpected POST {url}")

        def fake_enrich(db, candidates):
            for c in candidates:
                c.dns_status = "resolving"
                c.ip_address = "203.0.113.10"
                c.pipeline_status = "enriched"
            db.commit()
            return len(candidates)

        discovery = DiscoveryResult(candidates=[cand], updated=[], summary={})
        with (
            patch.object(pipeline, "run_discovery", return_value=discovery),
            patch.object(pipeline, "enrich_candidates", side_effect=fake_enrich),
            patch.object(pipeline.alerts, "notify_candidate", return_value=False),
            patch.object(urlscan_client.http, "post", side_effect=record_post),
            patch("app.net.http.post", side_effect=record_post),
            patch.object(urlscan_client, "persist_screenshot", return_value=None),
            patch.object(urlscan_client, "download_screenshot_bytes", return_value=None),
            patch.object(urlscan_client, "scan_domain", wraps=urlscan_client.scan_domain) as scan_spy,
            patch.object(pipeline, "_run_urlscan", create=True) as run_urlscan_spy,
        ):
            pipeline._run_pipeline(self.db, self.run, self.target, self.run.id)

        self.assertFalse(any(_is_scan_submit(u) for u in posts))
        self.assertEqual(posts, [])
        scan_spy.assert_not_called()
        run_urlscan_spy.assert_not_called()
        self.assertEqual(self.run.scanned_count, 0)
        self.assertEqual(self.run.status, "completed")
        self.db.refresh(cand)
        self.assertIsNone(cand.urlscan)
        self.assertIsNotNone(cand.relevance)
        self.assertIsNotNone(cand.risk_score)
        self.assertGreater(cand.relevance.total_score, 0)

    def test_existing_urlscan_row_is_kept(self):
        cand = Candidate(
            target_id=self.target.id,
            domain="examplebrand-old.com",
            source="urlscan_search",
            pipeline_status="enriched",
            dns_status="resolving",
        )
        self.db.add(cand)
        self.db.commit()
        stored = UrlscanResult(
            candidate_id=cand.id,
            uuid="stored-uuid-0001",
            result_url="https://urlscan.io/result/stored-uuid-0001/",
            screenshot_url="https://urlscan.io/screenshots/stored-uuid-0001.png",
            page_title="Stored title",
            status="completed",
        )
        self.db.add(stored)
        self.db.commit()

        discovery = DiscoveryResult(candidates=[], updated=[cand], summary={})

        def fake_enrich(db, candidates):
            return 0

        with (
            patch.object(pipeline, "run_discovery", return_value=discovery),
            patch.object(pipeline, "enrich_candidates", side_effect=fake_enrich),
            patch.object(pipeline.alerts, "notify_candidate", return_value=False),
            patch.object(urlscan_client.http, "post", side_effect=AssertionError("POST")),
            patch.object(urlscan_client, "persist_screenshot", return_value=None),
            patch.object(urlscan_client, "download_screenshot_bytes", return_value=None),
        ):
            pipeline._run_pipeline(self.db, self.run, self.target, self.run.id)

        self.db.refresh(stored)
        self.assertEqual(stored.uuid, "stored-uuid-0001")
        self.assertEqual(stored.page_title, "Stored title")
        self.assertEqual(stored.status, "completed")
        payload = serialize_urlscan(cand.id, stored)
        self.assertEqual(payload["page_title"], "Stored title")
        self.assertEqual(payload["status"], "completed")


class PassiveAttachTests(unittest.TestCase):
    def test_search_uuid_fetches_existing_result_without_submit(self):
        cand = SimpleNamespace(
            source="urlscan_search",
            source_detail="q:domain:examplebrand*",
            sources_json=json.dumps(
                [
                    {
                        "source": "urlscan_search",
                        "evidence": {
                            "uuid": "pub-uuid-1",
                            "page_title": "From search",
                        },
                    }
                ]
            ),
        )
        posts: list[str] = []

        def fake_post(url, **kwargs):
            posts.append(url)
            raise AssertionError(f"unexpected POST {url}")

        with (
            patch.object(urlscan_client.http, "post", side_effect=fake_post),
            patch.object(
                urlscan_client,
                "fetch_existing_result",
                return_value={
                    "data": {
                        "page": {"title": "From GET", "status": 200, "url": "https://x.example/"},
                        "task": {"uuid": "pub-uuid-1", "url": "https://x.example/"},
                        "lists": {},
                        "data": {},
                    }
                },
            ) as fetch,
        ):
            payload = urlscan_client.apply_passive_search_evidence(cand)

        fetch.assert_called_once_with("pub-uuid-1")
        self.assertEqual(posts, [])
        self.assertEqual(payload["status"], "completed")
        self.assertEqual(payload["uuid"], "pub-uuid-1")
        self.assertEqual(payload["page_title"], "From GET")


if __name__ == "__main__":
    unittest.main()
