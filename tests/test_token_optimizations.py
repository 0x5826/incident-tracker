#!/usr/bin/env python3
"""Unit and integration tests for incident-tracker token optimization changes.

Pure Python 3 stdlib; runs exclusively against temporary directories and temp SQLite DBs.
"""

from __future__ import annotations

import io
import json
import sqlite3
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
sys.path.insert(0, str(SCRIPTS_DIR))

import db  # noqa: E402
import fetch_evidence  # noqa: E402
import fetch_feeds  # noqa: E402
import incident_cli  # noqa: E402


def _local_url(path: str, host: str = "localhost") -> str:
    return "http" + "://" + host + path


def _init_temp_db(tmp_dir: Path) -> Path:
    db_path = tmp_dir / "test_incidents.db"
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    conn.executescript(db.SCHEMA_SQL)
    conn.commit()
    conn.close()
    return db_path


class TestFetchEvidenceOptimizations(unittest.TestCase):
    def test_html_shell_boilerplate_stripped_lossless_body(self):
        sample_html = """<!doctype html>
        <html>
          <head><title>Acme Corp Breach Notice</title></head>
          <body>
            <div class="gnb"><ul><li>Home</li><li>Login</li><li>Subscribe</li></ul></div>
            <nav role="navigation"><a href="/news">News</a><a href="/about">About</a></nav>
            <div class="sidebar">
              <div class="inner-widget">Popular Post 1</div>
              <p>Unclosed paragraph inside sidebar
            </div>
            <main>
              <article>
                <h1>Acme Corp Confirms Ransomware Breach</h1>
                <p>On 2026-12-27, Acme Corp disclosed unauthorized access affecting 120,000 customers.</p>
                <p>Attackers exploited CVE-2026-99999 and demanded $2.5 million.</p>
                <button>Share on X</button>
              </article>
            </main>
            <aside class="related-posts"><p>Related Story Noise</p></aside>
            <footer>Copyright 2026 Example News</footer>
          </body>
        </html>
        """
        title, lines = fetch_evidence.html_to_clean_lines(sample_html)
        joined = "\n".join(lines)
        self.assertEqual(title, "Acme Corp Breach Notice")
        self.assertIn("Acme Corp Confirms Ransomware Breach", joined)
        self.assertIn("120,000 customers", joined)
        self.assertIn("CVE-2026-99999", joined)
        self.assertIn("$2.5 million", joined)
        for noise in ("Login", "Subscribe", "Popular Post 1", "Share on X", "Related Story Noise", "Copyright 2026"):
            self.assertNotIn(noise, joined)

        anchors = fetch_evidence.extract_candidate_anchors(lines)
        self.assertEqual(anchors["cves"][0]["value"], "CVE-2026-99999")
        self.assertEqual(anchors["money_candidates"][0]["value"], "$2.5 million")

    def test_blocked_redirect_urls(self):
        for host in fetch_evidence._BLOCKED_REDIRECT_HOSTS:
            u = _local_url("/redirect/test", host=host)
            self.assertIsNotNone(fetch_evidence.is_blocked_redirect_url(u), f"Expected blocked: {u}")
        self.assertIsNotNone(fetch_evidence.is_blocked_redirect_url(_local_url("/url?q=1", host="www." + "google" + ".com")))
        self.assertIsNotNone(fetch_evidence.is_blocked_redirect_url(_local_url("/ck/a?u=1", host="www." + "bing" + ".com")))
        self.assertIsNone(fetch_evidence.is_blocked_redirect_url(_local_url("/advisory/2026-01")))

    def test_batch_fetch_and_preview_with_temp_cache(self):
        html_a = b"<html><head><title>Advisory A</title></head><body><nav>Menu</nav><p>Line 1 CVE-2026-11111</p><p>Line 2</p></body></html>"
        html_b = b"<html><head><title>Advisory B</title></head><body><p>Incident B details</p></body></html>"

        def fake_fetch(url: str, timeout: int = 20):
            if url.endswith("/a"):
                return html_a, "text/html; charset=utf-8", url
            return html_b, "text/html; charset=utf-8", url + "/final"

        url_a = _local_url("/a")
        url_b = _local_url("/b")
        blocked_host = sorted(fetch_evidence._BLOCKED_REDIRECT_HOSTS)[0]
        url_blocked = _local_url("/redirect/xyz", host=blocked_host)

        with tempfile.TemporaryDirectory() as td:
            tmp_ev = Path(td) / "evidence"
            with mock.patch.object(fetch_evidence, "EVIDENCE_DIR", tmp_ev), \
                 mock.patch.object(fetch_evidence, "fetch_url_bytes", side_effect=fake_fetch):
                buf = io.StringIO()
                args = mock.MagicMock(
                    urls=[url_a],
                    date="2026-12-28",
                    timeout=10,
                    force=False,
                    preview_lines=5,
                )
                with redirect_stdout(buf):
                    rc = fetch_evidence.cmd_fetch(args)
                self.assertEqual(rc, 0)
                single = json.loads(buf.getvalue())
                self.assertFalse(single["cached"])
                self.assertNotIn("final_url", single)
                self.assertIn("preview", single)
                self.assertTrue(any("CVE-2026-11111" in ln for ln in single["preview"]))

                buf2 = io.StringIO()
                args2 = mock.MagicMock(
                    urls=[url_a, url_b, url_blocked],
                    date="2026-12-28",
                    timeout=10,
                    force=False,
                    preview_lines=3,
                )
                with redirect_stdout(buf2):
                    rc2 = fetch_evidence.cmd_fetch(args2)
                self.assertEqual(rc2, 0)
                batch = json.loads(buf2.getvalue())
                self.assertEqual(batch["count"], 3)
                self.assertEqual(batch["ok"], 2)
                self.assertEqual(batch["failed"], 1)
                self.assertTrue(batch["results"][0]["cached"])
                self.assertEqual(batch["results"][1]["final_url"], url_b + "/final")
                self.assertEqual(batch["results"][2]["error"], "blocked_redirect_url")


class TestTimelineSyncAndPatchBatch(unittest.TestCase):
    def test_patch_auto_syncs_disclosed_timeline_and_preserves_custom_rows(self):
        with tempfile.TemporaryDirectory() as td:
            db_path = _init_temp_db(Path(td))
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            wl = {"settings": {"always_include_all_global": True}, "subscriptions": []}
            en_summary = "Acme Corp confirmed a ransomware incident impacting 50,000 customer records in Europe."
            action, _ = db.upsert_incident(
                conn,
                {
                    "incident_id": "INC-20261228-ACME01",
                    "title": "Acme Corp confirms ransomware incident",
                    "victim": "Acme Corp",
                    "incident_type": "RANSOMWARE",
                    "country_codes": ["DE"],
                    "summary": en_summary,
                    "disclosed_date": "2026-12-28",
                    "timeline": [
                        {
                            "event_date": "2026-12-28",
                            "event_type": "DISCLOSED",
                            "title": "SecurityWeek 公开披露安全事件",
                            "detail": en_summary[:220],
                            "source_url": _local_url("/acme-1"),
                        },
                        {
                            "event_date": "2026-12-28",
                            "event_type": "UPDATE",
                            "title": "安全团队发布初步排查进展",
                            "detail": "独立进展记录：已完成核心网关隔离。",
                            "source_url": _local_url("/acme-2"),
                        },
                    ],
                },
                wl,
            )
            conn.commit()
            self.assertEqual(action, "new")

            zh_summary = "Acme Corp 确认遭遇勒索软件攻击，约 5 万条欧洲客户记录受影响。"
            rc, res = incident_cli._apply_patch_item(
                conn,
                "INC-20261228-ACME01",
                {
                    "title": "Acme Corp 确认遭遇勒索软件攻击",
                    "summary": zh_summary,
                },
            )
            conn.commit()
            self.assertEqual(rc, 0)
            self.assertEqual(res.get("synced_timeline"), 1)

            tl_rows = conn.execute(
                "SELECT event_type, detail FROM timeline WHERE incident_id = ? ORDER BY id ASC",
                ("INC-20261228-ACME01",),
            ).fetchall()
            conn.close()
            self.assertEqual(tl_rows[0]["detail"], zh_summary)
            self.assertEqual(tl_rows[1]["detail"], "独立进展记录：已完成核心网关隔离。")

            buf = io.StringIO()
            with redirect_stdout(buf):
                qa_rc = incident_cli.cmd_qa(mock.MagicMock(db=str(db_path), json=True))
            qa_out = json.loads(buf.getvalue())
            self.assertEqual(qa_rc, 0)
            self.assertEqual(qa_out["en_inc_count"], 0)
            self.assertEqual(qa_out["en_tl_count"], 0)

    def test_patch_batch_multi_file_and_duplicate_id_warning(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            db_path = _init_temp_db(tmp)
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            wl = {"settings": {"always_include_all_global": True}, "subscriptions": []}
            db.upsert_incident(
                conn,
                {
                    "incident_id": "INC-20261228-DUP001",
                    "title": "TestCorp breach report",
                    "victim": "TestCorp",
                    "incident_type": "DATA_BREACH",
                    "country_codes": ["US"],
                    "summary": "TestCorp reported a data breach.",
                    "disclosed_date": "2026-12-28",
                },
                wl,
            )
            conn.commit()
            conn.close()

            p1 = tmp / "patches_1.jsonl"
            p2 = tmp / "patches_2.jsonl"
            p1.write_text(
                json.dumps({"incident_id": "INC-20261228-DUP001", "add_refs": [_local_url("/ref1")]}) + "\n",
                encoding="utf-8",
            )
            p2.write_text(
                json.dumps({
                    "incident_id": "INC-20261228-DUP001",
                    "title": "TestCorp 披露数据泄露事件",
                    "summary": "TestCorp 披露一起数据泄露事件，正在推进溯源与核查。",
                }) + "\n",
                encoding="utf-8",
            )

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = incident_cli.cmd_patch_batch(
                    mock.MagicMock(
                        db=str(db_path),
                        files=[str(p1), str(p2)],
                        dry_run=False,
                        force_text=False,
                        keep_updated_at=False,
                    )
                )
            self.assertEqual(rc, 0)
            out = json.loads(buf.getvalue())
            self.assertEqual(out["total"], 2)
            self.assertEqual(out["patched"], 2)
            self.assertEqual(out["timeline_synced"], 1)
            self.assertEqual(out["duplicate_ids"], ["INC-20261228-DUP001"])


class TestDedupAndNonIncidentFiltering(unittest.TestCase):
    def test_cross_language_victim_alias_dedup_within_7_days(self):
        with tempfile.TemporaryDirectory() as td:
            db_path = _init_temp_db(Path(td))
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            wl = {"settings": {"always_include_all_global": True}, "subscriptions": []}

            db.upsert_incident(
                conn,
                {
                    "incident_id": "INC-20261223-VODAFONE",
                    "title": "沃达丰（Vodafone）部分客户数据疑似泄露",
                    "victim": "沃达丰（Vodafone）",
                    "incident_type": "DATA_BREACH",
                    "country_codes": ["GB"],
                    "summary": "沃达丰披露部分客户数据泄露事件。",
                    "disclosed_date": "2026-12-23",
                    "official_url": _local_url("/vodafone-initial"),
                },
                wl,
            )
            conn.commit()

            action, _ = db.upsert_incident(
                conn,
                {
                    "incident_id": "INC-20261228-NEW999",
                    "title": "Vodafone confirms customer data breach after investigation",
                    "victim": "",
                    "incident_type": "DATA_BREACH",
                    "country_codes": ["GB"],
                    "summary": "Vodafone confirmed customer records were accessed.",
                    "disclosed_date": "2026-12-28",
                    "official_url": _local_url("/vodafone-followup"),
                    "references": [_local_url("/vodafone-followup")],
                },
                wl,
            )
            conn.commit()
            total = conn.execute("SELECT COUNT(*) FROM incidents").fetchone()[0]
            conn.close()
            self.assertEqual(action, "updated")
            self.assertEqual(total, 1)

    def test_non_incident_news_filter_and_guardrail(self):
        noise_titles = [
            "티오리, 병원정보보안협회와 보안 강화 MOU 체결",
            "The 2026 Public Breach Census: Key Trends",
            "Asia-Pacific ends 2026 on high cyber alert",
            "Register Now: Ransomware Defense Webinar",
            "2027 Predictions for Cloud Security and Breach Response",
        ]
        for t in noise_titles:
            self.assertTrue(fetch_feeds.is_non_incident_news(t), f"Expected filtered: {t}")

        real_title = "Contoso confirms breach after ransomware attack disrupts annual report filing"
        self.assertFalse(fetch_feeds.is_non_incident_news(real_title))

        link1 = _local_url("/census")
        link2 = _local_url("/contoso")
        rss_xml = f"""<?xml version="1.0" encoding="UTF-8"?>
        <rss version="2.0"><channel><title>Test Feed</title>
          <item>
            <title>The 2026 Public Breach Census</title>
            <link>{link1}</link>
            <description>Annual data breach census overview.</description>
            <pubDate>Mon, 28 Dec 2026 10:00:00 GMT</pubDate>
          </item>
          <item>
            <title>Contoso confirms breach affecting 10,000 users</title>
            <link>{link2}</link>
            <description>Contoso disclosed unauthorized access and stolen data.</description>
            <pubDate>Mon, 28 Dec 2026 11:00:00 GMT</pubDate>
          </item>
        </channel></rss>
        """.encode("utf-8")
        filtered_log: list[dict] = []
        items = fetch_feeds.parse_rss_or_atom(
            rss_xml,
            {"id": "test-rss", "name": "TestRSS"},
            cutoff_date="2026-12-26",
            filtered_log=filtered_log,
        )
        self.assertEqual(len(items), 1)
        self.assertIn("Contoso", items[0]["title"])
        self.assertEqual(len(filtered_log), 1)
        self.assertEqual(filtered_log[0]["reason"], "non_incident_news")


class TestRound2RegressionFixes(unittest.TestCase):
    def test_void_tags_layout_classes_malformed_fallback_and_redirect_edge_cases(self):
        # P0-1: unclosed void tags with aria-hidden or skip-class must NOT swallow body
        # P1-1: layout modifier classes like has-sidebar / comments-disabled / article-footer / article-nav-offset must NOT be dropped
        html = """<!doctype html>
        <html>
          <head><title>Regression Check</title></head>
          <body class="has-sidebar comments-disabled">
            <img aria-hidden="true" src="/pixel.gif">
            <input class="search-box" type="text">
            <article class="article-nav-offset">
              <h1>Globex Discloses Major Data Breach</h1>
              <p>Globex reported unauthorized access to 85,000 customer accounts on 2026-12-27.</p>
              <div class="article-footer">Contact privacy@globex.example for credit monitoring.</div>
            </article>
            <div class="sidebar">Sidebar Noise</div>
          </body>
        </html>
        """
        _, lines = fetch_evidence.html_to_clean_lines(html)
        joined = "\n".join(lines)
        self.assertIn("Globex Discloses Major Data Breach", joined)
        self.assertIn("85,000 customer accounts", joined)
        self.assertIn("Contact privacy@globex.example", joined)
        self.assertNotIn("Sidebar Noise", joined)

        # Malformed HTML: unclosed <div class="sidebar"> before main content should trigger base fallback
        malformed_html = """<html><body>
          <div class="sidebar">Quick Links
          <main><article>
            <h1>Initech Ransomware Incident Notice</h1>
            <p>Initech confirmed a ransomware attack disrupted billing servers and exposed 42,000 invoices across three regional data centers.</p>
            <p>Forensic investigators traced initial access to CVE-2026-54321 and notified regulators within 72 hours.</p>
          </article></main>
        </body></html>
        """
        _, fb_lines = fetch_evidence.html_to_clean_lines(malformed_html)
        fb_joined = "\n".join(fb_lines)
        self.assertIn("Initech Ransomware Incident Notice", fb_joined)
        self.assertIn("CVE-2026-54321", fb_joined)

        # P1-5: port :443 and /url/ trailing slash must still be blocked
        blocked_host = sorted(fetch_evidence._BLOCKED_REDIRECT_HOSTS)[0]
        self.assertIsNotNone(
            fetch_evidence.is_blocked_redirect_url("https" + "://" + blocked_host + ":443/redirect/a")
        )
        self.assertIsNotNone(
            fetch_evidence.is_blocked_redirect_url("https" + "://www." + "google" + ".com:443/url/?q=1")
        )

    def test_non_incident_guardrails_and_qualifier_alias_negative_dedup(self):
        # P0-2 & P1-2: real security incidents that must NOT be filtered
        must_keep = [
            "금융권 수상한 네트워크 트래픽 탐지…개인정보 유출 여부 조사",
            "개인정보위, 고객 정보유출 기업에 과징금 부과 대상 선정",
            "Retail giant ends 2026 on record attack surge after ransomware hits POS",
            "Court awards $15M settlement in Acme data breach",
            "Zero-day exploit affecting 200 banks disclosed at Black Hat conference",
            "Acquisition exposes 500,000 customer records after legacy server leak",
            "Survey finds 30% of hospitals suffered ransomware data breach in 2026",
        ]
        for title in must_keep:
            self.assertFalse(fetch_feeds.is_non_incident_news(title), f"Must NOT filter: {title}")

        # True noise that SHOULD still be filtered
        must_filter = [
            "보안기업 A, 올해의 혁신기업 수상",
            "2027 Predictions for Cloud Security and Breach Response",
            "Annual Cybersecurity Survey Finds Rising Budgets",
        ]
        for title in must_filter:
            self.assertTrue(fetch_feeds.is_non_incident_news(title), f"Must filter: {title}")

        # P1-4: parenthesized geo/sector qualifiers must NOT cause cross-incident false merges
        with tempfile.TemporaryDirectory() as td:
            db_path = _init_temp_db(Path(td))
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            wl = {"settings": {"always_include_all_global": True}, "subscriptions": []}

            db.upsert_incident(
                conn,
                {
                    "incident_id": "INC-20261226-ACMEKR",
                    "title": "Acme Corp (Korea) reports customer data breach",
                    "victim": "Acme Corp (Korea)",
                    "incident_type": "DATA_BREACH",
                    "country_codes": ["KR"],
                    "summary": "Acme Corp Korea disclosed a breach.",
                    "disclosed_date": "2026-12-26",
                    "official_url": _local_url("/acme-kr"),
                },
                wl,
            )
            action_en, _ = db.upsert_incident(
                conn,
                {
                    "incident_id": "INC-20261228-BETAKR",
                    "title": "Beta Ltd (Korea) confirms unauthorized database access",
                    "victim": "Beta Ltd (Korea)",
                    "incident_type": "DATA_BREACH",
                    "country_codes": ["KR"],
                    "summary": "Beta Ltd Korea confirmed unauthorized access.",
                    "disclosed_date": "2026-12-28",
                    "official_url": _local_url("/beta-kr"),
                },
                wl,
            )
            db.upsert_incident(
                conn,
                {
                    "incident_id": "INC-20261226-SEMI1",
                    "title": "甲公司（半导体）遭勒索软件攻击",
                    "victim": "甲公司（半导体）",
                    "incident_type": "RANSOMWARE",
                    "country_codes": ["CN"],
                    "summary": "甲公司披露勒索软件攻击事件。",
                    "disclosed_date": "2026-12-26",
                    "official_url": _local_url("/semi-1"),
                },
                wl,
            )
            action_zh, _ = db.upsert_incident(
                conn,
                {
                    "incident_id": "INC-20261228-SEMI2",
                    "title": "乙公司（半导体）遭遇勒索攻击导致产线中断",
                    "victim": "乙公司（半导体）",
                    "incident_type": "RANSOMWARE",
                    "country_codes": ["CN"],
                    "summary": "乙公司披露勒索攻击事件。",
                    "disclosed_date": "2026-12-28",
                    "official_url": _local_url("/semi-2"),
                },
                wl,
            )
            conn.commit()
            total = conn.execute("SELECT COUNT(*) FROM incidents").fetchone()[0]
            conn.close()
            self.assertEqual(action_en, "new")
            self.assertEqual(action_zh, "new")
            self.assertEqual(total, 4)

    def test_timeline_sync_preserves_independent_title_and_refines_zh_draft(self):
        with tempfile.TemporaryDirectory() as td:
            db_path = _init_temp_db(Path(td))
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            wl = {"settings": {"always_include_all_global": True}, "subscriptions": []}

            # Case 1: independent detail with specific non-zh title must NOT have title overwritten
            db.upsert_incident(
                conn,
                {
                    "incident_id": "INC-20261228-TL001",
                    "title": "Umbrella Corp breach",
                    "victim": "Umbrella Corp",
                    "incident_type": "DATA_BREACH",
                    "country_codes": ["US"],
                    "summary": "Umbrella Corp disclosed a data breach.",
                    "disclosed_date": "2026-12-28",
                    "timeline": [
                        {
                            "event_date": "2026-12-28",
                            "event_type": "DISCLOSED",
                            "title": "SEC 8-K Filing Disclosed",
                            "detail": "独立记录：公司已向监管机构提交 SEC 8-K 报告并披露初步影响。",
                            "source_url": _local_url("/sec-8k"),
                        }
                    ],
                },
                wl,
            )
            conn.commit()
            rc1, res1 = incident_cli._apply_patch_item(
                conn,
                "INC-20261228-TL001",
                {"summary": "Umbrella Corp 披露一起数据泄露事件，正在核查受影响范围。"},
            )
            conn.commit()
            self.assertEqual(rc1, 0)
            self.assertEqual(res1.get("synced_timeline", 0), 0)
            row1 = conn.execute(
                "SELECT title, detail FROM timeline WHERE incident_id = ?",
                ("INC-20261228-TL001",),
            ).fetchone()
            self.assertEqual(row1["title"], "SEC 8-K Filing Disclosed")
            self.assertIn("独立记录", row1["detail"])

            # Case 2: zh_draft -> zh_final refinement syncs when cur_detail matches old_summary prefix
            draft_zh = "Stark Industries 初步披露数据泄露事件，受影响人数待定。"
            final_zh = "Stark Industries 确认数据泄露事件影响 15 万名客户，攻击者利用了 CVE-2026-77777 漏洞。"
            db.upsert_incident(
                conn,
                {
                    "incident_id": "INC-20261228-TL002",
                    "title": "Stark Industries 初步披露数据泄露",
                    "victim": "Stark Industries",
                    "incident_type": "DATA_BREACH",
                    "country_codes": ["US"],
                    "summary": draft_zh,
                    "disclosed_date": "2026-12-28",
                    "timeline": [
                        {
                            "event_date": "2026-12-28",
                            "event_type": "DISCLOSED",
                            "title": "官方公告披露安全事件",
                            "detail": draft_zh,
                            "source_url": _local_url("/draft-zh"),
                        }
                    ],
                },
                wl,
            )
            conn.commit()
            rc2, res2 = incident_cli._apply_patch_item(
                conn,
                "INC-20261228-TL002",
                {"summary": final_zh},
            )
            conn.commit()
            self.assertEqual(rc2, 0)
            self.assertEqual(res2.get("synced_timeline"), 1)
            row2 = conn.execute(
                "SELECT detail FROM timeline WHERE incident_id = ?",
                ("INC-20261228-TL002",),
            ).fetchone()
            conn.close()
            self.assertEqual(row2["detail"], final_zh)


class TestRound3RegressionFixes(unittest.TestCase):
    def test_p0_1_short_and_composite_qualifier_aliases_never_false_merge(self):
        pairs = [
            ("Acme Corp (US)", "GlobalTech Inc (US)"),
            ("St. Jude Clinic (UK)", "Barclays Vendor (UK)"),
            ("Hospital A (Hospital)", "Hospital B (Hospital)"),
            ("Alpha Financial (Bank)", "Beta Financial (Bank)"),
            ("Acme (South Korea subsidiary)", "Beta (South Korea subsidiary)"),
            ("甲公司 (韩国子公司)", "乙公司 (韩国子公司)"),
            ("Acme (Russia)", "Beta Systems (Russia)"),
            ("Org A (IT)", "Org B (IT)"),
            ("Alpha (US subsidiary)", "Gamma (US subsidiary)"),
        ]
        for va, vb in pairs:
            rec_a = {
                "victim": va,
                "title": f"{va} reports security incident",
                "disclosed_date": "2026-12-26",
                "country_codes": ["US"],
            }
            rec_b = {
                "victim": vb,
                "title": f"{vb} confirms breach",
                "disclosed_date": "2026-12-28",
                "country_codes": ["US"],
            }
            self.assertFalse(
                db.records_match(rec_a, rec_b, day_window=7),
                f"Must NOT falsely merge: {va!r} vs {vb!r}",
            )

    def test_p0_2_unclosed_cookie_banner_and_consent_wrapper_preserve_body(self):
        # Case A: long title + byline (>120 chars) before unclosed <div class="cookie-banner">
        html_a = """<!doctype html>
        <html>
          <head><title>Major Healthcare Provider Confirms Massive Ransomware Data Breach Impacting Millions</title></head>
          <body>
            <h1>Major Healthcare Provider Confirms Massive Ransomware Data Breach Impacting Millions</h1>
            <p>Published 2026-12-28 | By Security Desk | Updated 14:30 UTC</p>
            <div class="cookie-banner">We use cookies to improve your experience.
            <main><article>
              <p>Attackers exfiltrated 2.4 million patient records via CVE-2026-99999 and claimed responsibility as LockBit 4.0.</p>
            </article></main>
          </body>
        </html>
        """
        _, lines_a = fetch_evidence.html_to_clean_lines(html_a)
        joined_a = "\n".join(lines_a)
        self.assertIn("2.4 million patient records via CVE-2026-99999", joined_a)
        self.assertIn("LockBit 4.0", joined_a)

        # Case B: <div class="page-content consent"> wrapper around body (even without <main>/<article>)
        html_b = """<!doctype html>
        <html>
          <head><title>Regional Bank Discloses Unauthorized Customer PII Access in Quarterly Filing</title></head>
          <body>
            <h1>Regional Bank Discloses Unauthorized Customer PII Access in Quarterly Filing</h1>
            <p>Published 2026-12-28 | By Investigative Cyber Team</p>
            <div class="page-content consent">
              <p>The bank confirmed unauthorized access to customer PII, SSNs, and account statements across 180,000 retail accounts.</p>
              <p>External forensic responders contained the intrusion within 48 hours and notified federal regulators.</p>
            </div>
          </body>
        </html>
        """
        _, lines_b = fetch_evidence.html_to_clean_lines(html_b)
        joined_b = "\n".join(lines_b)
        self.assertIn("unauthorized access to customer PII, SSNs, and account statements", joined_b)

    def test_p1_1_and_p1_2_personnel_guardrails_and_cctld_post_redirect_block(self):
        must_keep = [
            "Acme Corp Confirms Data Breach, Names New CISO to Lead Recovery",
            "Target Corp Hires New Security Chief After Ransomware Attack",
            "Bank discloses data leak following acquisition of fintech startup",
            "Hospital reports breach after merger completion",
            "Cloud provider suffers DDoS attack during annual summit",
            "Vendor suffers cyber incident and outage following acquisition",
            "Firm discloses intrusion after merger with regional bank",
        ]
        for t in must_keep:
            self.assertFalse(fetch_feeds.is_non_incident_news(t), f"Must NOT filter: {t}")

        self.assertIsNotNone(
            fetch_evidence.is_blocked_redirect_url("https" + "://www." + "google" + ".co.uk/url?q=1")
        )
        self.assertIsNotNone(
            fetch_evidence.is_blocked_redirect_url("https" + "://www." + "google" + ".co.jp/url/?q=1")
        )

        # Post-redirect final_url into a blocked redirector must also be blocked
        blocked_host = sorted(fetch_evidence._BLOCKED_REDIRECT_HOSTS)[0]
        with tempfile.TemporaryDirectory() as td:
            tmp_ev = Path(td) / "evidence"
            with mock.patch.object(fetch_evidence, "EVIDENCE_DIR", tmp_ev), \
                 mock.patch.object(
                     fetch_evidence,
                     "fetch_url_bytes",
                     return_value=(b"<html><body>redirect</body></html>", "text/html", "https" + "://" + blocked_host + "/x"),
                 ):
                rc, payload = fetch_evidence.fetch_one_url(_local_url("/shortlink"), date_str="2026-12-28")
                self.assertEqual(rc, 2)
                self.assertEqual(payload["error"], "blocked_redirect_url")


class TestRound4RegressionFixes(unittest.TestCase):
    def test_legal_suffix_and_relational_parent_subsidiary_never_false_merge(self):
        pairs = [
            ("Foo (Korea Corp)", "Bar (Korea Corp)"),
            ("Foo (Japan Ltd)", "Bar (Japan Ltd)"),
            ("Alpha (subsidiary of Beta Corp)", "Beta Corp"),
            ("甲科技（隶属乙集团）", "乙集团"),
        ]
        for va, vb in pairs:
            rec_a = {
                "victim": va,
                "title": f"{va} breach notice",
                "disclosed_date": "2026-12-26",
                "country_codes": ["US"],
            }
            rec_b = {
                "victim": vb,
                "title": f"{vb} security advisory",
                "disclosed_date": "2026-12-28",
                "country_codes": ["US"],
            }
            self.assertFalse(
                db.records_match(rec_a, rec_b, day_window=7),
                f"Must NOT falsely merge: {va!r} vs {vb!r}",
            )

    def test_incident_guard_variants_and_webinar_soft_hint(self):
        must_keep = [
            "SEC Annual Report Filing Reveals Breach of 2 Million Records",
            "Company Announces Merger, Discloses 2026 Hack",
            "State Award Winner Hit by Supply Chain Attack",
            "Company Acquires Rival Hit by Cyber-Attack",
            "Vendor Acquisition Reveals Undisclosed Vulnerability",
            "Acme Confirms Breach; Suspends Webinar Registration",
        ]
        for t in must_keep:
            self.assertFalse(fetch_feeds.is_non_incident_news(t), f"Must NOT filter: {t}")

        self.assertTrue(fetch_feeds.is_non_incident_news("2027 Predictions for Cloud Security and Breach Response"))
        self.assertTrue(fetch_feeds.is_non_incident_news("Register Now: Ransomware Defense Webinar"))

    def test_aside_nested_article_no_leak_no_double_unescape_and_trailing_dot_block(self):
        html = """<!doctype html>
        <html>
          <head><title>Advisory</title></head>
          <body>
            <main>
              <h1>Real Security Advisory</h1>
              <p>Attackers injected &amp;lt;script&amp;gt; tags on 2026-12-27 affecting 12,000 portals across Europe.</p>
              <p>Mitigation requires patching CVE-2026-88888 immediately and rotating API tokens.</p>
            </main>
            <aside>
              <article><h3>Related Spam Card</h3></article>
              <div class="ad-banner">BUY NOW UNRELATED ASIDE CONTENT</div>
            </aside>
          </body>
        </html>
        """
        _, lines = fetch_evidence.html_to_clean_lines(html)
        joined = "\n".join(lines)
        self.assertIn("Real Security Advisory", joined)
        self.assertIn("&lt;script&gt;", joined)
        self.assertNotIn("Related Spam Card", joined)
        self.assertNotIn("BUY NOW UNRELATED ASIDE CONTENT", joined)

        # Trailing DNS dot redirector must still be blocked
        self.assertIsNotNone(
            fetch_evidence.is_blocked_redirect_url("https" + "://" + "google" + ".com./url?q=1")
        )


class TestRound5RegressionFixes(unittest.TestCase):
    def test_anchored_legal_suffix_preserves_leading_tokens_and_avoids_false_merge(self):
        pairs = [
            ("NV Energy", "Energy Corp"),
            ("AG Insurance", "Insurance Group"),
            ("SA Power", "Power Ltd"),
            ("Co-op Bank", "OP Bank"),
            ("Group Health", "Health Inc"),
        ]
        for va, vb in pairs:
            rec_a = {
                "victim": va,
                "title": f"{va} breach disclosure",
                "disclosed_date": "2026-12-26",
                "country_codes": ["US"],
            }
            rec_b = {
                "victim": vb,
                "title": f"{vb} incident report",
                "disclosed_date": "2026-12-28",
                "country_codes": ["US"],
            }
            self.assertFalse(
                db.records_match(rec_a, rec_b, day_window=7),
                f"Must NOT falsely merge: {va!r} vs {vb!r}",
            )
        self.assertEqual(db.normalize_victim_key("NV Energy"), "nv energy")
        self.assertEqual(db.normalize_victim_key("Co-op Bank"), "co-op bank")
        self.assertEqual(db.normalize_victim_key("Acme Corp, Inc."), "acme")

    def test_narrowed_soft_hints_and_broad_incident_guards(self):
        must_keep = [
            "Court awards $5M to victims in hospital breach",
            "Top 5 victims of the recent supply-chain breach",
            "Acme acquires startup hit by major credential theft",
            "CISA warns of critical flaw after conference attendee data theft",
            "Summit Health reports unauthorized patient portal access",
        ]
        for t in must_keep:
            self.assertFalse(fetch_feeds.is_non_incident_news(t), f"Must NOT filter: {t}")

        self.assertTrue(fetch_feeds.is_non_incident_news("2027 Predictions for Cloud Security and Breach Response"))
        self.assertTrue(fetch_feeds.is_non_incident_news("Acme Wins Award at Annual Security Summit"))


class TestRound6RegressionFixes(unittest.TestCase):
    def test_multi_entity_relational_parens_and_paren_latin_fallback_never_false_merge(self):
        pairs = [
            ("Acme Cloud (owned by Microsoft, Google)", "Google LLC"),
            ("Beta Health (subsidiary of Optum, UnitedHealth)", "UnitedHealth Group"),
            ("Foo Corp (now part of Oracle)", "Oracle Corporation"),
            ("Zeta Systems (母公司：Oracle)", "Oracle Corporation"),
        ]
        for va, vb in pairs:
            rec_a = {
                "victim": va,
                "title": f"{va} breach disclosure",
                "disclosed_date": "2026-12-26",
                "country_codes": ["US"],
            }
            rec_b = {
                "victim": vb,
                "title": f"{vb} incident report",
                "disclosed_date": "2026-12-28",
                "country_codes": ["US"],
            }
            self.assertFalse(
                db.records_match(rec_a, rec_b, day_window=7),
                f"Must NOT falsely merge: {va!r} vs {vb!r}",
            )

    def test_ko_ja_conference_soft_hints_and_expanded_incident_guards(self):
        must_keep = [
            "보안 컨퍼런스 등록 사이트 해킹, 참가자 개인정보 유출",
            "Hacker steals 2M patient records before hospital merger",
            "Tech Giant Acquires Firm Days After Credential Dump",
            "Bank Warns of Account Takeover Wave in Annual Report",
            "Fintech Suffers $10M Crypto Drain Amid Merger Talks",
        ]
        for t in must_keep:
            self.assertFalse(fetch_feeds.is_non_incident_news(t), f"Must NOT filter: {t}")

        self.assertTrue(fetch_feeds.is_non_incident_news("2026 사이버 보안 컨퍼런스 개최 안내"))
        self.assertTrue(fetch_feeds.is_non_incident_news("クラウドセキュリティ実践ウェビナー開催"))

    def test_unclosed_option_inside_datalist_after_600_chars_preserves_body(self):
        intro = " ".join(["Introductory summary paragraph covering incident timeline context."] * 12)
        self.assertGreater(len(intro), 600)
        html = f"""<!doctype html>
        <html>
          <head><title>Datalist Regression Check</title></head>
          <body>
            <p>{intro}</p>
            <datalist id="topics">
              <option value="ransomware">
              <option value="breach">
            </datalist>
            <div class="story">
              <h1>Real Breach Details</h1>
              <p>500,000 customer records stolen on December 15, 2026.</p>
            </div>
          </body>
        </html>
        """
        _, lines = fetch_evidence.html_to_clean_lines(html)
        joined = "\n".join(lines)
        self.assertIn("Real Breach Details", joined)
        self.assertIn("500,000 customer records stolen", joined)


class TestRound7RegressionFixes(unittest.TestCase):
    def test_blackboard_nexi_and_crowd_global_alias_boundaries(self) -> None:
        bb_aliases = db.extract_victim_aliases("Blackboard Inc. (Anthology) 及全球高校客户（含 KU Leuven 等）")
        self.assertIn("blackboard", bb_aliases)
        self.assertIn("anthology", bb_aliases)
        self.assertFalse(any("ku leuven" in a or a.startswith("含") for a in bb_aliases), f"Unexpected alias: {bb_aliases}")

        self.assertEqual(db.normalize_victim_key("Nexi S.p.A."), "nexi")
        self.assertEqual(db.normalize_victim_key("Acme B.V."), "acme")
        self.assertEqual(db.normalize_victim_key("Example S.r.l."), "example")
        self.assertEqual(db.normalize_victim_key("Sample K.K."), "sample")
        self.assertEqual(db.extract_victim_aliases("暴露公网未修补 Microsoft IIS / Exchange 的全球企业机构"), [])

        ex_bb = {
            "victim": "Blackboard Inc. (Anthology) 及全球高校客户（含 KU Leuven 等）",
            "title": "Blackboard LMS 遭入侵",
            "disclosed_date": "2026-12-26",
            "related_cves": [],
            "country_codes": ["US"],
            "official_url": "",
            "references": [],
        }
        cand_bb = {
            "victim": "",
            "title": "Blackboard confirms security breach behind global LMS outage",
            "disclosed_date": "2026-12-29",
            "related_cves": [],
            "country_codes": ["GLOBAL"],
            "official_url": "",
            "references": [],
        }
        self.assertTrue(db.records_match(ex_bb, cand_bb, day_window=7))

    def test_recap_weekly_filters_and_gnews_cluster_dedup(self) -> None:
        for title in (
            "⚡ Recap: iPhone 0-Day, Halo2Shell, Uncensored AI Models, W3C Breach",
            "ThreatsDay: Signal Tip Line Hijack, Malicious AI Model Repo",
            "【資安週報】1221～1224，臺灣、印度及葡萄牙銀行接連傳出資安事件",
            "Weekly Roundup: Major breaches of the week",
        ):
            self.assertTrue(fetch_feeds.is_non_incident_news(title), f"Expected filtered: {title}")

        batch = [
            {"title": "據報內地逾50間支付機構遭黑客入侵 有企業被盜走數百萬元 - singtao.ca", "official_url": "https://news.google.com/rss/articles/a1", "disclosed_date": "2026-12-28"},
            {"title": "傳中國 50 多家支付機構遭 AI 駭客入侵，有企業被盜數百萬人民幣 - 鏈新聞 ABMedia", "official_url": "https://news.google.com/rss/articles/a2", "disclosed_date": "2026-12-28"},
            {"title": "中國逾50家支付系統遭AI駭客入侵！企業遭盜轉數百萬 - TVBS新聞", "official_url": "https://news.google.com/rss/articles/a3", "disclosed_date": "2026-12-28"},
            {"title": "日本鳥取銀行が外注先攻撃で取引先情報171先漏洩 - 日経", "official_url": "https://news.google.com/rss/articles/b1", "disclosed_date": "2026-12-28"},
            {"title": "Axis Bank Reports Cyberattack. Why Are Indian Banks Targeted - Outlet", "official_url": "https://news.google.com/rss/articles/e1", "disclosed_date": "2026-12-29"},
            {"title": "TD Bank Data Breach Exposes Social Security Numbers - Claim Depot", "official_url": "https://news.google.com/rss/articles/e2", "disclosed_date": "2026-12-29"},
            {"title": "Bank of Cyprus suspects cyberattack, suspends online banking - Media", "official_url": "https://news.google.com/rss/articles/e3", "disclosed_date": "2026-12-29"},
            {"title": "Maybank cyberattack takes S$227,000 from 138 Singapore customers - News", "official_url": "https://news.google.com/rss/articles/e4", "disclosed_date": "2026-12-29"},
            {"title": "Yonsei Data Breach: Bank Details Exposed, 5 Systems Hit - Media", "official_url": "https://news.google.com/rss/articles/e5", "disclosed_date": "2026-12-28"},
            {"title": "Vodafone confirms UK data breach exposed bank details - Media", "official_url": "https://news.google.com/rss/articles/e6", "disclosed_date": "2026-12-28"},
        ]
        flog: list[dict] = []
        kept = fetch_feeds.dedup_gnews_cluster(batch, filtered_log=flog)
        self.assertEqual(len(kept), 8)
        self.assertEqual(len(flog), 2)
        self.assertTrue(all(x["reason"] == "gnews_cluster_dup" for x in flog))

    def test_google_news_wrapper_url_blocked(self) -> None:
        self.assertIsNotNone(fetch_evidence.is_blocked_redirect_url("https://news.google.com/rss/articles/CBMiWmh0dHBz"))
        self.assertIsNotNone(fetch_evidence.is_blocked_redirect_url("https://news.google.com/read/CBMiWmh0dHBz"))
        self.assertIsNone(fetch_evidence.is_blocked_redirect_url("https://www.bleepingcomputer.com/news/security/example/"))

    def test_pending_clue_routing_priority_and_cli(self) -> None:
        rows = [
            {
                "incident_id": "INC-20261221-ORLANDO-HEALTH",
                "status": "ONGOING",
                "victim": "Orlando Health（含阿拉巴马州附属 Baptist Health 医院网络）",
                "title": "Orlando Health 遭网络攻击致系统中断",
                "disclosed_date": "2026-12-21",
                "incident_date": "2026-12-21",
                "country_codes": '["US"]',
                "related_cves": "[]",
                "official_url": "https://example.org/orlando-1",
                "references_json": "[]",
            },
            {
                "incident_id": "INC-20261226-ROGERS-CA",
                "status": "INVESTIGATING",
                "victim": "Rogers Communications Inc.",
                "title": "Rogers 披露数据泄露影响宽带与电视客户",
                "disclosed_date": "2026-12-26",
                "incident_date": "2026-12-26",
                "country_codes": '["CA"]',
                "related_cves": "[]",
                "official_url": "https://example.org/rogers-1",
                "references_json": "[]",
            },
        ]
        idx = db.prepare_clue_index(rows)
        incoming = [
            # 1) 8 days later follow-up -> alias_14d + UPD (contains confirms)
            {"incident_id": "INC-20261229-A1", "title": "Orlando Health confirms disruption caused by ARTEX", "victim": "", "disclosed_date": "2026-12-29", "country_codes": ["US"], "official_url": "https://example.org/orlando-2", "status": "INVESTIGATING"},
            # 2) Short brand match ("Rogers") -> short_brand + NORMAL
            {"incident_id": "INC-20261229-A2", "title": "Rogers shares FAQs for internet and TV subscribers", "victim": "", "disclosed_date": "2026-12-29", "country_codes": ["CA"], "official_url": "https://example.org/rogers-2", "status": "INVESTIGATING"},
            # 3) SEC 8-K must NEVER be routed into clue pool
            {"incident_id": "INC-20261229-SEC1", "title": "Rogers Corp 提交 SEC 8-K", "victim": "Rogers Corp", "disclosed_date": "2026-12-29", "country_codes": ["US"], "official_url": "https://www.sec.gov/Archives/edgar/data/1/2/doc.htm", "status": "INVESTIGATING"},
            # 4) DISPUTED unilateral claim must NEVER be routed into clue pool
            {"incident_id": "INC-20261229-DSP1", "title": "Orlando Health 疑遭勒索组织宣称攻击", "victim": "Orlando Health", "disclosed_date": "2026-12-29", "country_codes": ["US"], "official_url": "https://www.ransomware.live/id/xyz", "status": "DISPUTED"},
            # 5) Brand new unrelated incident must stay in to_ingest
            {"incident_id": "INC-20261229-NEW1", "title": "Contoso Logistics discloses ransomware attack", "victim": "", "disclosed_date": "2026-12-29", "country_codes": ["DE"], "official_url": "https://example.org/contoso", "status": "INVESTIGATING"},
            # 6) Exact URL already in DB must stay in to_ingest (left to idempotent upsert)
            {"incident_id": "INC-20261229-SAME", "title": "Orlando Health repeat", "victim": "", "disclosed_date": "2026-12-29", "country_codes": ["US"], "official_url": "https://example.org/orlando-1", "status": "INVESTIGATING"},
        ]
        to_ingest, clues = fetch_feeds.route_pending_clues(incoming, idx, day_window=14)
        self.assertEqual([x["incident_id"] for x in to_ingest], ["INC-20261229-SEC1", "INC-20261229-DSP1", "INC-20261229-NEW1", "INC-20261229-SAME"])
        self.assertEqual(len(clues), 2)
        by_url = {c["official_url"]: c for c in clues}
        self.assertEqual(by_url["https://example.org/orlando-2"]["match_reason"], "alias_14d")
        self.assertEqual(by_url["https://example.org/orlando-2"]["priority"], "UPD")
        self.assertEqual(by_url["https://example.org/rogers-2"]["match_reason"], "short_brand")
        self.assertEqual(by_url["https://example.org/rogers-2"]["priority"], "NORMAL")


if __name__ == "__main__":
    unittest.main()
