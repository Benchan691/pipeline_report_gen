import csv
import io
import json
import unittest
import urllib.error
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from pipeline import filter_api
from pipeline.cli import main
from pipeline.dependencies import Document, load_workbook
from pipeline.evidence import hydrate_cached_card, normalize_card
from pipeline.excel_report import weekly_region_blocks
from pipeline.match_verification import parse_verdicts
from pipeline.vuln_match import build_filtered_matches, load_filtered_candidates


ROOT = Path(__file__).resolve().parents[1]
INVENTORY_HEADER = ("vendor", "product", "vendor_aliases", "product_aliases")
INVENTORY_FIXTURE = [
    ("Acme, Inc.", "Widget", "ACME Labs", "W12|Widget Pro"),
    ("Orbit", "Java", "Orbit Software", "Orbit Java"),
    ("例子科技", "安全工具", "例子科技有限公司", "安全插件"),
]


def inventory_rows(values=INVENTORY_FIXTURE):
    """The filter vendor-filter-service builds from a CSV: one row per product, aliases included."""
    return [
        {"vendor": vendor, "product": product, "row_number": number,
         "vendor_aliases": [alias for alias in vendors.split("|") if alias],
         "product_aliases": [alias for alias in products.split("|") if alias]}
        for number, (vendor, product, vendors, products) in enumerate(values, 2)
    ]


def write_inventory(path, values=INVENTORY_FIXTURE):
    with path.open("w", encoding="utf-8-sig", newline="") as file:
        writer = csv.writer(file)
        writer.writerow(INVENTORY_HEADER)
        writer.writerows(values)
    return str(path)


def news_record(record_id, *, vendor="Acme", product="Widget", severity="High", provider="example"):
    return {
        "_id": record_id,
        "source": {"provider": provider},
        "code": "CVE-2026-10001",
        "cve_ids": ["CVE-2026-10001", "CVE-2026-10002"],
        "title": f"{product} security update",
        "vendor": vendor,
        "product": product,
        "severity": severity,
        "published_at": datetime.now(timezone.utc).isoformat(),
        "references": [f"https://example.test/advisories/{index}" for index in range(1, 7)],
    }


def matched(doc, row, rows, confidence="confirmed"):
    """A record as the service returns it: the document and its first matching inventory row."""
    inventory = rows[row]
    return {"document": doc, "rows": [{
        "confidence": confidence, "matched_vendor": inventory["vendor"], "matched_product": inventory["product"],
        "row_number": inventory["row_number"],
        "evidence": {"type": "structured_pair" if confidence == "confirmed" else "fallback_segment", "source": "title"},
    }]}


def filter_service(records, rows, requests=None):
    """Stand-in for filter_api.call that answers the import and the match-records request."""
    def call(cfg, method, path, body=None, content_type="application/json"):
        if requests is not None:
            requests.append((path, body, content_type))
        if path == "/api/vendor-product/import":
            return {"vendor_product_filter": {"enabled": True, "rows": rows}}
        return {"scanned": 50, "matched": len(records), "truncated": False, "elapsed_ms": 1,
                "by_confidence": {}, "records": records}
    return call


class VulnerabilityMatchTests(unittest.TestCase):
    def config(self, directory, values=INVENTORY_FIXTURE, **extra):
        return {"software_cluster_csv": write_inventory(Path(directory) / "inventory.csv", values),
                "filter_api_url": "http://127.0.0.1:8180", "filter_api_token": "secret",
                "vuln_match_top_n": 30, "vuln_match_max_per_cluster": 5, "vuln_match_scrape_days": 7, **extra}

    def test_shortlist_comes_from_the_service_without_mongodb(self):
        rows = inventory_rows()
        records = [matched(news_record("api-2", vendor="Orbit", product="Java"), 1, rows, "probable"),
                   matched(news_record("api-1"), 0, rows)]
        requests = []
        with TemporaryDirectory() as directory:
            cfg = self.config(directory)
            with patch("pipeline.filter_api.call", side_effect=filter_service(records, rows, requests)), \
                    patch("pipeline.mongo.query_news", side_effect=AssertionError("MongoDB must not be read")):
                candidates, stats = load_filtered_candidates(cfg)
            csv_bytes = Path(cfg["software_cluster_csv"]).read_bytes()
        self.assertEqual(requests, [
            ("/api/vendor-product/import", csv_bytes, "text/csv"),
            ("/api/vendor-product/match-records",
             {"filter": {"enabled": True, "rows": rows}, "published_within_days": 7, "limit": 2000},
             "application/json"),
        ])
        self.assertEqual(stats, {"inventory_matches": 2, "confirmed": 1, "probable": 1, "rejected": 0, "shortfall": 28})
        self.assertEqual([(c["record_id"], c["mark"], c["matched_software"]) for c in candidates],
                         [("api-1", 349, "Widget"), ("api-2", 329, "Java")])
        self.assertEqual(candidates[0]["doc"]["_id"], "api-1")

    def test_invalid_inventory_stops_before_matching(self):
        rejected = urllib.error.HTTPError("http://127.0.0.1:8180/api/vendor-product/import", 400, "Bad Request", {},
                                          io.BytesIO(b'{"error":"Row 2: expected four columns"}'))
        with TemporaryDirectory() as directory, \
                patch("pipeline.filter_api.urllib.request.urlopen", side_effect=rejected) as opened:
            with self.assertRaises(SystemExit) as stopped:
                load_filtered_candidates(self.config(directory))
        self.assertIn("HTTP 400", str(stopped.exception))
        self.assertIn("expected four columns", str(stopped.exception))
        opened.assert_called_once()

    def test_filter_api_errors_stop_the_pipeline(self):
        cfg = {"filter_api_url": "http://127.0.0.1:9/", "filter_api_token": "secret"}
        rejected = urllib.error.HTTPError(cfg["filter_api_url"], 401, "Unauthorized", {},
                                          io.BytesIO(b'{"error":"Missing or invalid API token."}'))
        with patch("pipeline.filter_api.urllib.request.urlopen", side_effect=rejected) as opened:
            with self.assertRaises(SystemExit) as stopped:
                filter_api.call(cfg, "POST", "/api/vendor-product/match-records", {"filter": {}})
        self.assertIn("HTTP 401", str(stopped.exception))
        self.assertIn("invalid API token", str(stopped.exception))
        request = opened.call_args.args[0]
        self.assertEqual(request.full_url, "http://127.0.0.1:9/api/vendor-product/match-records")
        self.assertEqual(request.get_header("Authorization"), "Bearer secret")
        with patch("pipeline.filter_api.urllib.request.urlopen", side_effect=urllib.error.URLError("refused")):
            with self.assertRaises(SystemExit):
                filter_api.call(cfg, "GET", "/healthz")
        with patch("pipeline.filter_api.urllib.request.urlopen") as opened:
            with self.assertRaises(SystemExit) as stopped:
                filter_api.call({"filter_api_url": ""}, "GET", "/healthz")
        self.assertIn("filter_api_url is missing", str(stopped.exception))
        opened.assert_not_called()

    def test_ai_answers_need_one_usable_item_per_match(self):
        text = json.dumps({"items": [
            {"key": "kept", "verified": True, "reason": "Names the product."},
            {"key": "rejected", "verified": "false", "reason": "Mentions the product."},
            {"key": "dup", "verified": True}, {"key": "dup", "verified": False},
            {"key": "unknown", "verified": True},
        ]})
        self.assertEqual(parse_verdicts(f"```json\n{text}\n```", ["kept", "rejected", "dup", "missing"]), {
            "kept": (True, "Names the product."), "rejected": (None, ""), "dup": (None, ""), "missing": (None, ""),
        })

    def test_scoring_prefers_severity_then_confidence_and_breaks_ties_by_record_id(self):
        rows = inventory_rows()
        high_confirmed = news_record("high-confirmed")
        critical_probable = news_record("critical-probable", severity="Critical")
        probable_b = news_record("b", vendor="Orbit", product="Java")
        probable_a = {**probable_b, "_id": "a"}
        records = [matched(probable_b, 1, rows, "probable"), matched(high_confirmed, 0, rows),
                   matched(probable_a, 1, rows, "probable"), matched(critical_probable, 0, rows, "probable")]
        with TemporaryDirectory() as directory, patch("pipeline.filter_api.call", side_effect=filter_service(records, rows)):
            payload, stats = build_filtered_matches(
                {**self.config(directory), "vuln_match_top_n": 3, "vuln_match_max_per_cluster": 1})
        self.assertEqual(payload["record_ids"], ["critical-probable", "a"])
        self.assertEqual(stats, {"inventory_matches": 4, "confirmed": 1, "probable": 3, "rejected": 0, "shortfall": 1})
        self.assertEqual(payload["matches"][0]["mark"], 429)

    def test_global_and_product_limits_apply_after_matching(self):
        values = [(f"Vendor {group}", f"Product {group}", "", "") for group in range(7)]
        rows = inventory_rows(values)
        docs = [news_record(f"{group}-{i}", vendor=vendor, product=product)
                for group, (vendor, product, _, _) in enumerate(values) for i in range(6)]
        records = [matched(doc, group, rows) for group in range(7) for doc in docs[group * 6:(group + 1) * 6]]
        records.append(matched(docs[0], 0, rows))  # The same record twice is one candidate.
        with TemporaryDirectory() as directory, patch("pipeline.filter_api.call", side_effect=filter_service(records, rows)):
            payload, stats = build_filtered_matches(
                {**self.config(directory, values), "vuln_match_top_n": 30, "vuln_match_max_per_cluster": 5})
        self.assertEqual(stats["inventory_matches"], 42)
        self.assertEqual(len(set(payload["record_ids"])), 30)
        self.assertEqual(sorted(Counter(m["cluster_id"] for m in payload["matches"]).values()), [5] * 6)

    def test_ai_check_rejects_probable_matches_that_only_mention_the_product(self):
        rows = inventory_rows()

        def probable(record_id, title):
            doc = news_record(record_id)
            doc["title"] = title
            return doc

        setting, editor, silent = (probable(record_id, title) for record_id, title in (
            ("setting", "OS command injection in the Widget settings page of a router"),
            ("editor", "Widget Pro code execution"),
            ("silent", "W12 issue"),
        ))
        records = [matched(news_record("confirmed"), 0, rows), matched(setting, 0, rows, "probable"),
                   matched(editor, 0, rows, "probable"), matched(silent, 0, rows, "probable")]
        answers = {"setting": (False, "Widget is a setting of the router."), "editor": (True, "Names the product.")}

        def ai(base_url, model, system, user, **options):
            items = json.loads(user)["items"]
            return json.dumps({"items": [{"key": item["key"], "verified": answers[item["key"]][0],
                                          "reason": answers[item["key"]][1]}
                                         for item in items if item["key"] in answers]})

        with TemporaryDirectory() as directory, \
                patch("pipeline.filter_api.call", side_effect=filter_service(records, rows)), \
                patch("pipeline.match_verification.call_ai", side_effect=ai) as asked:
            payload, stats = build_filtered_matches(
                {**self.config(directory), "ai_base_url": "http://example.test", "ai_model": "test"})
        self.assertEqual(payload["record_ids"], ["confirmed", "editor", "silent"])
        self.assertEqual(stats, {"inventory_matches": 3, "confirmed": 1, "probable": 2, "rejected": 1, "shortfall": 27})
        self.assertEqual(payload["matches"][1]["mark_reasons"][-1], "inventory_check:ai")
        self.assertNotIn("inventory_check:ai", payload["matches"][2]["mark_reasons"])
        items = json.loads(asked.call_args.args[3])["items"]
        self.assertEqual([item["key"] for item in items], ["setting", "editor", "silent"])  # Confirmed matches are not asked.
        self.assertEqual(items[0]["inventory"], {"vendor": "Acme, Inc.", "product": "Widget",
                                                 "vendor_aliases": ["ACME Labs"], "product_aliases": ["W12", "Widget Pro"]})
        self.assertTrue(items[0]["advisory"]["title"].startswith("OS command injection"))

    def test_ai_check_failure_keeps_probable_matches(self):
        rows = inventory_rows()
        records = [matched(news_record("first"), 0, rows, "probable"), matched(news_record("second"), 0, rows, "probable")]
        ai_config = {"ai_base_url": "http://example.test", "ai_model": "test"}
        with TemporaryDirectory() as directory:
            cfg = self.config(directory)
            with patch("pipeline.filter_api.call", side_effect=filter_service(records, rows)), \
                    patch("pipeline.match_verification.call_ai", side_effect=SystemExit("AI request failed")) as asked:
                payload, stats = build_filtered_matches({**cfg, **ai_config})
            asked.assert_called_once()
            self.assertEqual((len(payload["record_ids"]), stats["rejected"]), (2, 0))
            self.assertTrue(all("inventory_check:ai" not in m["mark_reasons"] for m in payload["matches"]))
            with patch("pipeline.filter_api.call", side_effect=filter_service(records, rows)), \
                    patch("pipeline.match_verification.call_ai") as asked:
                payload, _ = build_filtered_matches(cfg)  # Without AI configuration.
            asked.assert_not_called()
            self.assertEqual(len(payload["record_ids"]), 2)

    def test_cache_refreshes_match_metadata_and_reuses_summary(self):
        metadata = {"cluster_label": "Widget", "matched_software": "Widget", "mark": 349,
                    "mark_reasons": ["inventory:confirmed:Acme/Widget+40"]}
        candidate = {"record_id": "example:1", "cnvd_id": "CVE-2026-10001", "search_id": "CVE-2026-10001",
                     "title": "Widget", "source": "example", "doc": {}, **metadata}
        cached = {"what_happened": {"zh": "已保存的摘要", "en": "Saved summary"}, "cluster_label": "Old label",
                  "matched_software": "Old label", "mark": 200, "mark_reasons": ["llm_related:high"]}
        card = hydrate_cached_card(candidate, cached)
        self.assertEqual({key: card[key] for key in metadata}, metadata)
        self.assertEqual(card["what_happened"], cached["what_happened"])
        self.assertEqual(cached["cluster_label"], "Old label")

    def test_cluster_match_reads_no_mongodb_and_builds_no_reports(self):
        rows = inventory_rows()
        with TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "config.json").write_text(json.dumps({
                "software_cluster_csv": write_inventory(root / "inventory.csv"),
                "vuln_match_scrape_days": 7,
                "vuln_match_max_rejected": -1,  # A legacy key is ignored.
            }))
            with (
                patch("pipeline.config.PROJECT_ROOT", root), patch("pipeline.config.load_dotenv"),
                patch("sys.argv", ["main.py", "--cluster-match"]),
                patch("pipeline.filter_api.call",
                      side_effect=filter_service([matched(news_record("opaque-mongo-key"), 0, rows)], rows)) as service,
                patch("pipeline.mongo.query_news", side_effect=AssertionError("MongoDB must not be read")),
                patch("pipeline.cli.check_ai_connectivity") as preflight,
                patch("pipeline.match_verification.call_ai") as ai,
                patch("pipeline.cli.search_mod.search_candidates") as search,
            ):
                main()
            self.assertEqual(service.call_count, 2)
            preflight.assert_not_called()
            ai.assert_not_called()
            search.assert_not_called()

    def test_local_pipeline_enriches_only_selected_records_and_builds_reports(self):
        rows = inventory_rows()
        with TemporaryDirectory() as directory:
            root = Path(directory)
            config = {
                "software_cluster_csv": write_inventory(root / "inventory.csv"),
                "use_filtered_vuln_ids": True, "scrape_days": 7, "vuln_match_scrape_days": 7,
                "vuln_match_max_per_cluster": 1, "vuln_match_top_n": 2, "severity_filter": ["High", "Critical"],
                "ai_model": "test", "ai_base_url": "http://example.test", "email_delivery": "attachment",
                "output_root": str(root / "output"), "evidence_json": str(root / "evidence.json"),
                "output_docx": "report.docx", "output_weekly_excel": "weekly.xlsx",
                "docx_template": str(ROOT / "templates/report.docx"),
                "weekly_excel_template": str(ROOT / "templates/weekly_disclosure.xlsx"),
            }
            (root / "config.json").write_text(json.dumps(config))
            docs = [
                news_record("winner", severity="Critical"), news_record("capped"),
                news_record("other-winner", vendor="Orbit", product="Java", provider="other"),
            ]
            expected = ["winner", "other-winner"]
            records = [matched(docs[0], 0, rows), matched(docs[1], 0, rows), matched(docs[2], 1, rows)]

            def search_selected(candidates, _cfg):
                self.assertEqual([c["record_id"] for c in candidates], expected)
                return [{"record_id": c["record_id"], "candidate_id": c["candidate_id"],
                         "task_type": "what_happened", "url": c["references"][0]} for c in candidates]

            def summarize_selected(candidates, results, _cfg):
                self.assertEqual([c["record_id"] for c in candidates], expected)
                self.assertEqual([r["record_id"] for r in results], expected)
                return [normalize_card({"what_happened": "示例漏洞", "confidence": "high"}, result, candidate)
                        for candidate, result in zip(candidates, results)]

            with (
                patch("pipeline.config.PROJECT_ROOT", root), patch("pipeline.config.load_dotenv"),
                patch("sys.argv", ["main.py", "--local-only"]),
                patch("pipeline.filter_api.call", side_effect=filter_service(records, rows)),
                patch("pipeline.cli.check_ai_connectivity"), patch("pipeline.cli.add_english_translations", side_effect=lambda cards, _: cards),
                patch("pipeline.cli.search_mod.search_candidates", side_effect=search_selected) as search,
                patch("pipeline.cli.extract_evidence_cards", side_effect=summarize_selected) as summarize,
                patch("pipeline.report_identity.call_ai", return_value='{"items":[]}'),
                patch("pipeline.cli.send_email_from_folder") as send,
            ):
                main()
            search.assert_called_once()
            summarize.assert_called_once()
            send.assert_not_called()
            folder, = (root / "output").iterdir()
            for path in folder.glob("*.docx"):
                doc = Document(path)
                self.assertEqual(len(doc.tables), 2)
                for table in doc.tables:
                    self.assertEqual(table.rows[1].cells[1].text, "CVE-2026-10001")
                    self.assertEqual(table.rows[6].cells[0].text.count("https://example.test/advisories/"), 5)
                    self.assertFalse(table.autofit)
            self.assertEqual(len(list(folder.glob("*.docx"))), 2)
            sheet = load_workbook(next(folder.glob("*.xlsx"))).active
            for start, end, _ in weekly_region_blocks(sheet):
                self.assertEqual([sheet.cell(row, 3).value for row in range(start, end + 1) if sheet.cell(row, 3).value],
                                 ["CVE-2026-10001"] * 2)
            cards = json.loads((root / "evidence.json").read_text())["vulnerability_cards"]
            self.assertTrue(all(len(c["cve_ids"]) == 2 and len(c["references"]) == 6 for c in cards))
