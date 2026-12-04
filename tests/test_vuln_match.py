import csv
import json
import unittest
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from pipeline.cli import main
from pipeline.dependencies import Document, load_workbook
from pipeline.evidence import hydrate_cached_card, normalize_card
from pipeline.excel_report import weekly_region_blocks
from pipeline.vendor_matcher import classify, load_inventory
from pipeline.vuln_match import build_filtered_matches


ROOT = Path(__file__).resolve().parents[1]
INVENTORY_HEADER = ("vendor", "product", "vendor_aliases", "product_aliases")
INVENTORY_FIXTURE = [
    ("Acme, Inc.", "Widget", "ACME Labs", "W12|Widget Pro"),
    ("Orbit", "Java", "Orbit Software", "Orbit Java"),
    ("例子科技", "安全工具", "例子科技有限公司", "安全插件"),
]
MATCH_CASES = [
    ("root pair and company suffix", {"vendor": "ACME Corporation", "product": "Widget"}, "confirmed", 2),
    ("paired aliases", {"details": {"affected": [{"vendor": "Acme Labs LLC", "product": "W12"}]}}, "confirmed", 2),
    ("CNA pair", {"details": {"containers": {"cna": {"affected": [
        {"vendor": "Acme", "product": "Widget Pro"},
    ]}}}}, "confirmed", 2),
    ("package pair", {"details": {"vulnerabilities": [{"package": {"ecosystem": "Orbit", "name": "Java"}}]}}, "confirmed", 3),
    ("affected entry object", {"affected_products": {"manufacturer": "Acme", "product_name": "Widget"}}, "confirmed", 2),
    ("nested vulnerability information", {"details": {"description": {"vulnerability_information": {
        "vendor": "例子科技", "product": "安全插件",
    }}}}, "confirmed", 4),
    ("crossed entries", {"details": {"affected": [
        {"vendor": "Acme", "product": "Other"}, {"vendor": "Other", "product": "Widget"},
    ]}}, None, None),
    ("text fallback", {"title": "ACME Labs W12 issue"}, "probable", 2),
    ("one nested text value", {"details": {"description": [{"value": "Orbit Software Java issue"}]}}, "probable", 3),
    ("CSV row order", {"title": "Orbit Java and Acme Widget"}, "probable", 2),
    ("CJK spaces", {"title": "例 子 科 技 的 安 全 工 具"}, "probable", 4),
    ("conflicting complete pair", {"vendor": "Other", "product": "Widget", "title": "Acme Widget"}, None, None),
    ("substring", {"title": "Orbit JavaScript"}, None, None),
    ("product only", {"product": "Widget", "title": "Issue in Widget"}, None, None),
    ("split fields", {"title": "Widget", "summary": "Acme"}, None, None),
    ("split text array", {"description": [{"value": "Acme"}, {"value": "Widget"}]}, None, None),
    ("unrelated fields", {"references": ["Acme Widget"], "description": {"other": "Acme Widget"}}, None, None),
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


class VulnerabilityMatchTests(unittest.TestCase):
    def test_new_inventory_loads_with_aliases(self):
        rows = load_inventory(ROOT / "cluster/software_cluster_summary_v3.csv")
        self.assertEqual(len(rows), 231)
        match = classify({"vendor": "二三四五", "product": "2345加速浏览器"}, rows)
        self.assertEqual(match["matched_product"], "2345 Explorer")

    def test_csv_validation_fails_before_querying_mongo(self):
        for contents, message in (
            ("", "expected columns"),
            ("cluster_id_v3,cluster_label_v3\nC001,Widget\n", "expected columns"),
            (",".join(INVENTORY_HEADER) + "\n", "at least one"),
            (",".join(INVENTORY_HEADER) + "\nAcme,Widget,\n", "four columns"),
            (",".join(INVENTORY_HEADER) + '\n"Unclosed,Widget,,\n', "unexpected end"),
            (",".join(INVENTORY_HEADER) + "\nAcme,unknown,,\n", "invalid product"),
            (",".join(INVENTORY_HEADER) + "\nAcme,Widget,," + "|".join(f"Widget {i}" for i in range(11)),
             "more than 10 product aliases"),
        ):
            with self.subTest(message=message), TemporaryDirectory() as directory:
                path = Path(directory) / "inventory.csv"
                path.write_text(contents, encoding="utf-8")
                with patch("pipeline.vuln_match.query_news") as query:
                    with self.assertRaisesRegex(ValueError, message):
                        build_filtered_matches({"software_cluster_csv": str(path)})
                query.assert_not_called()

    def test_rust_match_rules(self):
        with TemporaryDirectory() as directory:
            rows = load_inventory(write_inventory(Path(directory) / "inventory.csv"))
        for label, document, confidence, row_number in MATCH_CASES:
            with self.subTest(case=label):
                matched = classify(document, rows)
                if confidence is None:
                    self.assertIsNone(matched)
                else:
                    self.assertEqual((matched["confidence"], matched["row_number"]), (confidence, row_number))
                    expected_type = "structured_pair" if confidence == "confirmed" else "fallback_segment"
                    self.assertEqual(matched["evidence"]["type"], expected_type)

    def test_scoring_prefers_severity_then_confidence_and_breaks_ties_by_record_id(self):
        high_confirmed = news_record("high-confirmed")
        critical_probable = news_record("critical-probable", severity="Critical")
        probable_b = news_record("b", product="Java", vendor="Orbit")
        for doc, title in ((critical_probable, "Acme Widget"), (probable_b, "Orbit Java")):
            doc.pop("vendor")
            doc.pop("product")
            doc["title"] = title
        probable_a = {**probable_b, "_id": "a"}
        with TemporaryDirectory() as directory:
            cfg = {"software_cluster_csv": write_inventory(Path(directory) / "inventory.csv"),
                   "vuln_match_top_n": 3, "vuln_match_max_per_cluster": 1, "vuln_match_scrape_days": 7}
            with patch("pipeline.vuln_match.query_news", return_value=[probable_b, high_confirmed, probable_a, critical_probable]) as query:
                payload, stats = build_filtered_matches(cfg)
            query.assert_called_once_with(None, days=7)
        self.assertEqual(payload["record_ids"], ["critical-probable", "a"])
        self.assertEqual(stats, {"inventory_matches": 4, "confirmed": 1, "probable": 3, "shortfall": 1})
        self.assertEqual(payload["matches"][0]["mark"], 429)

    def test_global_and_product_limits_apply_after_matching(self):
        rows = [(f"Vendor {group}", f"Product {group}", "", "") for group in range(7)]
        docs = [news_record(f"{group}-{i}", vendor=vendor, product=product)
                for group, (vendor, product, _, _) in enumerate(rows) for i in range(6)]
        docs.extend((docs[0], news_record("product-only", vendor="")))
        with TemporaryDirectory() as directory, patch("pipeline.vuln_match.query_news", return_value=docs):
            cfg = {"software_cluster_csv": write_inventory(Path(directory) / "inventory.csv", rows),
                   "vuln_match_top_n": 30, "vuln_match_max_per_cluster": 5}
            payload, stats = build_filtered_matches(cfg)
        self.assertEqual(stats["inventory_matches"], 42)
        self.assertEqual(len(set(payload["record_ids"])), 30)
        self.assertEqual(sorted(Counter(m["cluster_id"] for m in payload["matches"]).values()), [5] * 6)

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

    def test_cluster_match_needs_no_ai_or_search_config(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "config.json").write_text(json.dumps({
                "software_cluster_csv": write_inventory(root / "inventory.csv"),
                "vuln_match_scrape_days": 7,
                "vuln_match_max_rejected": -1,  # A legacy key is ignored.
            }))
            doc = news_record("opaque-mongo-key")
            with (
                patch("pipeline.config.PROJECT_ROOT", root), patch("pipeline.config.load_dotenv"),
                patch("sys.argv", ["main.py", "--cluster-match"]),
                patch("pipeline.mongo.run_mongo", return_value=[doc]) as query,
                patch("pipeline.cli.check_ai_connectivity") as preflight,
                patch("pipeline.evidence.call_ai") as ai,
                patch("pipeline.cli.search_mod.search_candidates") as search,
            ):
                main()
            self.assertEqual(query.call_args_list[-1].args[0]["_id"], {"$in": ["opaque-mongo-key"]})
            preflight.assert_not_called()
            ai.assert_not_called()
            search.assert_not_called()

    def test_local_pipeline_enriches_only_selected_records_and_builds_reports(self):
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
                news_record("wrong-vendor", vendor="Another", severity="Critical"),
            ]
            expected = ["winner", "other-winner"]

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
                patch("pipeline.mongo.run_mongo", return_value=docs),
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
