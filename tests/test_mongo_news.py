import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from pipeline.mongo import (
    candidates_from_payload,
    docs_to_candidates,
    query_cnvd,
    query_cnvd_by_scrape_days,
    query_news,
)


def cnvd_doc():
    return {
        "_id": "cnvd:2026-75604",
        "schema_version": 2,
        "code": "2026-75604",
        "title": "Next.js cache path traversal",
        "severity": "High",
        "cve_ids": ["CVE-2026-75604"],
        "source": {
            "provider": "cnvd",
            "detail_url": "https://cnvd.example/detail/CNVD-2026-75604",
        },
        "details": {
            "description": "Path traversal in the incremental cache.",
            "affected_products": ["Next.js"],
            "solution": "Upgrade to the fixed release.",
            "reference_links": ["https://vendor.example/advisory"],
        },
    }


def cnnvd_doc():
    return {
        "_id": "cnnvd:2026-39774431",
        "schema_version": 2,
        "code": "2026-39774431",
        "title": "CNNVD sample vulnerability",
        "severity": "高危",
        "cve_ids": ["CVE-2026-39774431"],
        "source": {
            "provider": "cnnvd",
            "detail_url": "https://cnnvd.example/detail/CNNVD-2026-39774431",
        },
        "details": {
            "cnnvdId": "CNNVD-2026-39774431",
            "vulName": "CNNVD sample vulnerability",
            "vulLevel": "高危",
            "vulDesc": "A product vulnerability description.",
            "vendorName": "Example Vendor",
            "productName": "Example Product",
            "fixStatus": "Install the released patch.",
            "officialPatchLink": "https://vendor.example/patch",
        },
    }


class MongoUnifiedNewsTests(unittest.TestCase):
    def test_provider_mapping_uses_news_schema_for_all_sources(self):
        avd_doc = {
            "_id": "avd:2026-75604",
            "source": {"provider": "avd"},
            "title": "Same CVE from AVD",
        }

        candidates = docs_to_candidates([avd_doc, cnvd_doc(), cnnvd_doc()])

        self.assertEqual([candidate["source"] for candidate in candidates], ["avd", "cnvd", "cnnvd"])
        cnvd = candidates[1]
        self.assertEqual(cnvd["record_id"], "cnvd:2026-75604")
        self.assertEqual(cnvd["candidate_id"], "cnvd:2026-75604")
        self.assertEqual(cnvd["cnvd_id"], "CNVD-2026-75604")
        self.assertEqual(cnvd["cve_id"], "CVE-2026-75604")
        self.assertEqual(cnvd["affected_products"], ["Next.js"])
        self.assertEqual(cnvd["severity"], "High")
        self.assertEqual(cnvd["references"], ["https://cnvd.example/detail/CNVD-2026-75604", "https://vendor.example/advisory"])
        self.assertEqual(cnvd["solution"], "Upgrade to the fixed release.")

        cnnvd = candidates[2]
        self.assertEqual(cnnvd["record_id"], "cnnvd:2026-39774431")
        self.assertEqual(cnnvd["source"], "cnnvd")
        self.assertEqual(cnnvd["cnvd_id"], "CNNVD-2026-39774431")
        self.assertEqual(cnnvd["affected_products"], ["Example Product"])
        self.assertEqual(cnnvd["vendors"], ["Example Vendor"])
        self.assertEqual(cnnvd["severity"], "High")
        self.assertEqual(cnnvd["references"], ["https://cnnvd.example/detail/CNNVD-2026-39774431", "https://vendor.example/patch"])
        self.assertEqual(cnnvd["solution"], "Install the released patch.")

    def test_query_targets_news_filters_providers_and_keeps_date_window(self):
        now = datetime(2026, 11, 27, 12, tzinfo=timezone.utc)
        cutoff = now - timedelta(days=7)
        with patch("pipeline.mongo.datetime", wraps=datetime) as clock, \
             patch("pipeline.mongo.run_mongo", return_value=[]) as run_mongo:
            clock.now.return_value = now
            query_news(
                ("cnvd", "cnnvd", "avd"),
                days=7,
                record_ids=["cnvd:2026-75604", "cnnvd:2026-39774431"],
            )

        self.assertEqual(run_mongo.call_args.args[0], {
            "source.provider": {"$in": ["avd", "cnnvd", "cnvd"]},
            "_id": {"$in": ["cnvd:2026-75604", "cnnvd:2026-39774431"]},
            "$or": [
                {"published_at": {"$gte": cutoff, "$lte": now}},
                {"published_at": {"$not": {"$type": "date"}}},
            ],
        })

    def test_publication_window_uses_only_valid_publisher_timestamps(self):
        now = datetime(2026, 11, 27, 12, tzinfo=timezone.utc)
        recent = "2026-11-26T01:00:00Z"
        old = "2026-11-20T11:59:59Z"
        nonpublication_dates = {"updated_at": recent, "observed_at": recent, "scraped_at": recent}
        docs = [
            {"_id": "recent", "published_at": recent, "observed_at": old},
            {"_id": "at-cutoff", "published_at": now - timedelta(days=7)},
            {"_id": "at-now", "published_at": {"$date": now.isoformat()}},
            {
                "_id": "old-publication",
                "published_at": old,
                "details": {"published_date": recent},
                **nonpublication_dates,
            },
            {"_id": "update-only", **nonpublication_dates},
            {"_id": "invalid-publication", "published_at": "2026-02-30", **nonpublication_dates},
            {"_id": "wrapped-update", "published_at": {"updated_at": recent}},
            {"_id": "future", "published_at": "2026-11-27T12:00:01Z", **nonpublication_dates},
            {
                "_id": "legacy-publication",
                "source": {"provider": "cnnvd"},
                "published_at": "2026-02-30",
                "details": {"cnnvd": {"publishTime": "2026/11/20 20:00", "updateTime": recent}},
            },
            {
                "_id": "legacy-update",
                "source": {"provider": "msrc"},
                "disclosure_date": recent,
                "details": {"current_release_date": recent},
            },
        ]
        with patch("pipeline.mongo.datetime", wraps=datetime) as clock, \
             patch("pipeline.mongo.run_mongo", return_value=docs):
            clock.now.return_value = now
            selected = query_news(days=7)

        self.assertEqual([doc["_id"] for doc in selected], ["recent", "at-cutoff", "at-now", "legacy-publication"])

    def test_plain_scrape_days_and_explicit_ids_remain_cnvd_only(self):
        recent_doc = {**cnvd_doc(), "published_at": datetime.now(timezone.utc).isoformat()}
        with patch("pipeline.mongo.run_mongo", return_value=[recent_doc]) as run_mongo:
            candidates = query_cnvd_by_scrape_days(7)
        self.assertEqual([candidate["source"] for candidate in candidates], ["cnvd"])
        query = run_mongo.call_args.args[0]
        self.assertEqual(query["source.provider"], {"$in": ["cnvd"]})
        self.assertIn("published_at", query["$or"][0])

        with patch("pipeline.mongo.run_mongo", return_value=[cnvd_doc()]) as run_mongo:
            candidates = query_cnvd(["CNVD-2026-75604"])
        self.assertEqual([candidate["record_id"] for candidate in candidates], ["cnvd:2026-75604"])
        self.assertEqual(run_mongo.call_args.args[0], {
            "source.provider": {"$in": ["cnvd"]},
            "_id": {"$in": ["cnvd:2026-75604"]},
        })

    def test_cluster_payload_refetches_every_provider_by_canonical_id(self):
        docs = [cnvd_doc(), cnnvd_doc(), {
            "_id": "avd:2026-75604",
            "code": "2026-75604",
            "source": {"provider": "avd"},
            "title": "AVD duplicate",
        }]
        payload = {
            "matches": [
                {"record_id": "cnnvd:2026-39774431", "source": "cnnvd", "id": "CNNVD-2026-39774431", "mark": 12},
                {"record_id": "cnvd:2026-75604", "source": "cnvd", "id": "CNVD-2026-75604", "mark": 10},
                {"record_id": "avd:2026-75604", "source": "avd", "id": "AVD-2026-75604"},
            ],
        }

        with patch("pipeline.mongo.run_mongo", return_value=docs) as run_mongo:
            candidates = candidates_from_payload(payload)

        self.assertEqual([candidate["record_id"] for candidate in candidates], [
            "cnnvd:2026-39774431", "cnvd:2026-75604", "avd:2026-75604",
        ])
        self.assertEqual([candidate["cnvd_id"] for candidate in candidates], [
            "CNNVD-2026-39774431", "CNVD-2026-75604", "AVD-2026-75604",
        ])
        self.assertEqual(run_mongo.call_args.args[0], {
            "source.provider": {"$type": "string", "$nin": [""]},
            "_id": {"$in": ["cnnvd:2026-39774431", "cnvd:2026-75604", "avd:2026-75604"]},
        })


if __name__ == "__main__":
    unittest.main()
