import logging
import sys
from collections import Counter
from datetime import datetime, timezone

from pipeline.mongo import candidates_from_payload, query_news
from pipeline.news_schema import doc_display_id, doc_provider, doc_publication_time, doc_record_id, news_fields, norm_severity
from pipeline.vendor_matcher import classify, inventory_key, load_inventory


log = logging.getLogger(__name__)

SEVERITY_MARK = {"Critical": 400, "High": 300, "Medium": 200, "Low": 100}
INVENTORY_MARK = {"confirmed": 40, "probable": 20}


def freshness_points(published, today):
    if published is None:
        return 0
    age = (today - published.date()).days
    for days, points in ((7, 9), (30, 6), (90, 3)):
        if age <= days:
            return points
    return 0


def mark_match(severity, match, published, today):
    severity_points = SEVERITY_MARK.get(severity, 0)
    confidence = match["confidence"]
    inventory_points = INVENTORY_MARK[confidence]
    reasons = [
        f"severity:{severity}+{severity_points}",
        f"inventory:{confidence}:{match['matched_vendor']}/{match['matched_product']}+{inventory_points}",
        f"inventory_source:{match['evidence']['source']}",
    ]
    fresh = freshness_points(published, today)
    if fresh:
        reasons.append(f"freshness+{fresh}")
    return severity_points + inventory_points + fresh, reasons


def make_payload(matches):
    return {
        "cnvd_ids": [m["id"] for m in matches if m["source"] == "cnvd"],
        "cnnvd_ids": [m["id"] for m in matches if m["source"] == "cnnvd"],
        "record_ids": [m["record_id"] for m in matches],
        "matches": matches,
    }


def select_matches(matches, top_n, max_per_cluster):
    ranked = sorted(matches, key=lambda match: (
        -match["mark"], -SEVERITY_MARK.get(match["severity"], 0),
        match["published"], match["id"], match["record_id"],
    ))
    selected = []
    cluster_counts = Counter()
    for match in ranked:
        if len(selected) >= top_n:
            break
        group = match["cluster_id"]
        if max_per_cluster and cluster_counts[group] >= max_per_cluster:
            continue
        selected.append(match)
        cluster_counts[group] += 1
    return selected


def build_filtered_matches(cfg):
    rows = load_inventory(cfg.get("software_cluster_csv", "cluster/software_cluster_summary_v3.csv"))
    allowed = {norm_severity(s) for s in cfg.get("severity_filter", []) if str(s).strip()}
    days = cfg.get("vuln_match_scrape_days", cfg.get("scrape_days"))
    top_n = int(cfg.get("vuln_match_top_n", 20))
    max_per_cluster = int(cfg.get("vuln_match_max_per_cluster") or 0)
    if top_n < 0 or max_per_cluster < 0:
        raise ValueError("Inventory report limits must be non-negative")
    log.info("Inventory matching: %d product(s), severities=%s, publication_days=%s, top_n=%d, max_per_product=%d",
             len(rows), ", ".join(sorted(allowed)) or "all", days, top_n, max_per_cluster)

    matches = []
    counts = Counter()
    seen = set()
    today = datetime.now(timezone.utc).date()
    docs = query_news(None, days=days)
    log.info("Scanning %d record(s) across all news providers", len(docs))
    for doc in docs:
        source = doc_provider(doc)
        record_id = doc_record_id(doc, source) if source else ""
        if not record_id or record_id in seen:
            continue
        fields = news_fields(doc, source)
        severity = fields["severity"]
        if allowed and severity not in allowed:
            continue
        match = classify(doc, rows)
        if match is None:
            continue
        seen.add(record_id)
        counts[match["confidence"]] += 1
        published = doc_publication_time(doc)
        mark, reasons = mark_match(severity, match, published, today)
        vendor = match["matched_vendor"]
        product = match["matched_product"]
        matches.append({
            "source": source,
            "id": doc_display_id(doc, source) or record_id,
            "record_id": record_id,
            "severity": severity,
            "mark": mark,
            "mark_reasons": reasons,
            "matched_software": product,
            "cluster_id": inventory_key(vendor, product),
            "cluster_label": product,
            "published": published.isoformat() if published else "",
            "title": fields["title"],
        })
    selected = select_matches(matches, top_n, max_per_cluster)
    for index, item in enumerate(selected, 1):
        log.info("Shortlist #%d %s [%s] mark=%d product=%s", index, item["id"],
                 item["severity"], item["mark"], item["cluster_label"])
    return make_payload(selected), {
        "inventory_matches": len(matches),
        "confirmed": counts["confirmed"],
        "probable": counts["probable"],
        "shortfall": max(0, top_n - len(selected)),
    }


def load_filtered_candidates(cfg):
    try:
        payload, stats = build_filtered_matches(cfg)
    except ValueError as error:
        sys.exit(str(error))
    days = cfg.get("vuln_match_scrape_days", cfg.get("scrape_days"))
    candidates = candidates_from_payload(payload, days=days)
    if not candidates:
        sys.exit("No vulnerabilities matched the software inventory in the configured publication window.")
    return candidates, stats
