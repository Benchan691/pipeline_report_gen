import logging
import sys
from collections import Counter
from datetime import datetime, timezone

from pipeline import filter_api
from pipeline.match_verification import verify_matches
from pipeline.mongo import candidates_from_payload
from pipeline.news_schema import doc_display_id, doc_provider, doc_publication_time, doc_record_id, news_fields, norm_severity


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
    allowed = {norm_severity(s) for s in cfg.get("severity_filter", []) if str(s).strip()}
    days = cfg.get("vuln_match_scrape_days", cfg.get("scrape_days"))
    top_n = int(cfg.get("vuln_match_top_n", 20))
    max_per_cluster = int(cfg.get("vuln_match_max_per_cluster") or 0)
    if top_n < 0 or max_per_cluster < 0:
        raise ValueError("Inventory report limits must be non-negative")
    matched, inventory, scan = filter_api.matching_documents(cfg, days)
    log.info("Inventory matching: %d product(s), severities=%s, publication_days=%s, top_n=%d, max_per_product=%d",
             len(inventory["rows"]), ", ".join(sorted(allowed)) or "all", days, top_n, max_per_cluster)
    if scan["truncated"]:
        log.warning("Filter API stopped at its match or scan limit, so later records were not checked; raise the service limits")
    log.info("Filter API: scanned %d record(s), matched %d (%s) in %s ms",
             scan["scanned"], scan["matched"], scan["by_confidence"], scan["elapsed_ms"])

    # A confirmed match names the inventory vendor and product as a pair; a probable one only mentions both names.
    probable = [
        (doc_record_id(doc, doc_provider(doc)), doc, doc_provider(doc), match)
        for doc, match in matched if match["confidence"] == "probable" and doc_provider(doc)
    ]
    verdicts = verify_matches(probable, inventory["rows"], cfg)

    matches = []
    counts = Counter()
    rejected = 0
    seen = set()
    today = datetime.now(timezone.utc).date()
    for doc, match in matched:
        source = doc_provider(doc)
        record_id = doc_record_id(doc, source) if source else ""
        if not record_id or record_id in seen:
            continue
        fields = news_fields(doc, source)
        severity = fields["severity"]
        if allowed and severity not in allowed:
            continue
        verified, reason = verdicts.get(record_id, (None, ""))
        if verified is False:
            rejected += 1
            log.info("AI check rejected %s for %s: %s", record_id, match["matched_product"], reason)
            continue
        seen.add(record_id)
        counts[match["confidence"]] += 1
        published = doc_publication_time(doc)
        mark, reasons = mark_match(severity, match, published, today)
        if verified:
            log.info("AI check kept %s for %s: %s", record_id, match["matched_product"], reason)
            reasons.append("inventory_check:ai")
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
            "cluster_id": match["row_number"],
            "cluster_label": product,
            "published": published.isoformat() if published else "",
            "title": fields["title"],
        })
    selected = select_matches(matches, top_n, max_per_cluster)
    for index, item in enumerate(selected, 1):
        log.info("Shortlist #%d %s [%s] mark=%d product=%s", index, item["id"],
                 item["severity"], item["mark"], item["cluster_label"])
    payload = make_payload(selected)
    # The service already returned these records, so they are not read from MongoDB again.
    payload["documents"] = {doc_record_id(doc, doc_provider(doc)): doc for doc, _ in matched if doc_provider(doc)}
    return payload, {
        "inventory_matches": len(matches),
        "confirmed": counts["confirmed"],
        "probable": counts["probable"],
        "rejected": rejected,
        "shortfall": max(0, top_n - len(selected)),
    }


def load_filtered_candidates(cfg):
    try:
        payload, stats = build_filtered_matches(cfg)
    except ValueError as error:
        sys.exit(str(error))
    days = cfg.get("vuln_match_scrape_days", cfg.get("scrape_days"))
    candidates = candidates_from_payload(payload, days=days, documents=payload.get("documents"))
    if not candidates:
        sys.exit("No vulnerabilities matched the software inventory in the configured publication window.")
    return candidates, stats
