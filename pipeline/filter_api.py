"""Inventory matching through the vendor-filter-service API.

The pipeline asks the service which records match the inventory instead of
reading MongoDB itself. The service applies webserver-rust's vendor matcher and
returns, for every matching record, the inventory rows it matches with the keys
the matcher's `classify` returns: `confidence`, `matched_vendor`,
`matched_product`, `row_number` and `evidence`.
"""

import json
import pathlib
import sys
import urllib.error
import urllib.request

# Most matched records asked from the service; the service refuses more than its own limit.
MATCH_LIMIT = 2000
REQUEST_TIMEOUT = 120


def call(cfg, method, path, body=None, content_type="application/json"):
    """Call the service. A failed request stops the pipeline, as the other clients do."""
    base = str(cfg.get("filter_api_url") or "").rstrip("/")
    if not base:
        sys.exit("filter_api_url is missing. Set the base URL of vendor-filter-service in config.json.")
    headers = {"Authorization": f"Bearer {str(cfg.get('filter_api_token') or '').strip()}"}
    data = None
    if body is not None:
        data = body if isinstance(body, bytes) else json.dumps(body).encode("utf-8")
        headers["Content-Type"] = content_type
    request = urllib.request.Request(base + path, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=REQUEST_TIMEOUT) as response:
            return json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", "replace").strip()
        sys.exit(f"Filter API request failed: {method} {path} -> HTTP {exc.code} {detail[:300]}")
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        sys.exit(f"Filter API request failed: {method} {path} ({exc})")
    except json.JSONDecodeError as exc:
        sys.exit(f"Filter API returned invalid JSON from {path}: {exc}")


def matching_documents(cfg, days):
    """Return `([(document, match), ...], inventory, scan)`.

    Each pair is one record published in the last `days` days that matches the
    inventory CSV, in the order the service returns them; `match` is the first
    inventory row the record matches. `inventory` is the filter the service built
    from the CSV, whose `rows` carry each product's aliases. `scan` holds the
    service's counts: `scanned`, `matched`, `by_confidence`, `truncated` and `elapsed_ms`.
    """
    csv_path = pathlib.Path(cfg.get("software_cluster_csv") or "cluster/software_cluster_summary_v3.csv")
    try:
        csv_bytes = csv_path.read_bytes()
    except OSError as exc:
        sys.exit(f"Cannot read the software inventory {csv_path}: {exc}")
    inventory = call(cfg, "POST", "/api/vendor-product/import", csv_bytes, "text/csv")["vendor_product_filter"]
    result = call(
        cfg,
        "POST",
        "/api/vendor-product/match-records",
        {"filter": inventory, "published_within_days": int(days), "limit": MATCH_LIMIT},
    )
    scan = {key: result.get(key) for key in ("scanned", "matched", "by_confidence", "truncated", "elapsed_ms")}
    return [(record["document"], record["rows"][0]) for record in result["records"]], inventory, scan
