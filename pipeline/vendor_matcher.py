"""Port the confirmed and probable rules from webserver-rust's vendor_matcher.rs."""

import csv
from dataclasses import dataclass
from io import StringIO
from pathlib import Path


HEADERS = ("vendor", "product", "vendor_aliases", "product_aliases")
COMPANY_SUFFIXES = {
    "co", "company", "corp", "corporation", "gmbh", "inc", "incorporated",
    "limited", "llc", "ltd", "plc",
}
UNKNOWN_IDENTITIES = {"", "*", "n a", "na", "none", "not specified", "unknown", "unspecified"}
STRUCTURED_FIELDS = (
    ("vendor", "product"),
    ("details.vendor", "details.product"),
    ("details.affectedVendor", "details.affectedProduct"),
    ("details.description.vulnerability_information.vendor",
     "details.description.vulnerability_information.product"),
)
STRUCTURED_COLLECTIONS = (
    "details.affected", "details.containers.cna.affected", "details.affected_software",
    "details.affected_products", "details.vulnerabilities", "affected",
    "affected_products", "affected_software",
)
TEXT_FIELDS = (
    "affected", "affected_products", "affected_software", "systems_affected",
    "affected_systems", "products", "product_names", "title", "description",
    "descriptions", "summary", "impacts", "details.affected", "details.affected_products",
    "details.affected_software", "details.systems_affected", "details.affected_systems",
    "details.products", "details.product_names", "details.affectedProduct",
    "details.affectedSystem", "details.affectedVendor", "details.description",
    "details.descriptions", "details.summary", "details.content",
    "details.targeted_technologies", "details.containers.cna.descriptions",
)


@dataclass(frozen=True)
class InventoryRow:
    vendor: str
    product: str
    row_number: int
    vendor_keys: frozenset[str]
    product_keys: frozenset[str]


def _key(text):
    return " ".join("".join(c if c.isalnum() or c == "_" else " " for c in text.lower()).split())


def _vendor_key(text):
    tokens = _key(text).split()
    while len(tokens) > 1 and tokens[-1] in COMPANY_SUFFIXES:
        tokens.pop()
    return " ".join(tokens)


def inventory_key(vendor, product):
    return f"{_vendor_key(vendor)}:{_key(product)}"


def _aliases(value):
    return [alias.strip() for alias in value.split("|") if alias.strip()]


def load_inventory(filename):
    path = Path(filename)
    try:
        with path.open("rb") as file:
            data = file.read(1024 * 1024 + 1)
        if len(data) > 1024 * 1024:
            raise ValueError("file exceeds 1 MiB")
        reader = csv.reader(StringIO(data.decode("utf-8-sig"), newline=""), strict=True)
        records = (record for record in reader if record)
        if tuple(next(records, ())) != HEADERS:
            raise ValueError(f"expected columns {', '.join(HEADERS)}")
        rows = []
        text_size = 0
        for row_number, record in enumerate(records, start=2):
            if len(record) != len(HEADERS):
                raise ValueError(f"row {row_number} must have four columns")
            if len(rows) >= 500:
                raise ValueError("expected at most 500 data rows")
            vendor, product, vendor_aliases, product_aliases = (value.strip() for value in record)
            vendors = [vendor, *_aliases(vendor_aliases)]
            products = [product, *_aliases(product_aliases)]
            for field, names in (("vendor", vendors), ("product", products)):
                if len(names) > 11:
                    raise ValueError(f"row {row_number} has more than 10 {field} aliases")
                if any(len(name) > 200 or _key(name) in UNKNOWN_IDENTITIES for name in names):
                    raise ValueError(f"row {row_number} has an invalid {field} or alias")
                text_size += sum(len(name) for name in names)
            rows.append(InventoryRow(
                vendor, product, row_number,
                frozenset(_vendor_key(name) for name in vendors),
                frozenset(_key(name) for name in products),
            ))
        if not rows:
            raise ValueError("expected at least one data row")
        if text_size > 100_000:
            raise ValueError("inventory text exceeds 100,000 characters")
        return rows
    except (OSError, ValueError, csv.Error) as error:
        raise ValueError(f"Invalid software inventory {path}: {error}") from error


def _path(document, path):
    for key in path.split("."):
        if not isinstance(document, dict):
            return None
        document = document.get(key)
    return document


def _first_string(obj, keys):
    if not isinstance(obj, dict):
        return ""
    return next((value for key in keys if isinstance(value := obj.get(key), str) and value.strip()), "")


def _structured_pairs(document):
    for vendor_path, product_path in STRUCTURED_FIELDS:
        vendor = _path(document, vendor_path)
        product = _path(document, product_path)
        vendor = vendor.strip() if isinstance(vendor, str) else ""
        product = product.strip() if isinstance(product, str) else ""
        if vendor or product:
            yield f"{vendor_path}/{product_path.rsplit('.', 1)[-1]}", vendor, product
    for path in STRUCTURED_COLLECTIONS:
        entries = _path(document, path)
        for index, entry in enumerate(entries if isinstance(entries, list) else [entries]):
            if not isinstance(entry, dict):
                continue
            package = entry.get("package")
            vendor = _first_string(entry, ("vendor", "vendor_name", "manufacturer", "affectedVendor"))
            product = _first_string(entry, ("product", "product_name", "packageName", "affectedProduct", "affected"))
            if not vendor:
                vendor = _first_string(package, ("ecosystem", "vendor", "vendor_name", "manufacturer"))
            if not product:
                product = _first_string(package, ("name", "product", "product_name", "packageName"))
            if vendor or product:
                yield f"{path}[{index}]", vendor, product


def _text_segments(value):
    if isinstance(value, str) and value.strip():
        yield value.strip()
    elif isinstance(value, list):
        for item in value:
            yield from _text_segments(item)
    elif isinstance(value, dict):
        yield from _text_segments(value.get("value"))


def _contains(segment, phrase):
    if any("\u3040" <= char <= "\u9fff" or "\uac00" <= char <= "\ud7af" for char in phrase):
        return phrase.replace(" ", "") in segment.replace(" ", "")
    return f" {phrase} " in f" {segment} "


def _match(row, confidence, evidence):
    return {
        "confidence": confidence,
        "matched_vendor": row.vendor,
        "matched_product": row.product,
        "row_number": row.row_number,
        "evidence": evidence,
    }


def classify(document, rows):
    pairs = [(path, vendor, product, _vendor_key(vendor), _key(product))
             for path, vendor, product in _structured_pairs(document)]
    complete_pair = any(vendor not in UNKNOWN_IDENTITIES and product not in UNKNOWN_IDENTITIES
                        for _, _, _, vendor, product in pairs)
    segments = []
    if not complete_pair:
        segments = [(path, segment, _key(segment)) for path in TEXT_FIELDS
                    for segment in _text_segments(_path(document, path))]
    for row in rows:
        for source, vendor, product, vendor_key, product_key in pairs:
            if vendor_key in row.vendor_keys and product_key in row.product_keys:
                return _match(row, "confirmed", {"type": "structured_pair", "source": source,
                                                 "vendor": vendor, "product": product})
        for source, text, segment in segments:
            if (any(_contains(segment, vendor) for vendor in row.vendor_keys)
                    and any(_contains(segment, product) for product in row.product_keys)):
                return _match(row, "probable", {"type": "fallback_segment", "source": source, "text": text})
    return None
