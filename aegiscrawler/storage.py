"""
Storage layer.

Writes structured records to newline-delimited JSON (one record per line) and to CSV.
Both formats preserve the forensic metadata (hashes, timestamp) for each record.
"""

import json
import csv
import os


CSV_FIELDS = [
    "log_id", "source", "title", "categories", "keyword_hits",
    "timestamp", "md5", "sha256", "storage",
]


def ensure_dirs(*paths):
    for p in paths:
        d = os.path.dirname(p)
        if d:
            os.makedirs(d, exist_ok=True)


def append_jsonl(path, record):
    """Append one record as a JSON line."""
    ensure_dirs(path)
    with open(path, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(record, ensure_ascii=False) + "\n")


def append_csv(path, record):
    """Append one record to the CSV file, writing a header if the file is new."""
    ensure_dirs(path)
    new_file = not os.path.exists(path) or os.path.getsize(path) == 0
    with open(path, "a", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=CSV_FIELDS, extrasaction="ignore")
        if new_file:
            writer.writeheader()
        row = dict(record)
        # flatten list fields for CSV
        row["categories"] = "; ".join(record.get("categories", []))
        row["keyword_hits"] = "; ".join(record.get("keyword_hits", []))
        writer.writerow(row)


def load_jsonl(path):
    """Load all records from a JSON-lines file."""
    records = []
    if not os.path.exists(path):
        return records
    with open(path, "r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                try:
                    records.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
    return records
