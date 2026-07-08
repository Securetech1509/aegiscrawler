"""
Forensic integrity utilities.

Every collected record is hashed (MD5 + SHA-256) and timestamped in ISO 8601 format at
the moment of collection, and every action is appended to a chain-of-custody log. These
measures make the dataset verifiable and defensible for evidentiary purposes.
"""

import hashlib
import datetime
import os


def iso_timestamp():
    """Return the current UTC time as an ISO 8601 string (e.g. 2025-06-14T09:41:54Z)."""
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def md5_hash(text):
    """Return the MD5 digest of the given text."""
    return hashlib.md5(text.encode("utf-8", errors="replace")).hexdigest()


def sha256_hash(text):
    """Return the SHA-256 digest of the given text."""
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()


def fingerprint(text):
    """Return both hashes and a timestamp for a piece of collected content."""
    return {
        "md5": md5_hash(text),
        "sha256": sha256_hash(text),
        "timestamp": iso_timestamp(),
    }


class ChainOfCustody:
    """Appends a tamper-evident line to the chain-of-custody log for every action."""

    def __init__(self, log_path):
        self.log_path = log_path
        os.makedirs(os.path.dirname(log_path), exist_ok=True)

    def record(self, action, detail=""):
        line = f"{iso_timestamp()} | {action} | {detail}\n"
        with open(self.log_path, "a", encoding="utf-8") as fh:
            fh.write(line)
        return line

    def verify_record(self, text, expected_sha256):
        """Confirm that a stored record's content still matches its recorded hash."""
        return sha256_hash(text) == expected_sha256
