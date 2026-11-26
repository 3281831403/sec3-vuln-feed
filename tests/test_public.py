"""Public behavior tests for the vulnerability feed synchronizer."""

import hashlib
import hmac
import json
from copy import deepcopy

from vulnfeed.sync import (
    check_signature,
    check_version,
    feed_batch,
    merge_entries,
    parse_feed,
)


def _sign(doc, secret):
    payload = {
        "source": doc.get("source"),
        "version": doc.get("version"),
        "entries": sorted(
            doc.get("entries", []), key=lambda entry: str(entry.get("id", ""))
        ),
        "withdrawn": sorted(
            doc.get("withdrawn", []), key=lambda record: str(record.get("id", ""))
        ),
    }
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hmac.new(secret.encode(), raw.encode(), hashlib.sha256).hexdigest()


def _feed(source, version, entries, withdrawn=None, timestamp=1000):
    doc = {
        "source": source,
        "version": version,
        "entries": entries,
        "withdrawn": withdrawn or [],
        "timestamp": timestamp,
    }
    doc["signature"] = _sign(doc, f"secret-{source[-1]}")
    return doc


def test_parse_feed_preserves_version_signature_and_withdrawals():
    doc = {
        "source": "vendor-a",
        "version": 3,
        "signature": "signed",
        "timestamp": 1000,
        "entries": [{"id": "CVE-2026-0001", "updated": 900, "severity": "high"}],
        "withdrawn": [{"id": "CVE-2026-0000", "version": 2, "source": "vendor-a"}],
    }

    parsed = parse_feed(doc)

    assert parsed["source"] == "vendor-a"
    assert parsed["version"] == 3
    assert parsed["signature"] == "signed"
    assert parsed["timestamp"] == 1000
    assert parsed["entries"] == doc["entries"]
    assert parsed["withdrawn"] == doc["withdrawn"]


def test_signature_rejects_tampered_entries():
    feed = _feed(
        "vendor-a",
        2,
        [{"id": "CVE-2026-0001", "updated": 900, "severity": "high"}],
    )

    assert check_signature(feed, {"vendor-a": "secret-a"}) is True

    tampered = deepcopy(feed)
    tampered["entries"][0]["severity"] = "critical"
    assert check_signature(tampered, {"vendor-a": "secret-a"}) is False


def test_version_must_advance_numerically():
    local = {"entries": {}, "withdrawals": [], "versions": {"vendor-a": 9}}

    assert check_version({"source": "vendor-a", "version": 10}, local) is True
    assert check_version({"source": "vendor-a", "version": 9}, local) is False


def test_merge_keeps_local_entries_and_newer_data():
    local = {
        "entries": {
            "CVE-2026-0001": {
                "id": "CVE-2026-0001",
                "updated": 200,
                "severity": "medium",
            },
            "CVE-2026-0002": {
                "id": "CVE-2026-0002",
                "updated": 150,
                "severity": "low",
            },
        },
        "withdrawals": [],
        "versions": {},
    }
    incoming = [
        {"id": "CVE-2026-0001", "updated": 100, "severity": "critical"},
        {"id": "CVE-2026-0003", "updated": 300, "severity": "high"},
    ]

    merged = merge_entries(local, incoming, [])

    assert set(merged["entries"]) == {
        "CVE-2026-0001",
        "CVE-2026-0002",
        "CVE-2026-0003",
    }
    assert merged["entries"]["CVE-2026-0001"]["updated"] == 200
    assert local["entries"]["CVE-2026-0001"]["severity"] == "medium"


def test_batch_keeps_sources_independent():
    local = {
        "entries": {
            "BASE": {"id": "BASE", "updated": 50, "severity": "info", "source": "base"}
        },
        "withdrawals": [],
        "versions": {"vendor-a": 5, "vendor-b": 5},
    }
    feed_a = _feed(
        "vendor-a", 6, [{"id": "A", "updated": 100, "severity": "high"}]
    )
    feed_b = _feed(
        "vendor-b", 6, [{"id": "B", "updated": 100, "severity": "low"}]
    )
    policy = {
        "keys": {"vendor-a": "secret-a", "vendor-b": "secret-b"},
        "now": 1000,
        "max_skew": 60,
        "trusted_sources": ["vendor-a", "vendor-b"],
    }

    result = feed_batch([feed_a, feed_b], local, policy)

    assert set(result["accepted"]) == {"vendor-a", "vendor-b"}
    assert set(result["local"]["entries"]) == {"BASE", "A", "B"}
    assert "BASE" in result["views"]["vendor-b"]["entries"]
    assert "A" not in result["views"]["vendor-b"]["entries"]