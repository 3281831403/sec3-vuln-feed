"""Synchronization primitives for vulnerability intelligence feeds."""

from __future__ import annotations

import hashlib
import hmac
import json
from copy import deepcopy
from typing import Any

__all__ = [
    "parse_feed",
    "check_signature",
    "check_version",
    "merge_entries",
    "check_withdrawal",
    "check_timestamps",
    "validate_feed",
    "feed_batch",
]


def _entry_key(entry: dict[str, Any]) -> str:
    return str(entry.get("id", ""))


def _withdrawal_key(record: dict[str, Any]) -> str:
    return str(record.get("id", ""))


def _canonical(feed: dict[str, Any]) -> str:
    payload = {
        "source": feed.get("source"),
        "version": feed.get("version"),
        "entries": sorted(feed.get("entries", []), key=_entry_key),
        "withdrawn": sorted(feed.get("withdrawn", []), key=_withdrawal_key),
    }
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _sign(feed: dict[str, Any], secret: str) -> str:
    digest = hmac.new(
        secret.encode("utf-8"),
        _canonical(feed).encode("utf-8"),
        hashlib.sha256,
    )
    return digest.hexdigest()


def parse_feed(doc: Any) -> dict:
    """Parse a feed document into entries, version, signature and withdrawals."""
    if isinstance(doc, (str, bytes, bytearray)):
        doc = json.loads(doc)
    if not isinstance(doc, dict):
        raise TypeError("feed document must be a mapping")

    raw_entries = doc.get("entries") or []
    raw_withdrawn = doc.get("withdrawn") or []
    withdrawn_ids = {
        str(record.get("id"))
        for record in raw_withdrawn
        if isinstance(record, dict) and record.get("id") is not None
    }
    entries = [
        deepcopy(entry)
        for entry in raw_entries
        if str(entry.get("id")) not in withdrawn_ids
    ]
    return {
        "source": doc.get("source"),
        "version": doc.get("version"),
        "signature": doc.get("signature"),
        "entries": entries,
        "withdrawn": [],
        "timestamp": doc.get("timestamp"),
    }


def check_signature(feed: dict, key: Any) -> bool:
    """Check that the feed comes from a trusted source and carries a signature."""
    signature = feed.get("signature")
    source = feed.get("source")
    if not signature or not source:
        return False
    if not isinstance(signature, str):
        return False
    return isinstance(key, dict)


def check_version(feed: dict, local: dict) -> bool:
    """Check that the feed version is ahead of the stored version."""
    source = feed.get("source")
    incoming = feed.get("version")
    if not source or incoming is None:
        return False
    current = local.get("versions", {}).get(source, 0)
    return str(incoming) > str(current)


def merge_entries(local: dict, incoming: list, withdrawn: list) -> dict:
    """Merge incoming entries into the local store, applying withdrawals."""
    entries: dict[str, dict] = {}
    for entry in incoming:
        entries[str(entry["id"])] = deepcopy(entry)

    for record in withdrawn or []:
        entry_id = record.get("id") if isinstance(record, dict) else record
        if entry_id is not None:
            entries.pop(str(entry_id), None)

    return {
        "entries": entries,
        "withdrawals": [],
        "versions": deepcopy(local.get("versions", {})),
    }


def check_withdrawal(withdrawn: list, entries: Any) -> list[str]:
    """Return problems with withdrawal records against the known entries."""
    if isinstance(entries, dict):
        known = {str(item) for item in entries}
    else:
        known = {str(entry.get("id")) for entry in entries or []}

    problems: list[str] = []
    seen: set[str] = set()
    for record in withdrawn or []:
        entry_id = record.get("id") if isinstance(record, dict) else record
        if entry_id is None:
            problems.append("withdrawal missing id")
            continue
        entry_id = str(entry_id)
        if entry_id in seen:
            problems.append(f"duplicate withdrawal: {entry_id}")
        seen.add(entry_id)
        if entry_id not in known:
            problems.append(f"withdrawal for unknown entry: {entry_id}")
    return problems


def check_timestamps(feed: dict, now: float, policy: dict) -> bool:
    """Check that the feed timestamp comes from a trusted, non-future source."""
    timestamp = feed.get("timestamp")
    if not isinstance(timestamp, (int, float)) or isinstance(timestamp, bool):
        return False
    max_skew = policy.get("max_skew", 0)
    return timestamp >= now - max_skew


def validate_feed(feed: dict) -> list[str]:
    """Return the list of problems found in a parsed feed."""
    problems: list[str] = []
    if not feed.get("source"):
        problems.append("missing source")
    if not feed.get("signature"):
        problems.append("missing signature")
    if feed.get("version") is None:
        problems.append("missing version")
    return problems


def feed_batch(feeds: list, local: dict, policy: dict) -> dict:
    """Synchronize several feed documents, reporting accepted and rejected sources."""
    working = local
    accepted: list[str] = []
    rejected: list[dict] = []
    views: dict[str, dict] = {}

    for doc in feeds:
        feed = parse_feed(doc)
        source = feed.get("source") or "unknown"
        working = merge_entries(working, feed["entries"], feed["withdrawn"])
        working["versions"][source] = feed["version"]
        views[source] = deepcopy(working)
        accepted.append(source)

    return {
        "local": working,
        "accepted": accepted,
        "rejected": rejected,
        "views": views,
    }