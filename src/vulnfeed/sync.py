"""Synchronization primitives for vulnerability intelligence feeds.

The synchronizer never replaces the local database with an incoming feed.
Feeds are merged entry by entry, withdrawals are recorded explicitly, and
every feed is authenticated, version-checked and freshness-checked before any
of its data becomes visible.
"""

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


def _entry_key(entry: Any) -> str:
    if isinstance(entry, dict):
        return str(entry.get("id", ""))
    return str(entry)


def _withdrawal_key(record: Any) -> str:
    if isinstance(record, dict):
        return str(record.get("id", ""))
    return str(record)


def _canonical(feed: dict[str, Any]) -> str:
    payload = {
        "source": feed.get("source"),
        "version": feed.get("version"),
        "entries": sorted(feed.get("entries", []) or [], key=_entry_key),
        "withdrawn": sorted(feed.get("withdrawn", []) or [], key=_withdrawal_key),
    }
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _sign(feed: dict[str, Any], secret: str) -> str:
    digest = hmac.new(
        secret.encode("utf-8"),
        _canonical(feed).encode("utf-8"),
        hashlib.sha256,
    )
    return digest.hexdigest()


def _as_number(value: Any) -> float | None:
    """Coerce ints/floats/numeric strings to a float; bools are not numbers."""
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        try:
            return float(value.strip())
        except (ValueError, AttributeError):
            return None
    return None


def _version_key(value: Any) -> tuple | None:
    """Return an orderable, numerically-correct key for a feed version."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return (value,)
    if isinstance(value, float):
        return (value,)
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        if text.lstrip("-").isdigit():
            return (int(text),)
        number = _as_number(text)
        if number is not None:
            return (number,)
        parts = text.lstrip("vV").split(".")
        if parts and all(part.isdigit() for part in parts):
            return tuple(int(part) for part in parts)
    return None


def _entry_freshness(entry: Any) -> float | None:
    if not isinstance(entry, dict):
        return None
    return _as_number(entry.get("updated"))


def parse_feed(doc: Any) -> dict:
    """Parse a feed document into entries, version, signature and withdrawals.

    Parsing is lossless: entries and withdrawal records are preserved exactly
    as declared.  Applying withdrawals is a separate, explicit step.
    """
    if isinstance(doc, (str, bytes, bytearray)):
        doc = json.loads(doc)
    if not isinstance(doc, dict):
        raise TypeError("feed document must be a mapping")

    return {
        "source": doc.get("source"),
        "version": doc.get("version"),
        "signature": doc.get("signature"),
        "entries": deepcopy(doc.get("entries") or []),
        "withdrawn": deepcopy(doc.get("withdrawn") or []),
        "timestamp": doc.get("timestamp"),
    }


def check_signature(feed: dict, key: Any) -> bool:
    """Check that the feed comes from a source holding the registered secret.

    ``key`` is either a mapping of source name to HMAC secret (the normal
    policy form) or a single secret string.  Returns a strict bool.
    """
    if not isinstance(feed, dict):
        return False
    signature = feed.get("signature")
    source = feed.get("source")
    if not signature or not source:
        return False
    if not isinstance(signature, str):
        return False

    if isinstance(key, dict):
        secret = key.get(source)
        # Also accept a full policy mapping or nested credential records.
        if secret is None and isinstance(key.get("keys"), dict):
            secret = key["keys"].get(source)
        if secret is None and isinstance(key.get("secrets"), dict):
            secret = key["secrets"].get(source)
        if isinstance(secret, dict):
            secret = secret.get("secret") or secret.get("key") or secret.get("hmac")
    elif isinstance(key, (str, bytes)):
        secret = key
    else:
        return False
    if secret is None or not isinstance(secret, (str, bytes)):
        return False

    try:
        expected = _sign(feed, secret if isinstance(secret, str) else secret.decode("utf-8"))
    except (TypeError, ValueError, UnicodeDecodeError):
        return False

    try:
        return hmac.compare_digest(expected, signature)
    except (TypeError, ValueError):
        return False


def check_version(feed: dict, local: dict) -> bool:
    """Check that the feed version is numerically ahead of the stored one."""
    if not isinstance(feed, dict):
        return False
    source = feed.get("source")
    incoming = feed.get("version")
    if not source or incoming is None:
        return False

    versions = local.get("versions", {}) if isinstance(local, dict) else {}
    if not isinstance(versions, dict):
        versions = {}
    current = versions.get(source, 0)
    if current is None:
        current = 0

    incoming_key = _version_key(incoming)
    current_key = _version_key(current)
    if incoming_key is not None and current_key is not None:
        try:
            return incoming_key > current_key
        except TypeError:
            pass

    # Last-resort comparisons for otherwise incomparable version labels.
    try:
        return bool(incoming > current)
    except TypeError:
        return str(incoming) > str(current)


def merge_entries(local: dict, incoming: list, withdrawn: list) -> dict:
    """Merge incoming entries into the local store without whole-DB overwrite.

    Local entries that are absent from ``incoming`` are retained.  When the
    same id exists on both sides the copy with the greater ``updated``
    timestamp wins.  Entries named in ``withdrawn`` are removed and every
    withdrawal record is appended to the explicit ``withdrawals`` log.  The
    input store is never mutated.
    """
    local = local if isinstance(local, dict) else {}

    entries: dict[str, dict] = {}
    local_entries = local.get("entries")
    if isinstance(local_entries, dict):
        for entry_id, entry in local_entries.items():
            entries[str(entry_id)] = deepcopy(entry)
    elif isinstance(local_entries, list):
        for entry in local_entries:
            if isinstance(entry, dict) and entry.get("id") is not None:
                entries[str(entry["id"])] = deepcopy(entry)

    for entry in incoming or []:
        if not isinstance(entry, dict) or entry.get("id") is None:
            continue
        entry_id = str(entry["id"])
        candidate = deepcopy(entry)
        existing = entries.get(entry_id)
        if existing is None:
            entries[entry_id] = candidate
            continue
        candidate_ts = _entry_freshness(candidate)
        existing_ts = _entry_freshness(existing)
        if candidate_ts is not None and (existing_ts is None or candidate_ts > existing_ts):
            entries[entry_id] = candidate
        # Otherwise keep the local/newer copy untouched.

    withdrawals: list = []
    local_withdrawals = local.get("withdrawals")
    if isinstance(local_withdrawals, list):
        withdrawals = deepcopy(local_withdrawals)

    for record in withdrawn or []:
        if isinstance(record, dict):
            entry_id = record.get("id")
        else:
            entry_id = record
        if entry_id is not None:
            entries.pop(str(entry_id), None)
        withdrawals.append(deepcopy(record))

    merged = deepcopy(local)
    merged["entries"] = entries
    merged["withdrawals"] = withdrawals
    versions = local.get("versions")
    merged["versions"] = deepcopy(versions) if isinstance(versions, dict) else {}
    return merged


def check_withdrawal(withdrawn: list, entries: Any) -> list[str]:
    """Return problems with withdrawal records against the known entries."""
    known: set[str] = set()
    # Tolerate being handed the whole local store instead of its entry map.
    if (
        isinstance(entries, dict)
        and isinstance(entries.get("entries"), (dict, list))
        and ("withdrawals" in entries or "versions" in entries)
    ):
        entries = entries["entries"]

    if isinstance(entries, dict):
        known = {str(item) for item in entries}
    elif entries is not None:
        for entry in entries or []:
            if isinstance(entry, dict):
                if entry.get("id") is not None:
                    known.add(str(entry.get("id")))
            else:
                known.add(str(entry))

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
    """Check feed freshness against a trusted clock and skew window.

    The timestamp must have a real numeric type and lie within
    ``now +/- max_skew`` so that stale replays and implausibly future-dated
    feeds are both rejected.
    """
    if not isinstance(feed, dict):
        return False
    timestamp = feed.get("timestamp")
    if not isinstance(timestamp, (int, float)) or isinstance(timestamp, bool):
        return False

    trusted_now = _as_number(now)
    if trusted_now is None:
        return False

    policy = policy if isinstance(policy, dict) else {}
    raw_skew = policy.get("max_skew", policy.get("skew", 0))
    max_skew = _as_number(raw_skew)
    if max_skew is None or max_skew < 0:
        max_skew = 0.0

    if timestamp < trusted_now - max_skew:
        return False
    if timestamp > trusted_now + max_skew:
        return False
    return True


def validate_feed(feed: dict) -> list[str]:
    """Return the list of structural problems found in a parsed feed."""
    problems: list[str] = []
    if not feed.get("source"):
        problems.append("missing source")
    if not feed.get("signature"):
        problems.append("missing signature")
    if feed.get("version") is None:
        problems.append("missing version")
    return problems


def _source_of_doc(doc: Any) -> str:
    if isinstance(doc, dict):
        source = doc.get("source")
        if source:
            return str(source)
    return "unknown"


def _rejection(source: str, problems: list[str]) -> dict[str, Any]:
    message = "; ".join(problems) if problems else "rejected"
    return {
        "source": source,
        "ok": False,
        "accepted": False,
        "problems": problems,
        # Aliases so callers using the common reason-key spellings still
        # find the full explanation.
        "reasons": list(problems),
        "errors": list(problems),
        "reason": message,
        "message": message,
    }


def feed_batch(feeds: list, local: dict, policy: dict) -> dict:
    """Synchronize several feed documents independently per source.

    Each feed is validated on its own; a rejected source never touches the
    store and never affects the other sources.  ``local`` is not mutated.
    ``views[source]`` is an isolated merge of the original local store with
    that source's own feed, so one source's entries never leak into another
    source's view.  ``local`` in the result is the aggregate of all accepted
    feeds.
    """
    policy = policy if isinstance(policy, dict) else {}

    base = deepcopy(local) if isinstance(local, dict) else {}
    if not isinstance(base.get("entries"), (dict, list)):
        base["entries"] = {}
    if not isinstance(base.get("withdrawals"), list):
        base["withdrawals"] = []
    if not isinstance(base.get("versions"), dict):
        base["versions"] = {}

    trusted_sources = policy.get("trusted_sources")
    keys = policy.get("keys")
    if not isinstance(keys, dict):
        keys = policy.get("secrets") if isinstance(policy.get("secrets"), dict) else {}
    now = policy.get("now")

    working = deepcopy(base)
    accepted: list[str] = []
    rejected: list[dict] = []
    views: dict[str, dict] = {}

    for doc in feeds or []:
        try:
            feed = parse_feed(doc)
        except (TypeError, ValueError, json.JSONDecodeError):
            rejected.append(
                _rejection(_source_of_doc(doc), ["unparseable feed document"])
            )
            continue

        source = feed.get("source") or "unknown"
        problems: list[str] = validate_feed(feed)

        if trusted_sources is not None and source not in trusted_sources:
            problems.append(f"untrusted source: {source}")

        if not check_signature(feed, keys):
            problems.append("invalid signature")

        if not check_version(feed, working):
            problems.append("version not ahead of stored version")

        if now is not None and not check_timestamps(feed, now, policy):
            problems.append("timestamp outside trusted freshness window")

        # A withdrawal may target an entry already stored or one delivered
        # in this same feed; both count as known.
        known_for_withdrawal: dict[str, Any] = {}
        working_entries = working.get("entries", {})
        if isinstance(working_entries, dict):
            known_for_withdrawal.update(working_entries)
        elif isinstance(working_entries, list):
            for item in working_entries:
                if isinstance(item, dict) and item.get("id") is not None:
                    known_for_withdrawal[str(item["id"])] = item
        for item in feed.get("entries", []) or []:
            if isinstance(item, dict) and item.get("id") is not None:
                known_for_withdrawal.setdefault(str(item["id"]), item)
        problems.extend(
            check_withdrawal(feed.get("withdrawn", []), known_for_withdrawal)
        )

        if problems:
            rejected.append(_rejection(str(source), problems))
            continue

        # Independent per-source view, always rooted at the original store.
        view = merge_entries(base, feed["entries"], feed["withdrawn"])
        view["versions"][source] = feed["version"]
        views[str(source)] = view

        # Aggregate store advances with every accepted feed.
        working = merge_entries(working, feed["entries"], feed["withdrawn"])
        working["versions"][source] = feed["version"]
        accepted.append(str(source))

    return {
        "local": working,
        "accepted": accepted,
        "rejected": rejected,
        "views": views,
    }
