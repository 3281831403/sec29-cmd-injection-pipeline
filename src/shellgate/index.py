"""Grouped postings over accepted command requests."""

from __future__ import annotations

import json
import sys

from . import Tally

_MAGIC = "SG1"
_ROW = ("id", "stamp", "actor", "program", "risk", "argc")

# Compact columnar wire format.  Records travel as six parallel arrays; the
# group map travels as a flat ``[name, count, id, id, ...]`` list.  The
# encoding carries no timestamps or other volatile fields, so the same batch
# always produces exactly the same bytes.
_FIELDS = ("actor", "program", "id", "risk", "stamp", "argc")
_STRINGS = ("actor", "program")


def build(records, tally=None):
    """File every accepted item under its program label."""
    tally = Tally() if tally is None else tally
    groups = {}
    for record in records:
        tally.charge(1)
        groups.setdefault(sys.intern(record["program"]), []).append(record["id"])
    for ids in groups.values():
        ids.sort()
    return {
        "records": list(records),
        "by_id": {record["id"]: record for record in records},
        "groups": groups,
        "keys": sorted(groups),
    }


def serialize(index):
    """Write the table out as bytes."""
    records = index["records"]
    payload = {"m": _MAGIC, "n": len(records)}
    for field in _FIELDS:
        payload[field] = [record[field] for record in records]
    flat = []
    for name in sorted(index["groups"]):
        ids = index["groups"][name]
        flat.append(name)
        flat.append(len(ids))
        flat.extend(ids)
    payload["g"] = flat
    return json.dumps(
        payload, separators=(",", ":"), ensure_ascii=False, sort_keys=True
    ).encode("utf-8")


def _rows(payload):
    count = payload["n"]
    for name in _FIELDS:
        if len(payload[name]) != count:
            raise ValueError("ragged table payload")
    rows = []
    for position in range(count):
        rows.append({name: payload[name][position] for name in _FIELDS})
    return rows


def _groups(payload):
    flat = payload["g"]
    groups = {}
    at = 0
    while at < len(flat):
        name = flat[at]
        width = flat[at + 1]
        groups[name] = [int(rid) for rid in flat[at + 2:at + 2 + width]]
        at += 2 + width
    return groups


def deserialize(data):
    """Rebuild a table from :func:`serialize` output."""
    payload = json.loads(data.decode("utf-8"))
    if payload.get("m") != _MAGIC:
        raise ValueError("unknown table payload")
    records = _rows(payload)
    groups = _groups(payload)
    return {
        "records": records,
        "by_id": {record["id"]: record for record in records},
        "groups": groups,
        "keys": sorted(groups),
    }
