"""Run summary."""

from __future__ import annotations

import json

VERSION = "1"

# The summary is always the same ten columns, in the same order.  Only
# counters derived from the batch appear here; nothing depends on wall-clock
# time, so building the same batch twice renders identical text.
COLUMNS = (
    "accepted",
    "rejected",
    "reject_reasons",
    "records",
    "programs",
    "requests",
    "hits",
    "cache_hits",
    "cache_misses",
    "version",
)


def build(state):
    """Collect the counters for a run."""
    stats = state["stats"]
    index_obj = state["index"]
    cache = state["cache"].stats()
    report = {
        "accepted": int(stats["accepted"]),
        "rejected": int(stats["rejected"]),
        "reject_reasons": dict(stats["reject_reasons"]),
        "records": len(index_obj["records"]),
        "programs": len(index_obj["groups"]),
        "requests": int(stats["requests"]),
        "hits": int(stats["hits"]),
        "cache_hits": int(cache["hits"]),
        "cache_misses": int(cache["misses"]),
        "version": VERSION,
    }
    return {column: report[column] for column in COLUMNS}


def render(report):
    """Render a summary as text."""
    return json.dumps(report, indent=1, sort_keys=True)
