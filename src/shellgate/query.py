"""Question checking and answer assembly."""

from __future__ import annotations

import re

from . import Tally

SCORE_MAX = 120
TAKE_MAX = 40

_SUBJECT = re.compile(r"^[a-z][a-z0-9-]{1,15}$")
_KEYS = frozenset(("program", "min_risk", "limit"))


def valid(spec):
    """Return ``(ok, reason)`` for a question."""
    if not isinstance(spec, dict):
        return False, "bad_shape"
    if set(spec) != _KEYS:
        return False, "bad_shape"
    program = spec["program"]
    if not isinstance(program, str) or not _SUBJECT.match(program):
        return False, "bad_program"
    floor = spec["min_risk"]
    if isinstance(floor, bool) or not isinstance(floor, int):
        return False, "bad_floor"
    if not 0 <= floor <= SCORE_MAX:
        return False, "bad_floor"
    take = spec["limit"]
    if isinstance(take, bool) or not isinstance(take, int):
        return False, "bad_limit"
    if not 1 <= take <= TAKE_MAX:
        return False, "bad_limit"
    return True, ""


def _hit(record):
    return {
        "id": record["id"],
        "stamp": record["stamp"],
        "actor": record["actor"],
        "program": record["program"],
        "risk": record["risk"],
        "argc": record["argc"],
    }


def run(index, memo, spec, tally=None):
    """Assemble the answer list for an already checked question."""
    tally = Tally() if tally is None else tally
    label = spec["program"]
    floor = spec["min_risk"]
    take = spec["limit"]
    key = (label, floor, take)
    ready = memo.fetch(key)
    if ready is not None:
        return ready

    by_id = index["by_id"]
    matched = []
    tally.charge(1)
    for rid in index["groups"].get(label, ()):
        record = by_id[rid]
        if record["risk"] < floor:
            continue
        matched.append(record)
    matched.sort(key=lambda record: (-record["risk"], record["stamp"], record["id"]))
    rows = [_hit(record) for record in matched[:take]]
    tally.charge(len(rows))
    memo.hold(key, rows)
    return rows
