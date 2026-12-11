"""Intake for automation-runner command requests."""

from __future__ import annotations

import re
import sys

from . import Tally

STAMP_LO = 1600000000
STAMP_HI = 1900000000
RISK_MAX = 120
DANGEROUS = ("sh", "bash", "zsh", "curl", "wget", "nc", "python", "perl", "ruby")
SYNTAX = ("|", "&", "$", "`", ">", "<")

TOKEN_MAX = 12

_ACTOR = re.compile(r"^[a-z][a-z0-9-]{1,15}$")
_PROGRAM = re.compile(r"^[a-z][a-z0-9-]{1,15}$")
_TOKEN = re.compile(r"^[^\s,;]{1,20}$")
_CWD = re.compile(r"^/(?:[A-Za-z0-9._-]{1,48})(?:/[A-Za-z0-9._-]{1,48})*$")


def score(program, tokens, cwd):
    """Risk score for one accepted request, capped at :data:`RISK_MAX`."""
    risk = 8
    if program in DANGEROUS:
        risk += 30
    if any(any(mark in token for mark in SYNTAX) for token in tokens):
        risk += 25
    if any(".." in token for token in tokens):
        risk += 14
    if any("=" in token for token in tokens):
        risk += 10
    if any(token.endswith(".sh") for token in tokens):
        risk += 8
    if ".." in cwd:
        risk += 6
    risk += 5 * min(3, max(0, len(tokens) - 4))
    return min(RISK_MAX, risk)


def read(lines, tally=None):
    """Split raw lines into records; returns ``(records, reasons)``.

    Every line is validated before it can enter the payload.  A refused line
    is charged once for the attempt and then dropped without affecting the
    accepted records.
    """
    tally = Tally() if tally is None else tally
    records = []
    reasons = {}

    def refuse(code):
        reasons[code] = reasons.get(code, 0) + 1

    for line in lines:
        tally.charge(1)
        parts = line.strip().split(";")
        if len(parts) != 5:
            refuse("bad_fields")
            continue
        stamp_text, actor, program, args_text, cwd = parts

        if not stamp_text.isdigit():
            refuse("bad_stamp")
            continue
        stamp = int(stamp_text)
        if not STAMP_LO <= stamp <= STAMP_HI:
            refuse("bad_stamp")
            continue

        if not _ACTOR.match(actor):
            refuse("bad_actor")
            continue

        if not _PROGRAM.match(program):
            refuse("bad_program")
            continue

        if args_text == "-":
            tokens = []
        else:
            if args_text == "":
                refuse("bad_args")
                continue
            tokens = args_text.split(",")
            if len(tokens) > TOKEN_MAX:
                refuse("bad_args")
                continue
            if any(not _TOKEN.match(token) for token in tokens):
                refuse("bad_args")
                continue

        if not _CWD.match(cwd):
            refuse("bad_cwd")
            continue

        tally.charge(2)
        records.append({
            "id": len(records),
            "stamp": stamp,
            "actor": sys.intern(actor),
            "program": sys.intern(program),
            "risk": score(program, tokens, cwd),
            "argc": len(tokens),
        })
    return records, reasons
