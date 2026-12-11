"""Print the current value of every counted target next to its threshold.

Run from the repository root::

    python tools/bench.py

The batch is generated here, so the numbers move only when the implementation
moves.  Every line is one target: current value, comparison, threshold, verdict.
The last line repeats the readings in machine readable form.
"""

from __future__ import annotations

import gc
import json
import sys
import tracemalloc
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from shellgate import Tally, index, pipeline  # noqa: E402

import random

CORPUS = 420
BAD = 19
QUERIES = 26
CAPACITY = 8
LARGE_CORPUS = 4200
LARGE_BAD = 190
LARGE_QUERIES = 260
ACCEPTED = CORPUS - BAD
LARGE_ACCEPTED = LARGE_CORPUS - LARGE_BAD
CAPACITIES = (0, 1, 4, 7)
SUBJECTS = ('bash', 'build', 'curl', 'deploy', 'fmt', 'lint', 'migrate', 'test')
FLOORS = (0, 25, 50, 75)
SUBJECT_KEY = 'program'
VALUE_KEY = 'risk'
FLOOR_KEY = 'min_risk'
TAKE_KEY = 'limit'
HIT_KEYS = set(('id', 'stamp', 'actor', 'program', 'risk', 'argc'))
REPORT_KEYS = set(('accepted', 'rejected', 'reject_reasons', 'records', 'programs', 'requests', 'hits', 'cache_hits', 'cache_misses', 'version'))
BUCKET_KEY = 'programs'
CODES = ('bad_fields', 'bad_stamp', 'bad_actor', 'bad_program', 'bad_args', 'bad_cwd')
ACC_MIN = 0.95
QOPS_MAX = 137
QOPS_ONE_MAX = 63
WARM_RATIO_MAX = 0.05
BYTES_MAX = 17976
BUILD_MAX = 1705
LARGE_QOPS_MAX = 1477
MEM_MAX = 2179468
ACTORS = ("acct-01", "build-07", "ci-02", "dev-44", "etl-12",
          "ops-03", "release-9", "svc-21")
PROGRAMS = ("bash", "build", "curl", "deploy", "fmt", "lint", "migrate", "test")
PLAIN = ("--fast", "--json", "--no-color", "--out", "--tag", "--verbose",
         "app", "dist", "report", "src")
DANGEROUS = ("sh", "bash", "zsh", "curl", "wget", "nc", "python", "perl", "ruby")
SYNTAX = ("|", "&", "$", "`", ">", "<")


def score(program, tokens, cwd):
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
    return min(120, risk)


def make_records(seed, n):
    rng = random.Random(seed)
    stamp = 1653000000
    out = []
    for _ in range(n):
        stamp += rng.randint(1, 9)
        actor = rng.choice(ACTORS)
        program = rng.choice(PROGRAMS)
        roll = rng.random()
        if roll < 0.10:
            tokens = [rng.choice(("$(id)", "`whoami`", "a|b"))]
        elif roll < 0.20:
            tokens = ["..", rng.choice(("etc", "dist", "passwd"))]
        elif roll < 0.32:
            tokens = [rng.choice(("MODE=fast", "DEBUG=1")), "--out",
                      rng.choice(("dist", "tmp"))]
        elif roll < 0.42:
            tokens = ["run.sh"]
        elif roll < 0.52:
            tokens = [rng.choice(PLAIN) for _ in range(rng.randint(5, 8))]
        else:
            tokens = [rng.choice(PLAIN) for _ in range(rng.randint(1, 4))]
        cwd = rng.choice(("/srv/app", "/srv/app/build", "/tmp/work", "/srv/app/../etc"))
        out.append({
            "id": len(out),
            "stamp": stamp,
            "actor": actor,
            "program": program,
            "risk": score(program, tokens, cwd),
            "argc": len(tokens),
            "tokens": tokens,
            "cwd": cwd,
        })
    return out


def render(record):
    return "%d;%s;%s;%s;%s" % (
        record["stamp"], record["actor"], record["program"],
        ",".join(record["tokens"]) if record["tokens"] else "-", record["cwd"],
    )


def hit_of(record):
    return {key: record[key] for key in HIT_KEYS}


def reference_hits(records, spec):
    hits = [hit_of(row) for row in records
            if row[SUBJECT_KEY] == spec[SUBJECT_KEY].lower()
            and row[VALUE_KEY] >= spec[FLOOR_KEY]]
    hits.sort(key=lambda hit: (-hit[VALUE_KEY], hit["stamp"], hit["id"]))
    return hits[:spec[TAKE_KEY]]


def bad_lines():
    s = "1653000000"
    return [
        "",
        "only;four;fields;here",
        "%s;acct;build;x;/srv/app;extra" % s,
        "16530000;acct;build;x;/srv/app",
        "16530000x0;acct;build;x;/srv/app",
        "1550000000;acct;build;x;/srv/app",
        "%s;z;build;x;/srv/app" % s,
        "%s;acct!;build;x;/srv/app" % s,
        "%s;acct;9build;x;/srv/app" % s,
        "%s;acct;build tool;x;/srv/app" % s,
        "%s;acct;build;;/srv/app" % s,
        "%s;acct;build;a b;/srv/app" % s,
        "%s;acct;build;a,b,c,d,e,f,g,h,i,j,k,l,m;/srv/app" % s,
        "%s;acct;build;%s;/srv/app" % (s, "q" * 21),
        "%s;acct;build;x;relative" % s,
        "%s;acct;build;x;/srv/app/%%" % s,
        "%s;acct;build;x;/srv/app/*" % s,
        "%s;acct;build;x;/%s" % (s, "a" * 49),
        "%s;acct;build;--flag;/srv/app/$(id)" % s,
    ]


BAD_SPECS = [
    "not a question",
    None,
    17,
    {},
    {"program": "build", "min_risk": 0},
    {"program": "build", "min_risk": 0, "limit": 5, "extra": 1},
    {"program": "build tool", "min_risk": 0, "limit": 5},
    {"program": "", "min_risk": 0, "limit": 5},
    {"program": "build", "min_risk": 0, "limit": 0},
    {"program": "build", "min_risk": 0, "limit": 41},
    {"program": "build", "min_risk": -1, "limit": 5},
    {"program": "build", "min_risk": 121, "limit": 5},
    {"program": "build", "min_risk": True, "limit": 5},
    {"program": "build", "min_risk": 0, "limit": True},
    {"program": 7, "min_risk": 0, "limit": 5},
]

def spec_at(label, floor, take):
    return {SUBJECT_KEY: label, FLOOR_KEY: floor, TAKE_KEY: take}


def make_specs(seed, n, take=None):
    rng = random.Random(seed)
    out = []
    for _ in range(n):
        width = take if take is not None else rng.choice((2, 3, 4, 5, 6))
        out.append(spec_at(rng.choice(SUBJECTS), rng.choice(FLOORS), width))
    return out


def make_lines(seed, n):
    return [render(record) for record in make_records(seed, n)]


def upper_lines(seed, n):
    return [line.upper() for line in make_lines(seed, n)]


def batch_with_rejects(seed, total, bad):
    records = make_records(seed, total - bad)
    good = [render(record) for record in records]
    half = len(good) // 2
    noisy = bad_lines() * (bad // len(bad_lines()))
    return good[:half] + noisy + good[half:]


def f1(got, want):
    got_ids = {hit["id"] for hit in got}
    want_ids = {hit["id"] for hit in want}
    if not want_ids:
        return 1.0 if not got_ids else 0.0
    if not got_ids:
        return 0.0
    common = len(got_ids & want_ids)
    if not common:
        return 0.0
    precision = common / len(got_ids)
    recall = common / len(want_ids)
    return 2 * precision * recall / (precision + recall)


def ids(hits):
    return [hit["id"] for hit in hits]


def order_key(hit):
    return (-hit[VALUE_KEY], hit["stamp"], hit["id"])



def rows():
    out = []
    base = batch_with_rejects(21, CORPUS, BAD)
    records = make_records(21, CORPUS - BAD)
    tally = Tally()
    state = pipeline.build(base, capacity=CAPACITY, tally=tally)
    out.append(("intake+build units", tally.units, "<=", BUILD_MAX))
    report = pipeline.summarize(state)
    out.append(("accepted lines", report["accepted"], "==", ACCEPTED))
    out.append(("rejected lines", report["rejected"], "==", BAD))
    out.append(("payload bytes", len(index.serialize(state["index"])), "<=", BYTES_MAX))

    asked = pipeline.build(base, capacity=CAPACITY)
    scores = []
    for spec in make_specs(31, QUERIES):
        scores.append(f1(pipeline.search(asked, spec)["hits"], reference_hits(records, spec)))
    out.append(("mean overlap", round(sum(scores) / len(scores), 4), ">=", ACC_MIN))
    out.append(("question units", asked["tally"].units, "<=", QOPS_MAX))

    tight = pipeline.build(base, capacity=CAPACITY)
    for spec in make_specs(32, QUERIES, take=1):
        pipeline.search(tight, spec)
    out.append(("take1 units", tight["tally"].units, "<=", QOPS_ONE_MAX))

    warm = pipeline.build(base, capacity=CAPACITY)
    warm_specs = [spec_at(SUBJECTS[i % 3], FLOORS[i % 4], 5) for i in range(8)]
    before = warm["tally"].units
    first = [pipeline.search(warm, spec)["hits"] for spec in warm_specs]
    first_cost = warm["tally"].units - before
    before = warm["tally"].units
    second = [pipeline.search(warm, spec)["hits"] for spec in warm_specs]
    second_cost = warm["tally"].units - before
    out.append(("warm ratio", round(0.0 if not first_cost else second_cost / first_cost, 3),
                "<=", WARM_RATIO_MAX))
    wrong = sum(
        1 for spec, hits in zip(warm_specs, second)
        if ids(hits) != ids(reference_hits(records, spec))
    )
    out.append(("warm mismatch", wrong + (0 if first == second else 1), "==", 0))

    large_lines = batch_with_rejects(71, LARGE_CORPUS, LARGE_BAD)
    large_records = make_records(71, LARGE_CORPUS - LARGE_BAD)
    large = pipeline.build(large_lines, capacity=CAPACITY)
    large_scores = []
    for spec in make_specs(201, LARGE_QUERIES):
        large_scores.append(
            f1(pipeline.search(large, spec)["hits"], reference_hits(large_records, spec))
        )
    out.append(("tenfold overlap", round(sum(large_scores) / len(large_scores), 4),
                ">=", ACC_MIN))
    out.append(("tenfold units", large["tally"].units, "<=", LARGE_QOPS_MAX))

    memory_lines = batch_with_rejects(72, LARGE_CORPUS, LARGE_BAD)
    gc.collect()
    tracemalloc.start()
    memory_state = pipeline.build(memory_lines, capacity=CAPACITY)
    for spec in make_specs(202, 100):
        pipeline.search(memory_state, spec)
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    out.append(("tenfold peak", peak, "<=", MEM_MAX))
    out.append(("tenfold accepted", pipeline.summarize(memory_state)["accepted"],
                "==", LARGE_ACCEPTED))

    faulty = pipeline.build(bad_lines())
    out.append(("faulty refused", pipeline.summarize(faulty)["rejected"], "==", BAD))

    probe = pipeline.build(make_lines(22, 80), capacity=CAPACITY)
    leaked = 0
    for spec in BAD_SPECS[:12]:
        try:
            if pipeline.search(probe, spec).get("ok"):
                leaked += 1
        except Exception:
            leaked += 1
    out.append(("invalid accepted", leaked, "==", 0))

    one = pipeline.build(make_lines(23, CORPUS), capacity=CAPACITY)
    two = pipeline.build(make_lines(23, CORPUS), capacity=CAPACITY)
    out.append(("same payload",
                1 if index.serialize(one["index"]) == index.serialize(two["index"]) else 0,
                "==", 1))
    out.append(("same summary", 1 if pipeline.text(one) == pipeline.text(two) else 0, "==", 1))
    out.append(("summary keys", len(pipeline.summarize(one)), "==", len(REPORT_KEYS)))
    return out


def main():
    print("%-22s %14s   %-12s %s" % ("target", "value", "threshold", "verdict"))
    failures = 0
    try:
        measured = rows()
    except Exception as exc:  # pragma: no cover - the shipped build can raise
        print("measurement failed: %r" % (exc,))
        return 1
    metrics = {}
    for name, value, op, limit in measured:
        if op == "<=":
            ok = value <= limit
        elif op == ">=":
            ok = value >= limit
        else:
            ok = value == limit
        failures += 0 if ok else 1
        metrics[name] = value
        print("%-22s %14s   %-12s %s" % (name, value, op + " " + str(limit),
                                         "PASS" if ok else "FAIL"))
    print("\n%d/%d targets met" % (len(measured) - failures, len(measured)))
    print("METRICS " + json.dumps(metrics, sort_keys=True))
    return 0 if not failures else 1


if __name__ == "__main__":
    raise SystemExit(main())
