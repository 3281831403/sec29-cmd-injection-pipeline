"""Public checks for sec29-cmd-injection-pipeline.

The batch below is generated deterministically, so a failure is reproducible.
Nothing here counts work units; it pins the contract the counted targets rest
on: what a batch reports about itself, what an answer row looks like, how the
floor narrows a bucket, and that a broken line never reaches the payload.
"""

from __future__ import annotations

import json

from shellgate import pipeline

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


def test_batch_reports_clean_and_broken_lines():
    lines = make_lines(11, 46) + bad_lines()
    state = pipeline.build(lines)
    report = pipeline.summarize(state)
    assert report["accepted"] == 46
    assert report["rejected"] == len(bad_lines())
    assert report["records"] == 46
    assert sum(report["reject_reasons"].values()) == len(bad_lines())


def test_hit_shape_and_ranking():
    lines = make_lines(12, 104) + bad_lines()
    state = pipeline.build(lines)
    report = pipeline.summarize(state)
    assert report["rejected"] == len(bad_lines())
    spec = spec_at(SUBJECTS[0], FLOORS[0], 5)
    answer = pipeline.search(state, spec)
    assert answer["ok"] is True
    hits = answer["hits"]
    assert isinstance(hits, list)
    assert 0 < len(hits) <= 5
    for hit in hits:
        assert set(hit) == HIT_KEYS
        assert isinstance(hit["id"], int) and not isinstance(hit["id"], bool)
        assert isinstance(hit["stamp"], int)
        assert isinstance(hit[VALUE_KEY], int)
        assert hit[SUBJECT_KEY] == spec[SUBJECT_KEY].lower()
    order = [order_key(hit) for hit in hits]
    assert order == sorted(order)


def test_bucket_selection_and_order():
    lines = make_lines(13, 152) + bad_lines()
    records = make_records(13, 152)
    state = pipeline.build(lines)
    report = pipeline.summarize(state)
    assert report["accepted"] == 152
    assert report["records"] == 152
    spec = spec_at(SUBJECTS[1], FLOORS[1], 8)
    got = [hit["id"] for hit in pipeline.search(state, spec)["hits"]]
    want = [hit["id"] for hit in reference_hits(records, spec)]
    assert got
    assert got == want
    assert all(hit[VALUE_KEY] >= FLOORS[1] for hit in pipeline.search(state, spec)["hits"])


def test_broken_lines_stay_out_of_the_payload():
    good = make_lines(14, 24)
    lines = good[:12] + bad_lines() + good[12:]
    state = pipeline.build(lines)
    report = pipeline.summarize(state)
    assert report["accepted"] == 24
    assert report["rejected"] == len(bad_lines())
    assert report["records"] == 24


def test_summary_column_set():
    lines = make_lines(15, 40)
    state = pipeline.build(lines)
    report = pipeline.summarize(state)
    assert set(report) == REPORT_KEYS
    assert report["version"] == "1"
    assert report["accepted"] == 40
    rendered = pipeline.text(state)
    assert json.loads(rendered)["accepted"] == 40
