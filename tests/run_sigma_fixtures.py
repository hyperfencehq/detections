#!/usr/bin/env python3
"""Run every ARTEX fixture pair (detections/artex/fixtures/fixtures.v1.json) against its Sigma rule.

Open source: each Sigma rule (and correlation) is converted with pySigma's SQLite backend, the same approach
Zircolite uses, and run over the fixture events in an in-memory SQLite table. A suspicious case must return at
least one row; a normal case must return none. The indicator hunt is turned into a Sigma rule from the published
CSV first. Runs in CI (.github/workflows/tests.yml). Usage: run_sigma_fixtures.py <repo root>   (exit 1 on any failure)
"""
import csv, json, re, sqlite3, sys
from pathlib import Path
from sigma.collection import SigmaCollection
from sigma.backends.sqlite import sqliteBackend

root = Path(sys.argv[1])
fx = json.loads((root / "artex/fixtures/fixtures.v1.json").read_text())

def indicator_rule(csv_path):
    rows = [r for r in csv.reader(l for l in open(csv_path, encoding="utf-8") if not l.startswith("#"))][1:]
    ips = [r[0].replace("[.]", ".") for r in rows if r[1] == "ip"]
    doms = [r[0].replace("[.]", ".") for r in rows if r[1] == "domain"]
    y = ["title: Hunt - Connections To FBI Published ARTEX Addresses", "id: 5c2e8f41-7a90-4d3b-b6e1-9f0a3c7d2e58", "status: test",
         "logsource:", "    category: firewall", "detection:", "    src:", "        src_ip:"] + [f"            - '{i}'" for i in ips] + \
        ["    dst:", "        dst_ip:"] + [f"            - '{i}'" for i in ips] + ["    dom:", "        query:"] + [f"            - '{d}'" for d in doms] + \
        ["    condition: src or dst or dom", "level: medium"]
    return "\n".join(y)

def queries(rule_text):
    coll = SigmaCollection.from_yaml(rule_text)
    out = sqliteBackend().convert(coll)
    # Correlation collections return the base queries too; the alerting query is the last one.
    return out[-1] if isinstance(out, list) else out

def run(query, events, cols):
    db = sqlite3.connect(":memory:")
    # pySigma's SQLite backend turns |re into REGEXP, which SQLite leaves to the caller (as Zircolite does).
    db.create_function("REGEXP", 2, lambda pat, val: val is not None and re.search(pat, val) is not None)
    db.execute(f"CREATE TABLE logs ({', '.join(chr(34)+c+chr(34)+' TEXT COLLATE NOCASE' for c in cols)})")
    for e in events:
        db.execute(f"INSERT INTO logs VALUES ({', '.join('?' for _ in cols)})", [e.get(c) for c in cols])
    try:
        return len(db.execute(query).fetchall())
    except sqlite3.Error as err:
        return f"SQL error: {err}"

fails = passed = 0
for name, item in fx.items():
    if name.startswith("_"):
        continue
    text = indicator_rule(root / item["csv"]) if item.get("hunt") == "indicators" else (root / item["rule"]).read_text()
    q = queries(text)
    # One table shape per item: every field any of its cases uses (a field absent from an event is NULL).
    cols = sorted({k for kind in ('suspicious', 'normal') for ev in item[kind].values() for e in ev for k in e})
    for kind, want in (("suspicious", True), ("normal", False)):
        for case, events in item[kind].items():
            n = run(q, events, cols)
            ok = isinstance(n, int) and (n > 0) == want
            passed += ok; fails += not ok
            print(f"{'PASS' if ok else 'FAIL'} {name} | {kind}: {case} -> {n}")
print(f"fixtures: {passed} passed, {fails} failed")
sys.exit(1 if fails else 0)
