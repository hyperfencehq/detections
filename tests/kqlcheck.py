#!/usr/bin/env python3
"""Check published KQL queries against Microsoft's documented table schemas.

Catches what "it converts" does not: unknown columns, string/number/dynamic type
mismatches, one column required to equal two values at once, paths compared to
FileName, and filter values a column never holds. Schemas come from Microsoft Learn
(learn_schemas.json, built by kqlschema_fetch.v1.py). It does not run the queries;
a pass means "fits the documented tables", not "detects the attack".

Usage: kqlcheck.v1.py <schemas.json> <file.kql>...   exit 1 if any query fails.
"""
import json, re, sys

OPS = r"(matches regex|==|=~|!=|!~|contains_cs|contains|!contains|has_cs|has|!has|startswith|endswith|in~|in|!in)"
LIT = r'("(?:[^"\\]|\\.)*"|-?\d+(?:\.\d+)?|true|false)'
CMP = re.compile(r"(?<![\w.\]])([A-Za-z_][A-Za-z0-9_]*)\s+" + OPS + r"\s*(\(\s*" + LIT + r"(?:\s*,\s*" + LIT + r")*\s*\)|" + LIT + r")")
# Values a column is documented to hold (only where the set is closed and stable).
CLOSED = {
    ("SigninLogs", "OperationName"): {"sign-in activity"},
    ("AuditLogs", "Result"): {"success", "failure", "timeout", "unknownfuturevalue"},
}
NUM = {"int", "long", "real", "decimal"}


def check(path, schemas):
    q = open(path, encoding="utf8").read()
    body = "\n".join(l for l in q.splitlines() if not l.lstrip().startswith("//"))
    errs = []
    m = re.match(r"\s*([A-Za-z_][A-Za-z0-9_]*)", body)
    table = m.group(1) if m else ""
    if table not in schemas:
        return [f"unknown table {table!r}"]
    cols = schemas[table]["columns"]
    for clause in re.split(r"\|\s*where\b", body)[1:]:
        clause = clause.split("|")[0]
        seen = {}
        # split on top-level " or " so equality-contradiction is judged per and-chain
        for chain in re.split(r"\bor\b", clause):
            seen = {}
            for c in CMP.finditer(chain):
                col, op, val = c.group(1), c.group(2), c.group(3)
                if col in ("and", "or", "not", "where"):
                    continue
                if col not in cols:
                    errs.append(f"{col}: no such column in {table}")
                    continue
                typ = cols[col]
                lits = re.findall(LIT, val)
                for lit in lits:
                    is_str = lit.startswith('"')
                    if typ == "string" and not is_str:
                        errs.append(f"{col} is a string column compared with number {lit} (quote it)")
                    if typ in NUM and is_str:
                        errs.append(f"{col} is a number column compared with text {lit}")
                    if typ == "dynamic" and op in ("==", "=~", "!=", "!~"):
                        errs.append(f"{col} is a dynamic (object) column; compare a field of it, e.g. tostring({col}.x)")
                    if col == "FileName" and is_str and "\\\\" in lit:
                        errs.append("FileName holds the name only; the path belongs in FolderPath")
                    closed = CLOSED.get((table, col))
                    if closed and is_str and op in ("==", "=~"):
                        v = json.loads(lit).lower()
                        if v not in closed:
                            errs.append(f"{table}.{col} never holds {lit} (documented values: {sorted(closed)})")
                if op in ("==", "=~") and len(lits) == 1:
                    v = lits[0].lower()
                    if col in seen and seen[col] != v:
                        errs.append(f"{col} must equal two different values at once; can never match")
                    seen[col] = v
                if op in ("contains", "has") and len(lits) == 1:
                    key = col + "#contains"
                    verb = re.compile(r'"(Add|Update|Delete|Remove|Set|Reset|Disable|Enable|Register|Restore|Consent)\b')
                    if key in seen and table == "AuditLogs" and col == "OperationName" and verb.match(seen[key]) and verb.match(lits[0]) and seen[key] != lits[0]:
                        errs.append(f"{col} must contain two different operation names at once; one event has one operation")
                    seen[key] = lits[0]
    return errs


def main():
    schemas = json.load(open(sys.argv[1]))
    bad = 0
    for p in sys.argv[2:]:
        e = check(p, schemas)
        if e:
            bad += 1
            print(f"FAIL {p.rsplit('/', 1)[-1]}")
            for x in dict.fromkeys(e):
                print(f"     {x}")
    print(f"{len(sys.argv) - 2 - bad} pass, {bad} fail")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
