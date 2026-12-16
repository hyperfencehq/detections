#!/usr/bin/env python3
"""Run the published KQL and SPL queries in real engines against the synthetic test events.

kusto:  Microsoft's Kusto emulator (Kustainer) at http://localhost:8080. Each case gets its own table, the events are
        ingested, the published KQL runs with its table name pointed at that case's table, and rows are counted.
splunk: Splunk Enterprise in a container. Each case's events go in through HTTP Event Collector with a host named for the
        case; the published SPL runs restricted to that host, and results are counted.
A suspicious case must return at least one row; a normal case must return none. Writes tests/results/<engine>.json.
Usage: run_engines.py kusto|splunk <repo root>      (exit 1 on any failure)"""
import base64, json, os, re, ssl, sys, time, urllib.error, urllib.parse, urllib.request
from datetime import datetime
from pathlib import Path

engine, root = sys.argv[1], Path(sys.argv[2])
fx = json.loads((root / "artex/fixtures/fixtures.v1.json").read_text())
emap = json.loads((root / "tests/engine_map.json").read_text())
CTX = ssl._create_unverified_context()  # the test container's own self-signed certificate, on localhost only


def http(url, data=None, headers=None, method=None, tries=5):
    """One request; the engine's own error text is kept, and a dropped connection is retried."""
    for i in range(tries):
        req = urllib.request.Request(url, data=data, headers=headers or {}, method=method)
        try:
            with urllib.request.urlopen(req, timeout=120, context=CTX) as r:
                return r.read().decode()
        except urllib.error.HTTPError as e:
            raise RuntimeError(f"HTTP {e.code}: {e.read().decode(errors='replace')[:400]}") from None
        except (urllib.error.URLError, ConnectionError, ssl.SSLError):
            if i == tries - 1:
                raise
            time.sleep(5)


def body(path):
    """The query without comment lines (// in KQL, ``` blocks in SPL)."""
    t = (root / path).read_text()
    t = re.sub(r"```.*?```", "", t, flags=re.S)
    return "\n".join(l for l in t.splitlines() if l.strip() and not l.lstrip().startswith("//")).strip()


def epoch(ts):
    return datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp()


# ---------- Kusto ----------
K = "http://localhost:8080"


def kq(csl, mgmt=False):
    try:
        return _kq(csl, mgmt)
    except RuntimeError as err:
        raise RuntimeError(f"{err} [command: {csl[:120]}]") from None


def _kq(csl, mgmt=False):
    out = json.loads(http(f"{K}/v1/rest/{'mgmt' if mgmt else 'query'}", json.dumps({"db": "NetDefaultDB", "csl": csl}).encode(),
                          {"Content-Type": "application/json"}))
    return out["Tables"][0]["Rows"]


def kusto_case(spec, events, n):
    t = f"T{n}"
    cols = list(spec["fields"].values())
    kq(f".create-merge table {t} ({', '.join(c + ':string' for c in cols)}, TimeGenerated:datetime)", mgmt=True)
    kq(f".clear table {t} data", mgmt=True)
    rows = []
    for e in events:
        vals = [json.dumps("" if e.get(f) is None else str(e.get(f))) for f in spec["fields"]]
        rows.append(", ".join(vals + [f"datetime({e['timestamp']})"]))  # datatable values are one flat list
    if rows:
        schema = ", ".join(c + ":string" for c in cols) + ", TimeGenerated:datetime"
        kq(f".set-or-append {t} <| datatable({schema}) [{', '.join(rows)}]", mgmt=True)
    q = body(spec["file"])
    q = re.sub(r"^\s*" + re.escape(spec["table"]) + r"\b", t, q, count=1)
    return int(kq(q + "\n| count")[0][0])


# ---------- Splunk ----------
S, HEC = "https://localhost:8089", "https://localhost:8088"
PW, TOK = os.environ.get("SPLUNK_PASSWORD", ""), os.environ.get("SPLUNK_HEC_TOKEN", "")
AUTH = {"Authorization": "Basic " + base64.b64encode(f"admin:{PW}".encode()).decode()}


def sq(spl):
    data = urllib.parse.urlencode({"search": spl, "output_mode": "json", "earliest_time": "0", "latest_time": "now"}).encode()
    out = http(f"{S}/services/search/jobs/export", data, AUTH)
    return [json.loads(l) for l in out.splitlines() if l.strip()]


def splunk_case(spec, events, n):
    host = f"case{n}"
    payload = "".join(json.dumps({"time": epoch(e["timestamp"]), "host": host, "index": "main", "sourcetype": "_json",
                                  "event": {k: v for k, v in e.items() if v is not None}}) for e in events)
    if payload:
        http(f"{HEC}/services/collector/event", payload.encode(), {"Authorization": f"Splunk {TOK}"})
        for _ in range(60):  # wait until every event is searchable
            r = sq(f'search index=main host="{host}" | stats count')
            got = [x for x in r if x.get("result")]
            if got and int(got[-1]["result"]["count"]) >= len(events):
                break
            time.sleep(2)
    q = body(spec["file"])
    if q.startswith("index=<"):
        q = re.sub(r"^index=<[^>]+>\s+sourcetype=<[^>]+>", f'index=main host="{host}"', q)
        spl = "search " + q
    else:
        first, _, rest = q.partition("\n")
        spl = f'search index=main host="{host}" {first}' + (("\n" + rest) if rest else "")
    return sum(1 for x in sq(spl) if x.get("result") and not x.get("preview"))


def wait_ready():
    for _ in range(180):
        try:
            if engine == "kusto":
                kq(".show version", mgmt=True)
            else:  # both the search side and the event collector must answer, twice in a row (Splunk restarts once while it sets up)
                for _ in range(2):
                    http(f"{S}/services/server/info?output_mode=json", None, AUTH, tries=1)
                    http(f"{HEC}/services/collector/health", None, None, tries=1)
                    time.sleep(10)
            return
        except Exception:  # noqa: BLE001
            time.sleep(5)
    sys.exit(f"{engine} did not start")


wait_ready()
res, fails, n = [], 0, 0
for name, spec in emap.items():
    if name.startswith("_") or engine[:3] not in ("kus", "spl"):
        continue
    s = spec.get("kql" if engine == "kusto" else "spl")
    if not s:
        continue
    item = fx[name]
    for kind, want in (("suspicious", True), ("normal", False)):
        for case, events in item[kind].items():
            n += 1
            try:
                got = (kusto_case if engine == "kusto" else splunk_case)(s, events, n)
                ok = (got > 0) == want
            except Exception as err:  # noqa: BLE001
                got, ok = f"error: {str(err)[:400]}", False
            fails += not ok
            res.append({"item": name, "query": s["file"], "kind": kind, "case": case, "rows": got, "pass": ok})
            print(f"{'PASS' if ok else 'FAIL'} {engine} {s['file']} | {kind}: {case} -> {got}")
out = root / "tests" / "results"
out.mkdir(exist_ok=True)
(out / f"{engine}.json").write_text(json.dumps({"engine": engine, "passed": len(res) - fails, "failed": fails, "cases": res}, indent=1))
print(f"{engine}: {len(res) - fails} passed, {fails} failed")
sys.exit(1 if fails else 0)
