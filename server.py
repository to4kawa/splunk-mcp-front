#!/usr/bin/env python3
"""AI-SOC front: thin server that runs ALLOW-LISTED Splunk searches.

POST /run  {"type": "<name>", "params": {...}}  -> rows + scan_count + run_duration
GET  /types                                      -> the allow-list (names, params, SPL text)

The browser never sends SPL. The SPL comes from TYPES below; params are checked by regex
before they are put into it. The Splunk MCP credentials are read from the local Claude config
on this machine (the VPS) and never leave this process: not in responses, not in the log.
Python 3 standard library only.  VERSION 0.4.0 (GET /drift compares the declared ledger with observed dependency edges; deps_observed returns host -> destination edges; GET /candidate?run_id=&id= explains one candidate's lane from routed.json;GET /lanes?day= reads the daily triage routed.json plus object_id from plan.json; timeline_kinds / timeline_kind; enc returns object_id/actor_id so a row can open a timeline; host_hour row_limit 1000: a benign day has 50 hosts x 6 h)
"""
import argparse
import datetime
import json
import os
import re
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

VERSION = "0.4.0"
UA = "ai-soc-front/" + VERSION   # Cloudflare refuses the default Python User-Agent (error 1010)
MAX_BODY = 4096
MAX_ROWS = 200
DEFAULT_ORIGINS = ("http://127.0.0.1:8788", "http://localhost:8788")

# param name -> (regex, description). Only these characters can ever reach an SPL string.
PARAMS = {
    "day": (r"^20[0-9]{2}-[01][0-9]-[0-3][0-9]$", "YYYY-MM-DD (the -04:00 local day)"),
    "actor_id": (r"^[0-9A-Za-z_-]{6,80}$", "actor_id of the process"),
    "host": (r"^SysClient[0-9]{4}$", "host name, e.g. SysClient0201"),
    "kind": (r"^(process_create|net_flow|net_conn|registry|remote_thread|proc_profile|module_load_nonsystem"
             r"|shell|task|session|file_write_user)$", "one of the 11 slim kinds"),
}

# name -> {desc, params: [(name, required, default)], window: "day" | ("2019-09-01","2019-10-01"), spl}
# window "day": earliest = day 00:00, latest = next day 00:00 (the search MCP returns 0 rows without it).
TYPES = {
    "host_hour": {
        "desc": "process_create count per host and hour",
        "params": [("day", False, "2019-09-23")], "window": "day", "row_limit": 1000,   # 50 hosts x 6 h > 200 on 9/19
        "spl": "index=optc_slim kind=process_create | eval h=substr(timestamp,12,2) | stats count by host h",
    },
    "kinds": {
        "desc": "event count per kind",
        "params": [("day", False, "2019-09-23")], "window": "day",
        "spl": "| tstats count where index=optc_slim by kind | sort - count",
    },
    "runkeys": {
        "desc": "Run / RunOnce key writes, with host and first time",
        "params": [], "window": ("2019-09-01", "2019-10-01"),
        "spl": ("index=optc_slim sourcetype=ecar_slim kind=registry (action=ADD OR action=EDIT) "
                '(reg_key="*\\\\run\\\\*" OR reg_key="*\\\\runonce\\\\*" OR reg_key="*\\\\run" OR reg_key="*\\\\runonce") '
                "| stats count min(timestamp) as first by host image_name reg_key | sort - count"),
    },
    "enc": {
        "desc": "powershell command lines containing -enc",
        "params": [("day", False, "2019-09-23")], "window": "day",
        "spl": ('index=optc_slim kind=process_create image_name=powershell.exe cmd="*-enc*" '
                "| eval cmd=substr(cmd,1,70) | table timestamp host pid parent_name object_id actor_id cmd | sort timestamp"),
    },
    "timeline": {
        "desc": "what one process did, in time order",
        "params": [("actor_id", True, None), ("day", False, "2019-09-23")], "window": "day",
        "spl": ('index=optc_slim sourcetype=ecar_slim actor_id="{actor_id}" '
                "| table timestamp host kind object action image cmd dest_ip dest_port reg_key_norm "
                "| sort 0 timestamp"),
    },
    "timeline_kinds": {
        "desc": "counts of what one process did, per kind and action (look here before the timeline)",
        "params": [("actor_id", True, None), ("day", False, "2019-09-23")], "window": "day", "row_limit": 100,
        "spl": ('index=optc_slim sourcetype=ecar_slim actor_id="{actor_id}" '
                # eval first: stats drops rows whose by-field is empty (net_conn has no action)
                '| eval action=coalesce(action,"-") '
                "| stats count min(timestamp) as first max(timestamp) as last by kind action | sort - count"),
    },
    "timeline_kind": {
        "desc": "what one process did, one kind only, in time order",
        "params": [("actor_id", True, None), ("kind", True, None), ("day", False, "2019-09-23")], "window": "day",
        "spl": ('index=optc_slim sourcetype=ecar_slim actor_id="{actor_id}" kind="{kind}" '
                "| table timestamp host kind object action image cmd dest_ip dest_port reg_key_norm "
                "| sort 0 timestamp"),
    },
    "deps_observed": {
        "desc": "observed network edges per host and destination, with counts (evidence for /drift)",
        "params": [("day", False, "2019-09-23")], "window": "day", "row_limit": 1000,
        "spl": ('index=optc_slim kind=net_flow '
                '| eval dest=coalesce(dest_ip,"-") '
                "| stats count min(timestamp) as first max(timestamp) as last by host dest | sort - count"),
    },
}


class FrontError(Exception):
    def __init__(self, kind, detail=""):
        super().__init__(kind)
        self.kind, self.detail = kind, detail


def build(type_name, params):
    """Validate and build (spl, earliest, latest). Raises FrontError BEFORE any upstream call."""
    t = TYPES.get(type_name) if isinstance(type_name, str) else None
    if t is None:
        raise FrontError("unknown_type", "not in the allow-list")
    if not isinstance(params, dict):
        raise FrontError("bad_params", "params must be an object")
    allowed = {p[0] for p in t["params"]}
    extra = sorted(set(params) - allowed)
    if extra:
        raise FrontError("bad_params", "unexpected param: " + ",".join(str(e)[:20] for e in extra))
    vals = {}
    for name, required, default in t["params"]:
        v = params.get(name, default)
        if v is None:
            if required:
                raise FrontError("missing_param", name)
            continue
        if not isinstance(v, str) or not re.match(PARAMS[name][0], v):
            raise FrontError("bad_param", name)
        vals[name] = v
    if t["window"] == "day":
        try:
            d = datetime.date.fromisoformat(vals["day"])  # the regex allows 2019-02-31; this does not
        except ValueError:
            raise FrontError("bad_param", "day")
        earliest = d.isoformat() + "T00:00:00"
        latest = (d + datetime.timedelta(days=1)).isoformat() + "T00:00:00"
    else:
        earliest, latest = t["window"][0] + "T00:00:00", t["window"][1] + "T00:00:00"
    spl = t["spl"]
    for k, v in vals.items():
        spl = spl.replace("{" + k + "}", v)
    return spl, earliest, latest


class Upstream:
    """Direct JSON-RPC to the Splunk MCP (streamable HTTP). Credentials stay in this object."""

    def __init__(self, cfg_path=None, timeout=60):
        self.cfg_path = cfg_path or os.environ.get("AI_SOC_MCP_CONFIG") or os.path.expanduser("~/.claude.json")
        self.timeout, self.sid, self.ready, self.lock = timeout, None, False, threading.Lock()
        self.url, self.headers = None, {}

    def _load(self):
        with open(self.cfg_path, encoding="utf-8") as f:
            d = json.load(f)

        def find(o):
            if isinstance(o, dict):
                for k, v in o.items():
                    if k == "mcpServers" and isinstance(v, dict) and "splunk" in v:
                        return v["splunk"]
                    r = find(v)
                    if r:
                        return r
            elif isinstance(o, list):
                for v in o:
                    r = find(v)
                    if r:
                        return r
        c = find(d)
        if not c or not c.get("url"):
            raise FrontError("upstream_config", "no splunk MCP entry")
        self.url, self.headers = c["url"], dict(c.get("headers") or {})

    def _rpc(self, method, params=None, notif=False):
        body = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            body["params"] = params
        if not notif:
            body["id"] = int(time.time() * 1000) % 10 ** 9
        h = dict(self.headers)
        h.update({"Content-Type": "application/json", "Accept": "application/json, text/event-stream",
                  "User-Agent": UA})
        if self.sid:
            h["Mcp-Session-Id"] = self.sid
        req = urllib.request.Request(self.url, data=json.dumps(body).encode(), headers=h, method="POST")
        try:
            r = urllib.request.urlopen(req, timeout=self.timeout)
            raw = r.read().decode("utf-8", "replace")
            self.sid = r.headers.get("Mcp-Session-Id") or self.sid
            ct = r.headers.get("Content-Type", "")
        except urllib.error.HTTPError as e:
            raise FrontError("upstream_http", "http %d" % e.code)
        except Exception as e:
            raise FrontError("upstream_unreachable", type(e).__name__)
        if notif or not raw.strip():
            return None
        if "event-stream" in ct:
            out = None
            for ln in raw.splitlines():
                if ln.startswith("data:"):
                    try:
                        out = json.loads(ln[5:].strip())
                    except ValueError:
                        pass
            return out
        try:
            return json.loads(raw)
        except ValueError:
            raise FrontError("upstream_bad_json")

    def run_query(self, spl, earliest, latest, row_limit=MAX_ROWS):
        with self.lock:
            if not self.ready:
                self._load()
                self._rpc("initialize", {"protocolVersion": "2025-03-26", "capabilities": {},
                                         "clientInfo": {"name": "ai-soc-front", "version": VERSION}})
                self._rpc("notifications/initialized", notif=True)
                self.ready = True
            msg = self._rpc("tools/call", {"name": "splunk_run_query", "arguments": {
                "query": spl, "earliest_time": earliest, "latest_time": latest, "row_limit": row_limit}})
        res = (msg or {}).get("result") or {}
        if res.get("isError") or (msg or {}).get("error"):
            raise FrontError("upstream_search", "search failed")
        text = "".join(x.get("text", "") for x in res.get("content") or [] if x.get("type") == "text")
        try:
            j = json.loads(text)
        except ValueError:
            raise FrontError("upstream_bad_json")
        return {"rows": j.get("results", []), "scan_count": j.get("scan_count"),
                "run_duration": j.get("run_duration"), "truncated": bool(j.get("truncated"))}


def run_type(upstream, type_name, params):
    spl, earliest, latest = build(type_name, params)           # raises before any upstream call
    out = upstream.run_query(spl, earliest, latest, TYPES[type_name].get("row_limit", MAX_ROWS))
    out.update({"type": type_name, "params": params, "earliest": earliest, "latest": latest,
                "fetched_at": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")})
    return out


LANES = ("escalate_now", "enrich_then_review", "batch_review", "suppress_candidate")
RUN_DIR_RE = re.compile(r"^[0-9]{8}T[0-9]{6}Z_SysClient[0-9]{4}_(20[0-9]{2}-[01][0-9]-[0-3][0-9])$")
MAX_RUNS, MAX_CANDIDATES = 60, 400


def _text(v, n=80):
    return v[:n] if isinstance(v, str) else ""


def lanes_for_day(runs_dir, day):
    """Daily triage results (routed.json, written by a daily triage job) for one data day.
    Only whitelisted fields leave this function: no log text, no SPL, no JEV text."""
    if not isinstance(day, str) or not re.match(PARAMS["day"][0], day):
        raise FrontError("bad_param", "day")
    try:
        names = sorted((n for n in os.listdir(runs_dir) if RUN_DIR_RE.match(n) and n.endswith("_" + day)), reverse=True)
    except OSError:
        raise FrontError("no_runs_dir", "triage runs are not readable here")
    counts, cands, runs = {}, [], []
    for name in names[:MAX_RUNS]:
        try:
            with open(os.path.join(runs_dir, name, "routed.json"), encoding="utf-8") as f:
                routed = json.load(f)
            items = routed["items"]
        except (OSError, ValueError, KeyError, TypeError):
            continue
        oids = {}                      # item id -> object_id, from the same run's plan.json (so the screen can open its timeline)
        try:
            with open(os.path.join(runs_dir, name, "plan.json"), encoding="utf-8") as f:
                for p in json.load(f)["items"]:
                    if isinstance(p, dict) and isinstance(p.get("id"), str) and isinstance(p.get("object_id"), str) \
                            and re.match(PARAMS["actor_id"][0], p["object_id"]):
                        oids[p["id"]] = p["object_id"]
        except (OSError, ValueError, KeyError, TypeError):
            pass
        n_run = 0
        for it in items if isinstance(items, list) else []:
            if not isinstance(it, dict) or it.get("lane") not in LANES:
                continue
            seed = it.get("seed") if isinstance(it.get("seed"), dict) else {}
            counts[it["lane"]] = counts.get(it["lane"], 0) + 1
            n_run += 1
            if len(cands) < MAX_CANDIDATES:
                edge = seed.get("edge") if isinstance(seed.get("edge"), dict) else {}
                cands.append({"run_id": name, "id": it.get("id") if isinstance(it.get("id"), str) and ITEM_ID_RE.match(it["id"]) else None,
                              "object_id": oids.get(it.get("id")), "host": _text(seed.get("host"), 20), "pid": seed.get("pid") if isinstance(seed.get("pid"), int) else None,
                              "image_name": _text(seed.get("image_name")), "parent": _text(edge.get("parent")),
                              "time": _text(seed.get("time"), 40), "lane": it["lane"],
                              "corroboration": it.get("corroboration") if isinstance(it.get("corroboration"), int) else None})
        runs.append({"run_id": name, "host": name.split("_")[1], "items": n_run})
    return {"day": day, "runs": runs, "lane_counts": counts, "candidates": cands,
            "truncated": len(names) > MAX_RUNS or sum(counts.values()) > MAX_CANDIDATES,
            "fetched_at": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")}


ITEM_ID_RE = re.compile(r"^SysClient[0-9]{4}:[0-9]{1,7}(#[0-9]{1,2})?$")
FLOOR_REASONS = ("floor: >=2 independent classes", "floor: exactly 1 independent class (never suppress)",
                 "JEV not used (default)", "JEV lane (0 independent classes)",
                 "JEV error; enrich_then_review fallback (0 independent classes)")
WORD_RE = re.compile(r"^[A-Za-z_]{1,32}$")


def _word(v):
    return v if isinstance(v, str) and WORD_RE.match(v) else None


def _int(v):
    return v if isinstance(v, int) and not isinstance(v, bool) else None


def candidate_detail(runs_dir, run_id, item_id):
    """Why one candidate has its lane. Whitelisted, fixed-vocabulary fields only: no SPL, no log values,
    no JEV free text (only the lane the model chose)."""
    if not isinstance(run_id, str) or not RUN_DIR_RE.match(run_id):
        raise FrontError("bad_param", "run_id")
    if not isinstance(item_id, str) or not ITEM_ID_RE.match(item_id):
        raise FrontError("bad_param", "id")
    base = os.path.join(runs_dir, run_id)
    try:
        with open(os.path.join(base, "routed.json"), encoding="utf-8") as f:
            items = json.load(f)["items"]
    except (OSError, ValueError, KeyError, TypeError):
        raise FrontError("not_found", "run")
    it = next((x for x in items if isinstance(x, dict) and x.get("id") == item_id), None)
    if it is None:
        raise FrontError("not_found", "candidate")
    seed = it.get("seed") if isinstance(it.get("seed"), dict) else {}
    edge = seed.get("edge") if isinstance(seed.get("edge"), dict) else {}
    jev = it.get("jev") if isinstance(it.get("jev"), dict) else {}
    calls = jev.get("calls") if isinstance(jev.get("calls"), list) else []
    first = calls[0] if calls and isinstance(calls[0], dict) else {}
    signals = {}
    selected_by, object_id = None, None
    try:
        with open(os.path.join(base, "plan.json"), encoding="utf-8") as f:
            for p in json.load(f)["items"]:
                if isinstance(p, dict) and p.get("id") == item_id:
                    sig = p.get("signals") if isinstance(p.get("signals"), dict) else {}
                    signals = {k: sig[k] for k in sig if isinstance(k, str) and re.match(r"^s_[A-Za-z]{1,12}$", k) and _int(sig[k]) is not None}
                    selected_by = _word(p.get("selected_by"))
                    if isinstance(p.get("object_id"), str) and re.match(PARAMS["actor_id"][0], p["object_id"]):
                        object_id = p["object_id"]
                    break
    except (OSError, ValueError, KeyError, TypeError):
        pass
    sources = []
    for s in it.get("sources") if isinstance(it.get("sources"), list) else []:
        if isinstance(s, dict):
            cl = s.get("class")                         # a_profile has a list of classes, the others one name
            cl = [w for w in (_word(x) for x in cl) if w] if isinstance(cl, list) else _word(cl)
            sources.append({"class": cl, "name": _word(s.get("name")), "template": _word(s.get("template")),
                            "status": s.get("status") if s.get("status") in ("rows returned", "query returned nothing") else None,
                            "row_count": _int(s.get("row_count")), "count": _int(s.get("count")), "unusual": s.get("unusual") is True})
    classes = it.get("independent_classes")
    return {"run_id": run_id, "id": item_id, "object_id": object_id,
            "seed": {"host": _text(seed.get("host"), 20), "pid": _int(seed.get("pid")), "image_name": _text(seed.get("image_name")),
                     "parent": _text(edge.get("parent")), "time": _text(seed.get("time"), 40)},
            "lane": it.get("lane") if it.get("lane") in LANES else None,
            "lane_floor_reason": it.get("lane_floor_reason") if it.get("lane_floor_reason") in FLOOR_REASONS else None,
            "independent_classes": [c for c in (_word(x) for x in classes) if c] if isinstance(classes, list) else [],
            "corroboration": _int(it.get("corroboration")), "n_unusual_sources": _int(it.get("n_unusual_sources")),
            "sources": sources, "next_pivot": _word(it.get("next_pivot")),
            "jev_first_lane": first.get("lane") if first.get("lane") in LANES else None,
            "jev_retest_agree": jev.get("retest_lane_agree") if isinstance(jev.get("retest_lane_agree"), bool) else None,
            "signals": signals, "selected_by": selected_by}


SYSTEM_ID_RE = re.compile(r"^[a-z][a-z0-9-]{2,40}$")
VERSION_RE = re.compile(r"^[0-9A-Za-z._-]{1,24}$")
CONFIG_HASH_RE = re.compile(r"^[0-9a-f]{6,64}$")
ISO_TIME_RE = re.compile(r"^20[0-9]{2}-[01][0-9]-[0-3][0-9]T[0-2][0-9]:[0-5][0-9]:[0-5][0-9]"
                         r"(?:\.[0-9]{1,9})?(?:Z|[+-][0-2][0-9]:[0-5][0-9])?$")
MAX_SYSTEMS, MAX_DEPENDENCIES, MAX_OBSERVED_EDGES = 200, 100, 2000


def _read_json_file(path, missing, bad):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except OSError:
        raise FrontError(missing, "file is not readable here")
    except ValueError:
        raise FrontError(bad, "file is not JSON")


def _iso(v):
    return v if isinstance(v, str) and len(v) <= 40 and ISO_TIME_RE.match(v) else None


def _load_ledger(path):
    """Declared configuration ledger. Operator-provided; every value that is returned is scrubbed here."""
    doc = _read_json_file(path, "no_ledger", "bad_ledger")
    systems = doc.get("systems") if isinstance(doc, dict) else None
    if not isinstance(systems, list) or len(systems) > MAX_SYSTEMS:
        raise FrontError("bad_ledger", "systems must be a list")
    out, seen = [], set()
    for s in systems:
        if not isinstance(s, dict):
            raise FrontError("bad_ledger", "system must be an object")
        sid = s.get("system_id")
        if not isinstance(sid, str) or not SYSTEM_ID_RE.match(sid) or sid in seen:
            raise FrontError("bad_ledger", "bad or duplicate system_id")
        seen.add(sid)
        deps = []
        for d in s.get("dependencies") if isinstance(s.get("dependencies"), list) else []:
            if isinstance(d, str) and SYSTEM_ID_RE.match(d) and d not in deps:
                deps.append(d)
                if len(deps) >= MAX_DEPENDENCIES:
                    break
        version = s.get("version")
        config_hash = s.get("config_hash")
        out.append({"system_id": sid, "role": _text(s.get("role"), 80),
                    "version": version if isinstance(version, str) and VERSION_RE.match(version) else None,
                    "config_hash": config_hash if isinstance(config_hash, str) and CONFIG_HASH_RE.match(config_hash) else None,
                    "dependencies": deps, "shared_flag": s.get("shared_flag") is True})
    return out


def _safe_evidence(ev):
    """An observation is evidence only if it names an allow-listed type and params that pass build()."""
    if not isinstance(ev, dict):
        return None
    t, p = ev.get("type"), ev.get("params")
    if not isinstance(t, str) or t not in TYPES or not isinstance(p, dict):
        return None
    allowed = {x[0] for x in TYPES[t]["params"]}
    clean = {k: p[k] for k in p if k in allowed}
    try:
        _, earliest, latest = build(t, clean)
    except FrontError:
        return None
    return {"type": t, "params": clean, "earliest": earliest, "latest": latest,
            "rows": _int(ev.get("rows"))}


def _load_observed(path):
    """Observed dependency edges (e.g. written by a daily collector from deps_observed searches)."""
    doc = _read_json_file(path, "no_observed", "bad_observed")
    edges = doc.get("edges") if isinstance(doc, dict) else None
    if not isinstance(edges, list) or len(edges) > MAX_OBSERVED_EDGES:
        raise FrontError("bad_observed", "edges must be a list")
    agg = {}
    for e in edges:
        if not isinstance(e, dict):
            continue
        src, dst = e.get("source"), e.get("target")
        if not (isinstance(src, str) and SYSTEM_ID_RE.match(src) and isinstance(dst, str) and SYSTEM_ID_RE.match(dst)):
            continue
        count = _int(e.get("count"))
        count = 0 if count is None or count < 0 else min(count, 10 ** 12)
        first, last = _iso(e.get("first_seen")), _iso(e.get("last_seen"))
        ev = _safe_evidence(e.get("evidence"))
        cur = agg.get((src, dst))
        if cur is None:
            agg[(src, dst)] = {"count": count, "first_seen": first, "last_seen": last, "evidence": ev}
        else:
            cur["count"] += count
            if first and (not cur["first_seen"] or first < cur["first_seen"]):
                cur["first_seen"] = first
            if last and (not cur["last_seen"] or last > cur["last_seen"]):
                cur["last_seen"] = last
            if cur["evidence"] is None:
                cur["evidence"] = ev
    return agg


def drift_report(ledger_path, observed_path):
    """Compare the declared ledger with observed dependency edges. Fixed vocabulary only:
    no SPL, no log text, no free text from the files."""
    if not ledger_path:
        raise FrontError("no_ledger", "ledger is not configured")
    if not observed_path:
        raise FrontError("no_observed", "observed edges are not configured")
    systems = _load_ledger(ledger_path)
    observed = _load_observed(observed_path)
    by_id = {s["system_id"]: s for s in systems}
    declared = []
    for s in systems:
        for d in s["dependencies"]:
            if (s["system_id"], d) not in declared:
                declared.append((s["system_id"], d))
    declared_set = set(declared)
    order = declared + [k for k in observed if k not in declared_set]
    counts = {"verified": 0, "missing": 0, "extra": 0}
    edges = []
    for src, dst in order:
        dec, obs = (src, dst) in declared_set, (src, dst) in observed
        status = "verified" if dec and obs else ("missing" if dec else "extra")
        counts[status] += 1
        o = observed.get((src, dst)) or {}
        edges.append({"source": src, "target": dst, "declared": dec, "observed": obs, "status": status,
                      "observed_count": o.get("count") if obs else None,
                      "first_seen": o.get("first_seen") if obs else None,
                      "last_seen": o.get("last_seen") if obs else None,
                      "evidence": o.get("evidence") if obs else None})
    node_ids = [s["system_id"] for s in systems]
    for src, dst in order:
        for x in (src, dst):
            if x not in node_ids:
                node_ids.append(x)
    observed_in, observed_out, declared_in = ({n: 0 for n in node_ids} for _ in range(3))
    for src, dst in observed:
        observed_out[src] += 1
        observed_in[dst] += 1
    for src, dst in declared:
        declared_in[dst] += 1
    nodes = []
    for sid in node_ids:
        s = by_id.get(sid)
        nodes.append({"system_id": sid, "declared": s is not None,
                      "role": s["role"] if s else None, "version": s["version"] if s else None,
                      "config_hash": s["config_hash"] if s else None,
                      "dependencies": s["dependencies"] if s else [],
                      "shared_flag": s["shared_flag"] if s else None,
                      "declared_dependents": declared_in[sid], "observed_in": observed_in[sid],
                      "observed_out": observed_out[sid]})
    return {"summary": {"systems": len(systems), "shared_systems": sum(1 for s in systems if s["shared_flag"]),
                        "observed_only_systems": sum(1 for n in nodes if not n["declared"]),
                        "declared_edges": len(declared), "observed_edges": len(observed),
                        "verified": counts["verified"], "missing": counts["missing"], "extra": counts["extra"]},
            "nodes": nodes, "edges": edges,
            "fetched_at": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")}


def make_handler(upstream, log_path, origins, runs_dir=None, ledger_path=None, observed_path=None):
    runs_dir = runs_dir or os.path.expanduser("~/soc/runs")

    class H(BaseHTTPRequestHandler):
        server_version = "ai-soc-front/" + VERSION

        def log_message(self, *a):
            pass

        def _send(self, code, obj):
            body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            o = self.headers.get("Origin")
            if o and o in origins:
                self.send_header("Access-Control-Allow-Origin", o)
                self.send_header("Vary", "Origin")
            self.end_headers()
            self.wfile.write(body)

        def _origin_ok(self):
            o = self.headers.get("Origin")
            return o is None or o in origins

        def do_OPTIONS(self):
            if not self._origin_ok():
                return self._send(403, {"error": "origin"})
            self.send_response(204)
            o = self.headers.get("Origin")
            if o:
                self.send_header("Access-Control-Allow-Origin", o)
                self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
                self.send_header("Access-Control-Allow-Headers", "Content-Type")
            self.end_headers()

        def do_GET(self):
            path, _, query = self.path.partition("?")
            if path not in ("/types", "/lanes", "/candidate", "/drift"):
                return self._send(404, {"error": "not_found"})
            if not self._origin_ok():
                return self._send(403, {"error": "origin"})
            if path == "/drift":
                try:
                    return self._send(200, drift_report(ledger_path, observed_path))
                except FrontError as e:
                    return self._send(400, {"error": e.kind, "detail": e.detail})
                except Exception:
                    return self._send(500, {"error": "internal", "detail": "unexpected error"})
            if path == "/candidate":
                q = dict(p.partition("=")[::2] for p in query.split("&") if p)
                try:
                    return self._send(200, candidate_detail(runs_dir, q.get("run_id", ""), urllib.parse.unquote(q.get("id", ""))))
                except FrontError as e:
                    return self._send(404 if e.kind == "not_found" else 400, {"error": e.kind, "detail": e.detail})
                except Exception:
                    return self._send(500, {"error": "internal", "detail": "unexpected error"})
            if path == "/lanes":
                day = dict(p.partition("=")[::2] for p in query.split("&") if p).get("day", "")
                try:
                    return self._send(200, lanes_for_day(runs_dir, day))
                except FrontError as e:
                    return self._send(400, {"error": e.kind, "detail": e.detail})
                except Exception:
                    return self._send(500, {"error": "internal", "detail": "unexpected error"})
            self._send(200, {"version": VERSION, "types": {
                n: {"desc": t["desc"], "params": [{"name": p[0], "required": p[1], "default": p[2]} for p in t["params"]],
                    "spl": t["spl"]} for n, t in TYPES.items()}})

        def do_POST(self):
            if self.path != "/run":
                return self._send(404, {"error": "not_found"})
            if not self._origin_ok():
                return self._send(403, {"error": "origin"})
            try:
                n = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                n = -1
            if n < 0 or n > MAX_BODY:
                if n > 0:
                    self.rfile.read(min(n, 65536))      # drain, or the client sees a reset instead of the 413
                return self._send(413, {"error": "too_large"})
            t0 = time.time()
            type_name, params, out, err = None, None, None, None
            try:
                try:
                    req = json.loads(self.rfile.read(n).decode("utf-8"))
                    type_name, params = req.get("type"), req.get("params", {})
                except (ValueError, AttributeError):
                    raise FrontError("bad_request", "body must be JSON {type, params}")
                out = run_type(upstream, type_name, params)
            except FrontError as e:
                err = e
            except Exception:                                   # never leak a traceback or a header
                err = FrontError("internal", "unexpected error")
            rec = {"ts": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
                   "type": type_name if isinstance(type_name, str) else None,
                   "params": params if isinstance(params, dict) else None,
                   "rows": len(out["rows"]) if out else None, "scan_count": out and out["scan_count"],
                   "run_duration": out and out["run_duration"], "error": err.kind if err else None,
                   "sec": round(time.time() - t0, 3)}
            try:
                with open(log_path, "a", encoding="utf-8", newline="\n") as f:
                    f.write(json.dumps(rec, ensure_ascii=False) + "\n")
            except OSError:
                pass
            if err:
                code = 502 if err.kind.startswith("upstream") else 400
                return self._send(code, {"error": err.kind, "detail": err.detail})
            self._send(200, out)
    return H


def serve(upstream, host="127.0.0.1", port=8789, log_path="front-runs.jsonl", origins=DEFAULT_ORIGINS,
          runs_dir=None, ledger_path=None, observed_path=None):
    return ThreadingHTTPServer((host, port), make_handler(upstream, log_path, set(origins), runs_dir,
                                                          ledger_path, observed_path))


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8789)
    ap.add_argument("--log", default="front-runs.jsonl")
    ap.add_argument("--origin", action="append", help="allowed browser origin (repeatable)")
    ap.add_argument("--runs-dir", default=None, help="daily triage runs (default ~/soc/runs); read-only, routed.json only")
    ap.add_argument("--ledger", default=None, help="declared system ledger JSON (for GET /drift)")
    ap.add_argument("--observed", default=None, help="observed dependency edges JSON (for GET /drift)")
    a = ap.parse_args(argv)
    srv = serve(Upstream(), a.host, a.port, a.log, a.origin or DEFAULT_ORIGINS, a.runs_dir, a.ledger, a.observed)
    print("ai-soc-front %s on http://%s:%d (allow-listed types: %s)" % (VERSION, a.host, a.port, ", ".join(TYPES)),
          file=sys.stderr)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
