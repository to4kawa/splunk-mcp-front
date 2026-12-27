"""Tests for server.py (allow-listed searches, /lanes, /candidate). Standard library only."""
import json
import re
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))
import server as front  # noqa: E402

ORIGIN = "http://127.0.0.1:8788"
CANARY = "CANARY-SECRET-VALUE-0123456789"


class Stub:
    """Stands in for the Splunk MCP: records every search it is asked to run."""

    def __init__(self):
        self.calls = []

    def run_query(self, spl, earliest, latest, row_limit=200):
        self.calls.append((spl, earliest, latest, row_limit))
        return {"rows": [{"a": "1"}], "scan_count": "5", "run_duration": "0.1", "truncated": False}


def post(port, body, origin=None, raw=None):
    data = raw if raw is not None else json.dumps(body).encode()
    h = {"Content-Type": "application/json"}
    if origin:
        h["Origin"] = origin
    req = urllib.request.Request("http://127.0.0.1:%d/run" % port, data=data, headers=h, method="POST")
    try:
        r = urllib.request.urlopen(req, timeout=10)
        return r.status, json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode())


class Served:
    def __init__(self, upstream, log, **kw):
        self.srv = front.serve(upstream, "127.0.0.1", 0, str(log), (ORIGIN,), **kw)
        self.port = self.srv.server_address[1]
        self.th = threading.Thread(target=self.srv.serve_forever, daemon=True)

    def __enter__(self):
        self.th.start()
        return self

    def __exit__(self, *a):
        self.srv.shutdown()
        self.srv.server_close()


class LanesTest(unittest.TestCase):
    """GET /lanes: reads routed.json of the daily runs, returns whitelisted fields only."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.runs = Path(self._tmp.name) / "runs"
        self.log = Path(self._tmp.name) / "log.jsonl"
        item = {"id": "SysClient0215:1712", "lane": "escalate_now", "corroboration": 2,
                "seed": {"host": "SysClient0215", "pid": 1712, "image_name": "a.exe", "time": "2019-09-23T11:00:00.000-04:00",
                         "edge": {"parent": "cmd.exe", "child": "a.exe"}},
                "sources": [{"class": "network", "name": "network", "template": "b_flow", "status": "rows returned",
                             "row_count": 13, "count": 40, "unusual": True, "spl": "index=optc_slim " + CANARY},
                            {"class": "provenance", "name": "file", "template": "c_file", "status": "x " + CANARY,
                             "row_count": 0, "count": 0, "unusual": False, "spl": CANARY},
                            {"class": ["injection", "bad one!"], "name": "profile", "template": "a_profile",
                             "status": "rows returned", "row_count": 1, "count": 2, "unusual": True}],
                "independent_classes": ["network", "provenance", "bad class!"], "n_unusual_sources": 2,
                "next_pivot": "network", "jev": {"calls": [{"lane": "escalate_now", "reason": CANARY, "next_pivot": CANARY}],
                                                 "retest_lane_agree": True},
                "lane_floor_reason": "floor: >=2 independent classes"}
        other = {"id": "SysClient0215:1", "lane": "batch_review", "corroboration": 1,
                 "seed": {"host": "SysClient0215", "pid": 1, "image_name": "b.exe", "time": "2019-09-23T12:00:00.000-04:00"}}
        for name, items in (("20261220T220001Z_SysClient0215_2019-09-23", [item, other]),
                            ("20261219T220001Z_SysClient0214_2019-09-23", [{"lane": "enrich_then_review", "seed": {}}]),
                            ("20261218T220001Z_SysClient0213_2019-09-25", [other])):
            d = self.runs / name
            d.mkdir(parents=True)
            (d / "routed.json").write_text(json.dumps({"items": items}), encoding="utf-8")
        (self.runs / "20261220T220001Z_SysClient0215_2019-09-23" / "plan.json").write_text(json.dumps({"items": [
            {"id": "SysClient0215:1712", "object_id": "dda981f3-b211-447a-927c-7973b1d5fe13", "selected_by": "evidence",
             "signals": {"s_P": 1, "s_reg": 2, "s_bad": "x", "evil key": 3}},
            {"id": "SysClient0215:1", "object_id": 'x" | delete'}]}), encoding="utf-8")   # a value that fails the actor_id regex is dropped
        (self.runs / "20261217T220001Z_SysClient0212_2019-09-23").mkdir()      # run without routed.json: skipped
        (self.runs / "index.tsv").write_text("x", encoding="utf-8")

    def test_counts_candidates_and_only_whitelisted_fields(self):
        out = front.lanes_for_day(str(self.runs), "2019-09-23")
        self.assertEqual(out["lane_counts"], {"escalate_now": 1, "batch_review": 1, "enrich_then_review": 1})
        self.assertEqual(len(out["runs"]), 2)
        self.assertEqual(len(out["candidates"]), 3)
        self.assertNotIn(CANARY, json.dumps(out))
        first = [c for c in out["candidates"] if c["pid"] == 1712][0]
        self.assertEqual((first["host"], first["lane"], first["corroboration"], first["parent"]),
                         ("SysClient0215", "escalate_now", 2, "cmd.exe"))
        self.assertEqual(first["object_id"], "dda981f3-b211-447a-927c-7973b1d5fe13")
        self.assertIsNone([c for c in out["candidates"] if c["pid"] == 1][0]["object_id"])
        self.assertNotIn("delete", json.dumps(out))

    def test_candidate_detail_is_fixed_vocabulary_only(self):
        rid = "20261220T220001Z_SysClient0215_2019-09-23"
        d = front.candidate_detail(str(self.runs), rid, "SysClient0215:1712")
        self.assertNotIn(CANARY, json.dumps(d))
        self.assertEqual((d["lane"], d["corroboration"], d["lane_floor_reason"], d["next_pivot"]),
                         ("escalate_now", 2, "floor: >=2 independent classes", "network"))
        self.assertEqual(d["independent_classes"], ["network", "provenance"])
        self.assertEqual((d["jev_first_lane"], d["jev_retest_agree"], d["selected_by"]), ("escalate_now", True, "evidence"))
        self.assertEqual(d["signals"], {"s_P": 1, "s_reg": 2})
        self.assertEqual(d["object_id"], "dda981f3-b211-447a-927c-7973b1d5fe13")
        self.assertEqual([s["status"] for s in d["sources"]], ["rows returned", None, "rows returned"])
        self.assertEqual(d["sources"][2]["class"], ["injection"])
        self.assertEqual(d["sources"][0]["count"], 40)
        self.assertEqual(d["sources"][0]["class"], "network")
        self.assertEqual(d["seed"]["parent"], "cmd.exe")

    def test_candidate_detail_rejects_bad_ids_and_unknown_items(self):
        rid = "20261220T220001Z_SysClient0215_2019-09-23"
        for r, i in (("../x", "SysClient0215:1"), (rid, "SysClient0215:1/../x"), (rid, 'a" | delete'), (None, None), (rid, "")):
            with self.assertRaises(front.FrontError, msg=(r, i)):
                front.candidate_detail(str(self.runs), r, i)
        with self.assertRaises(front.FrontError) as c:
            front.candidate_detail(str(self.runs), rid, "SysClient0215:9999")
        self.assertEqual(c.exception.kind, "not_found")

    def test_other_day_and_empty_day(self):
        self.assertEqual(front.lanes_for_day(str(self.runs), "2019-09-25")["lane_counts"], {"batch_review": 1})
        self.assertEqual(front.lanes_for_day(str(self.runs), "2019-09-19")["candidates"], [])

    def test_bad_day_is_rejected_and_missing_dir_is_an_error(self):
        for d in ("../x", "2019-09-23/../..", "", None, "2019-9-23"):
            with self.assertRaises(front.FrontError, msg=d):
                front.lanes_for_day(str(self.runs), d)
        with self.assertRaises(front.FrontError):
            front.lanes_for_day(str(self.runs / "nope"), "2019-09-23")

    def test_http_get_lanes(self):
        srv = front.serve(Stub(), "127.0.0.1", 0, str(self.log), (ORIGIN,), str(self.runs))
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        try:
            base = "http://127.0.0.1:%d/lanes" % srv.server_address[1]
            r = urllib.request.urlopen(urllib.request.Request(base + "?day=2019-09-23", headers={"Origin": ORIGIN}), timeout=10)
            body = json.loads(r.read().decode())
            self.assertEqual(r.headers["Access-Control-Allow-Origin"], ORIGIN)
            self.assertEqual(body["lane_counts"]["escalate_now"], 1)
            with self.assertRaises(urllib.error.HTTPError) as c:
                urllib.request.urlopen(base + "?day=bad", timeout=10)
            self.assertEqual(c.exception.code, 400)
            cand = "http://127.0.0.1:%d/candidate" % srv.server_address[1]
            rid = "20261220T220001Z_SysClient0215_2019-09-23"
            r = urllib.request.urlopen(urllib.request.Request(cand + "?run_id=%s&id=SysClient0215%%3A1712" % rid, headers={"Origin": ORIGIN}), timeout=10)
            self.assertEqual(json.loads(r.read().decode())["lane"], "escalate_now")
            for q, code in (("?run_id=%s&id=SysClient0215:9999" % rid, 404), ("?run_id=..&id=SysClient0215:1", 400)):
                with self.assertRaises(urllib.error.HTTPError) as c:
                    urllib.request.urlopen(cand + q, timeout=10)
                self.assertEqual(c.exception.code, code)
            with self.assertRaises(urllib.error.HTTPError) as c:
                urllib.request.urlopen(urllib.request.Request(base + "?day=2019-09-23", headers={"Origin": "http://evil.example"}), timeout=10)
            self.assertEqual(c.exception.code, 403)
        finally:
            srv.shutdown()
            srv.server_close()


class DriftTest(unittest.TestCase):
    """GET /drift: declared ledger vs observed edges, fixed vocabulary only."""
    LEDGER = str(REPO / "data" / "ledger.sample.json")
    OBSERVED = str(REPO / "data" / "observed.sample.json")

    def test_sample_ledger_and_observed_report(self):
        out = front.drift_report(self.LEDGER, self.OBSERVED)
        self.assertEqual(out["summary"], {"systems": 5, "shared_systems": 3, "observed_only_systems": 1,
                                          "declared_edges": 4, "observed_edges": 4,
                                          "verified": 3, "missing": 1, "extra": 1})
        by = {(e["source"], e["target"]): e for e in out["edges"]}
        hit = by[("svc-apply-01", "ad-auth-01")]
        self.assertEqual((hit["status"], hit["observed_count"]), ("verified", 128))
        self.assertEqual((hit["evidence"]["type"], hit["evidence"]["params"]), ("deps_observed", {"day": "2026-12-26"}))
        self.assertEqual((hit["evidence"]["earliest"], hit["evidence"]["latest"]),
                         ("2026-12-26T00:00:00", "2026-12-27T00:00:00"))
        self.assertEqual(by[("ad-auth-01", "dir-01")]["status"], "missing")
        self.assertEqual(by[("dlp-01", "archive-01")]["status"], "extra")
        nodes = {n["system_id"]: n for n in out["nodes"]}
        self.assertFalse(nodes["archive-01"]["declared"])
        self.assertTrue(nodes["ad-auth-01"]["shared_flag"])
        self.assertEqual((nodes["log-01"]["observed_in"], nodes["log-01"]["declared_dependents"]), (2, 2))

    def test_drift_drops_canary_and_invalid_input(self):
        with tempfile.TemporaryDirectory() as td:
            t = Path(td)
            ledger, observed = t / "ledger.json", t / "observed.json"
            ledger.write_text(json.dumps({"systems": [
                {"system_id": "svc-a01", "role": "申請Web", "version": CANARY, "config_hash": CANARY,
                 "dependencies": ["svc-b01", CANARY], "shared_flag": True}]}), encoding="utf-8")
            observed.write_text(json.dumps({"edges": [
                {"source": "svc-a01", "target": "svc-b01", "count": 5, "first_seen": CANARY,
                 "last_seen": "2026-12-26T00:00:00Z",
                 "evidence": {"type": "kinds", "params": {"day": "2026-12-26", "evil": CANARY}, "rows": 5}},
                {"source": "svc-a01", "target": "svc-b01", "count": 7,
                 "evidence": {"type": "nope", "params": {}, "rows": 99}},
                {"source": "svc-a01", "target": "svc-b01", "count": 1,
                 "evidence": {"type": "kinds", "params": {"day": "2019-02-31"}, "rows": 1}},
                {"source": "svc-a01", "target": CANARY, "count": 1},
                {"source": "svc-a01", "target": "svc-c01", "count": 1,
                 "evidence": {"type": "kinds", "params": {"day": CANARY}}}]}), encoding="utf-8")
            out = front.drift_report(str(ledger), str(observed))
        self.assertNotIn(CANARY, json.dumps(out))
        edges = {(e["source"], e["target"]): e for e in out["edges"]}
        e = edges[("svc-a01", "svc-b01")]
        self.assertEqual((e["status"], e["observed_count"]), ("verified", 13))    # 5 + 7 + 1 aggregated
        self.assertEqual((e["evidence"]["type"], e["evidence"]["params"]), ("kinds", {"day": "2026-12-26"}))
        self.assertIsNone(e["first_seen"])
        self.assertEqual(edges[("svc-a01", "svc-c01")]["status"], "extra")
        self.assertIsNone(edges[("svc-a01", "svc-c01")]["evidence"])
        nodes = {n["system_id"]: n for n in out["nodes"]}
        self.assertEqual(nodes["svc-a01"]["role"], "申請Web")
        self.assertIsNone(nodes["svc-a01"]["version"])
        self.assertIsNone(nodes["svc-a01"]["config_hash"])

    def test_bad_ledger_and_observed_files_raise_front_error(self):
        with tempfile.TemporaryDirectory() as td:
            t = Path(td)
            for i, doc in enumerate(({"systems": [{"system_id": "BAD"}]},
                                     {"systems": [{"system_id": "svc-a01"}, {"system_id": "svc-a01"}]},
                                     {"systems": "x"}, [])):
                p = t / ("l%d.json" % i)
                p.write_text(json.dumps(doc), encoding="utf-8")
                with self.assertRaises(front.FrontError, msg=doc):
                    front.drift_report(str(p), self.OBSERVED)
            p = t / "o.json"
            p.write_text(json.dumps({"edges": "x"}), encoding="utf-8")
            with self.assertRaises(front.FrontError):
                front.drift_report(self.LEDGER, str(p))
            for a, b, kind in ((None, self.OBSERVED, "no_ledger"), (self.LEDGER, None, "no_observed"),
                               (str(t / "missing.json"), self.OBSERVED, "no_ledger"),
                               (self.LEDGER, str(t / "missing.json"), "no_observed")):
                with self.assertRaises(front.FrontError) as c:
                    front.drift_report(a, b)
                self.assertEqual(c.exception.kind, kind)

    def test_http_get_drift_and_errors(self):
        with tempfile.TemporaryDirectory() as td:
            log = Path(td) / "log.jsonl"
            with Served(Stub(), log, ledger_path=self.LEDGER, observed_path=self.OBSERVED) as s:
                url = "http://127.0.0.1:%d/drift" % s.port
                r = urllib.request.urlopen(urllib.request.Request(url, headers={"Origin": ORIGIN}), timeout=10)
                self.assertEqual(r.headers["Access-Control-Allow-Origin"], ORIGIN)
                self.assertEqual(json.loads(r.read().decode())["summary"]["verified"], 3)
                with self.assertRaises(urllib.error.HTTPError) as c:
                    urllib.request.urlopen(urllib.request.Request(url, headers={"Origin": "http://evil.example"}), timeout=10)
                self.assertEqual(c.exception.code, 403)
            with Served(Stub(), log) as s:
                with self.assertRaises(urllib.error.HTTPError) as c:
                    urllib.request.urlopen("http://127.0.0.1:%d/drift" % s.port, timeout=10)
                self.assertEqual(c.exception.code, 400)
                self.assertEqual(json.loads(c.exception.read().decode())["error"], "no_ledger")


class BuildTest(unittest.TestCase):
    def test_f1_rejects_before_any_search(self):
        bad = [("nope", {}), (None, {}), ("timeline", {}), ("timeline", {"actor_id": 'x" | delete'}),
               ("timeline", {"actor_id": "abc"}), ("host_hour", {"day": "2019-02-31"}),
               ("host_hour", {"day": "2019-09-23", "evil": "1"}), ("host_hour", []),
               ("host_hour", {"day": True}), ("kinds", {"day": "2019-09-23 | outputlookup x"}),
               ("timeline_kind", {"actor_id": "b0c8c6ea-3b87-4dc5-9505-3c4eb5722bf5"}),
               ("timeline_kind", {"actor_id": "b0c8c6ea-3b87-4dc5-9505-3c4eb5722bf5", "kind": 'shell" | delete'}),
               ("timeline_kind", {"actor_id": "b0c8c6ea-3b87-4dc5-9505-3c4eb5722bf5", "kind": "everything"}),
               ("timeline_kinds", {"actor_id": ""})]
        for t, p in bad:
            stub = Stub()
            with self.assertRaises(front.FrontError, msg=(t, p)):
                front.run_type(stub, t, p)
            self.assertEqual(stub.calls, [], (t, p))

    def test_window_is_the_day_and_the_next(self):
        spl, e, l = front.build("host_hour", {"day": "2019-09-30"})
        self.assertEqual((e, l), ("2019-09-30T00:00:00", "2019-10-01T00:00:00"))
        spl, e, l = front.build("host_hour", {})
        self.assertEqual((e, l), ("2019-09-23T00:00:00", "2019-09-24T00:00:00"))

    def test_row_limit_is_per_type_and_host_hour_fits_a_benign_day(self):
        # 9/19 has 50 hosts x 6 hours = 300 rows; the old flat 200 cut it (seen live, 2026-12-21)
        stub = Stub()
        front.run_type(stub, "host_hour", {"day": "2019-09-19"})
        front.run_type(stub, "kinds", {})
        self.assertEqual([c[3] for c in stub.calls], [1000, 200])

    def test_actor_id_goes_into_the_spl_only_after_the_regex(self):
        spl, e, l = front.build("timeline", {"actor_id": "b0c8c6ea-3b87-4dc5-9505-3c4eb5722bf5"})
        self.assertIn('actor_id="b0c8c6ea-3b87-4dc5-9505-3c4eb5722bf5"', spl)
        self.assertNotIn("{", spl)

    def test_timeline_kinds_and_kind_build_with_the_allowed_kinds_only(self):
        aid = "96913629-c1c9-4503-9586-4a91de0e7311"
        spl, e, l = front.build("timeline_kinds", {"actor_id": aid})
        self.assertIn('actor_id="%s"' % aid, spl)
        self.assertIn("stats count", spl)
        self.assertNotIn("{", spl)
        for k in ("shell", "net_conn", "file_write_user"):
            spl, e, l = front.build("timeline_kind", {"actor_id": aid, "kind": k})
            self.assertIn('kind="%s"' % k, spl)
            self.assertNotIn("{", spl)

    def test_deps_observed_is_allow_listed_and_windowed(self):
        spl, e, l = front.build("deps_observed", {"day": "2026-12-26"})
        self.assertIn("kind=net_flow", spl)
        self.assertNotIn("{", spl)
        self.assertEqual((e, l), ("2026-12-26T00:00:00", "2026-12-27T00:00:00"))
        with self.assertRaises(front.FrontError):
            front.build("deps_observed", {"day": "2026-12-26 | delete"})

    def test_f2_spl_equals_the_searches_behind_snapshot_js(self):
        text = (REPO / "web" / "snapshot.js").read_text(encoding="utf-8")
        snap = json.loads(text[len("window.SNAPSHOT="):].rstrip().rstrip(";"))
        q = {x["id"]: x for x in snap["meta"]["queries"]}
        for sid, name in (("S1", "host_hour"), ("S2", "kinds"), ("S3", "runkeys"), ("S4", "enc")):
            spl, e, l = front.build(name, {})
            self.assertEqual((spl, e, l), (q[sid]["spl"], q[sid]["earliest"], q[sid]["latest"]), name)


class HttpTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.log = Path(self._tmp.name) / "runs.jsonl"

    def tearDown(self):
        self._tmp.cleanup()

    def test_run_ok_logs_params_and_counts(self):
        stub = Stub()
        with Served(stub, self.log) as s:
            code, out = post(s.port, {"type": "kinds", "params": {"day": "2019-09-23"}}, origin=ORIGIN)
        self.assertEqual(code, 200)
        self.assertEqual(out["rows"], [{"a": "1"}])
        self.assertEqual(out["earliest"], "2019-09-23T00:00:00")
        self.assertEqual(len(stub.calls), 1)
        rec = json.loads(self.log.read_text(encoding="utf-8").splitlines()[-1])
        self.assertEqual((rec["type"], rec["rows"], rec["scan_count"], rec["error"]), ("kinds", 1, "5", None))
        self.assertEqual(rec["params"], {"day": "2019-09-23"})

    def test_f1_http_rejections_never_reach_upstream(self):
        stub = Stub()
        with Served(stub, self.log) as s:
            self.assertEqual(post(s.port, {"type": "drop_everything", "params": {}})[0], 400)
            self.assertEqual(post(s.port, {"type": "timeline", "params": {}})[0], 400)
            self.assertEqual(post(s.port, None, raw=b"not json")[0], 400)
            self.assertEqual(post(s.port, {"type": "host_hour", "params": {"day": "2019-02-31"}})[0], 400)
            self.assertEqual(post(s.port, None, raw=b"x" * 5000)[0], 413)
            code, out = post(s.port, {"type": "kinds", "params": {}}, origin="http://evil.example")
            self.assertEqual(code, 403)
        self.assertEqual(stub.calls, [])

    def test_types_lists_the_allow_list_with_spl(self):
        with Served(Stub(), self.log) as s:
            r = urllib.request.urlopen(urllib.request.Request("http://127.0.0.1:%d/types" % s.port,
                                                              headers={"Origin": ORIGIN}), timeout=10)
            body = json.loads(r.read().decode())
            self.assertEqual(r.headers["Access-Control-Allow-Origin"], ORIGIN)
        self.assertEqual(set(body["types"]), set(front.TYPES))
        self.assertIn("tstats", body["types"]["kinds"]["spl"])


class FakeMcp(BaseHTTPRequestHandler):
    seen = []
    status = 200

    def log_message(self, *a):
        pass

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        req = json.loads(self.rfile.read(n))
        FakeMcp.seen.append({"method": req.get("method"), "ua": self.headers.get("User-Agent"),
                             "auth": self.headers.get("Authorization")})
        if FakeMcp.status != 200:
            self.send_response(FakeMcp.status)
            self.end_headers()
            self.wfile.write(b'{"title":"denied"}')
            return
        if req.get("method") == "notifications/initialized":
            self.send_response(202)
            self.end_headers()
            return
        if req["method"] == "initialize":
            res = {"serverInfo": {"name": "fake"}}
        else:
            res = {"content": [{"type": "text", "text": json.dumps(
                {"results": [{"kind": "x", "count": "1"}], "scan_count": "7", "run_duration": "0.2"})}]}
        body = json.dumps({"jsonrpc": "2.0", "id": req.get("id"), "result": res}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class SecretsTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        t = Path(self._tmp.name)
        self.mcp = HTTPServer(("127.0.0.1", 0), FakeMcp)
        threading.Thread(target=self.mcp.serve_forever, daemon=True).start()
        FakeMcp.seen, FakeMcp.status = [], 200
        self.cfg = t / "claude.json"
        self.cfg.write_text(json.dumps({"projects": {"/x": {"mcpServers": {"splunk": {
            "type": "http", "url": "http://127.0.0.1:%d/mcp" % self.mcp.server_address[1],
            "headers": {"Authorization": "Bearer " + CANARY, "CF-Access-Client-Secret": CANARY}}}}}}),
            encoding="utf-8", newline="\n")
        self.log = t / "runs.jsonl"

    def tearDown(self):
        self.mcp.shutdown()
        self.mcp.server_close()
        self._tmp.cleanup()

    def test_f4_f5_secret_is_used_upstream_but_never_returned_or_logged(self):
        up = front.Upstream(str(self.cfg))
        with Served(up, self.log) as s:
            code, out = post(s.port, {"type": "kinds", "params": {}}, origin=ORIGIN)
            code2, types = 0, None
            r = urllib.request.urlopen("http://127.0.0.1:%d/types" % s.port, timeout=10)
            types = r.read().decode()
        self.assertEqual(code, 200)
        self.assertEqual(out["rows"], [{"kind": "x", "count": "1"}])
        self.assertTrue(all(c["auth"] == "Bearer " + CANARY for c in FakeMcp.seen))      # it IS used upstream
        self.assertTrue(all(c["ua"].startswith("ai-soc-front/") for c in FakeMcp.seen))  # not the default UA
        self.assertEqual([c["method"] for c in FakeMcp.seen],
                         ["initialize", "notifications/initialized", "tools/call"])
        everything = json.dumps(out) + types + self.log.read_text(encoding="utf-8")
        self.assertNotIn(CANARY, everything)
        self.assertNotIn("Bearer", everything)

    def test_upstream_403_is_a_502_without_secrets(self):
        FakeMcp.status = 403
        up = front.Upstream(str(self.cfg))
        with Served(up, self.log) as s:
            code, out = post(s.port, {"type": "kinds", "params": {}}, origin=ORIGIN)
        self.assertEqual(code, 502)
        self.assertEqual(out["error"], "upstream_http")
        self.assertNotIn(CANARY, json.dumps(out) + self.log.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
