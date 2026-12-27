#!/usr/bin/env python3
"""Same API as server.py, but answers from web/snapshot.js. No Splunk, no credentials.

For UI work and demos without the VPS. A search is answered only if snapshot.js holds the very same SPL
(the allow-list is still enforced by server.build); anything else returns zero rows.
GET /drift answers from data/ledger.sample.json and data/observed.sample.json.  VERSION 0.2.0
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import server  # noqa: E402

SNAP = Path(__file__).resolve().parent / "web" / "snapshot.js"


class SnapshotUpstream:
    def __init__(self):
        text = SNAP.read_text(encoding="utf-8")
        d = json.loads(text[len("window.SNAPSHOT="):].rstrip().rstrip(";"))
        names = {"S1": "hostHour", "S2": "kinds", "S3": "runKeys", "S4": "enc"}
        self.by_spl = {q["spl"]: (d.get(names[q["id"]]) or [], q) for q in d["meta"]["queries"] if q.get("ok")}

    def run_query(self, spl, earliest, latest, row_limit=200):
        rows, q = self.by_spl.get(spl, ([], {}))
        return {"rows": rows, "scan_count": q.get("scan_count", "0"), "run_duration": q.get("run_duration", "0"),
                "truncated": False}


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8789
    root = Path(__file__).resolve().parent
    srv = server.serve(SnapshotUpstream(), "127.0.0.1", port, str(Path(__file__).with_name("front-stub-runs.jsonl")),
                       ledger_path=str(root / "data" / "ledger.sample.json"),
                       observed_path=str(root / "data" / "observed.sample.json"))
    print("ai-soc-front STUB on http://127.0.0.1:%d (answers from snapshot.js)" % port, file=sys.stderr)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
