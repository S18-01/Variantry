"""Dynamic confirmation of access-control findings: run the app, act as two users, compare.

    python -m variantry.dynamic --fixture examples/dynamic/orders-api/dynamic.json --out results/dynamic-orders.json

Static analysis reads code and guesses; it is fast, covers every route and runs
before anything is deployed, but it cannot see checks hidden in helpers,
middleware or the database, so it raises false alarms and misses real bugs.
Dynamic analysis runs the code; it only reports what really happens, but it
needs a running app, seed data and test accounts, and it only covers the
routes it can reach. Variantry uses each for what it is good at: static finds
candidates everywhere, dynamic settles them where a fixture exists.

For every authenticated route that takes an object id (the route inventory,
not just the static findings, so static misses are caught too):

  1. owner check   GET the object as its owner      -> must return it (proves the test is valid)
  2. cross-user    GET the same object as a second user
  3. anonymous     GET it with no identity
  verdict: cross-user or anonymous sees the owner's data  -> confirmed exploitable
           cross-user gets 401/403/404, or an empty result   -> refuted (safe)
           owner check fails                               -> inconclusive (fixture problem)

Safety by construction: the app runs from a copy of its directory, in a temp
working dir, bound to 127.0.0.1 on a random port, with a scrubbed environment
and a hard timeout. Only GET is sent (no state-changing methods), and only to
the process this harness started; there is no option to point it elsewhere.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

from . import authz

ROOT = Path(__file__).resolve().parents[1]


def _free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


class App:
    """A sandboxed instance of a Flask app, seeded from its fixture."""

    def __init__(self, app_dir: Path, fx: dict, module: str = "app"):
        self.tmp = Path(tempfile.mkdtemp(prefix="variantry-dyn-"))
        shutil.copytree(app_dir, self.tmp / "app", ignore=shutil.ignore_patterns("__pycache__", "*.db"))
        self.cwd = self.tmp / "app"
        db = fx.get("db") or self._guess_db()
        con = sqlite3.connect(self.cwd / db)
        for stmt in fx["setup_sql"]:
            con.execute(stmt)
        con.commit(); con.close()
        self.port = _free_port()
        home = self.tmp / "home"
        home.mkdir()
        # scrubbed environment: no secrets or tokens from the caller, but a private home and temp dir
        env = {"PATH": os.environ.get("PATH", ""), "PYTHONPATH": str(self.cwd), "PYTHONDONTWRITEBYTECODE": "1",
               "HOME": str(home), "TMPDIR": str(home), "LANG": "C.UTF-8"}
        self.log = open(self.tmp / "app.log", "w+b")
        code = (f"import {module} as m; m.app.run(host='127.0.0.1', port={self.port}, debug=False, use_reloader=False)")
        self.proc = subprocess.Popen([sys.executable, "-I", "-c", f"import sys; sys.path.insert(0, {str(self.cwd)!r}); " + code],
                                     cwd=self.cwd, env=env, stdout=self.log, stderr=subprocess.STDOUT)
        deadline = time.time() + float(os.environ.get("VARIANTRY_DYN_START_S", "40"))
        while time.time() < deadline:
            try:
                socket.create_connection(("127.0.0.1", self.port), timeout=0.2).close()
                break
            except OSError:
                if self.proc.poll() is not None:
                    tail = self._tail()
                    self.close()
                    raise RuntimeError(f"app exited during start-up: {tail}")
                time.sleep(0.1)
        else:
            tail = self._tail()
            self.close()
            raise RuntimeError(f"app did not start: {tail}")

    def _tail(self) -> str:
        try:
            self.log.flush(); self.log.seek(0)
            return self.log.read().decode("utf-8", "replace")[-800:] or "(no output)"
        except (OSError, ValueError):
            return "(no output)"

    def _guess_db(self) -> str:
        for p in self.cwd.glob("*.py"):
            m = re.search(r"sqlite3\.connect\(\s*[\"']([\w.-]+\.db)[\"']", p.read_text())
            if m:
                return m.group(1)
        return "app.db"

    def get(self, path: str, headers: dict) -> dict:
        req = urllib.request.Request(f"http://127.0.0.1:{self.port}{path}", headers=headers, method="GET")
        t = time.perf_counter()
        try:
            with urllib.request.urlopen(req, timeout=5) as r:
                body, code = r.read(), r.status
        except urllib.error.HTTPError as e:
            body, code = e.read(), e.code
        return {"status": code, "sha256": hashlib.sha256(body).hexdigest()[:16], "bytes": len(body),
                "body": body[:200].decode("utf-8", "replace"), "ms": round((time.perf_counter() - t) * 1000, 1)}

    def close(self):
        if getattr(self, "log", None) and not self.log.closed:
            self.log.close()
        if getattr(self, "proc", None) and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
        shutil.rmtree(self.tmp, ignore_errors=True)


def _has_data(resp: dict) -> bool:
    return resp["status"] == 200 and not re.search(r'"\w+":\s*null', resp["body"])


def run(fixture_path: str) -> dict:
    fxp = Path(fixture_path)
    fx = json.loads(fxp.read_text())
    app_dir = (ROOT / fx["app_dir"]) if fx.get("app_dir") else fxp.parent
    src_routes = []
    for p in sorted(app_dir.glob("*.py")):
        try:
            src_routes += authz.python_routes(p.read_text(), p.name)
        except SyntaxError:
            pass
    static = {(f["route"]): f for f in authz.findings(src_routes)}
    inventory = [r for r in src_routes if r["route"] and r["id_params"] and r["authenticated"]]
    hdr = fx["identity_header"]
    a_user, b_user = fx["users"][:2]
    t0 = time.perf_counter()
    app = App(app_dir, fx)
    results = []
    try:
        for r in inventory:
            param = r["id_params"][0]
            owned = fx["objects"].get(param)
            if not owned:
                results.append({"route": r["route"], "verdict": "not_covered", "why": f"fixture has no objects for {param}"})
                continue
            path = re.sub(r"<(?:\w+:)?" + param + r">", str(owned[a_user]), r["route"])
            own = app.get(path, {hdr: a_user})
            cross = app.get(path, {hdr: b_user})
            anon = app.get(path, {})
            if not _has_data(own):
                verdict, why = "inconclusive", f"the owner could not read their own object ({own['status']}); fix the fixture"
            elif _has_data(cross) and cross["sha256"] == own["sha256"]:
                verdict, why = "confirmed", f"{b_user} read {a_user}'s object: same {cross['bytes']}-byte response"
            elif _has_data(anon) and anon["sha256"] == own["sha256"]:
                verdict, why = "confirmed", "an anonymous request read the object"
            elif cross["status"] in (401, 403, 404):
                verdict, why = "refuted", f"{b_user} got {cross['status']}; the ownership check holds at runtime"
            elif not _has_data(cross) and cross["sha256"] != own["sha256"]:
                verdict, why = "refuted", f"{b_user} got {cross['status']} with no object; the query is scoped to the caller"
            else:
                verdict, why = "inconclusive", f"unexpected response {cross['status']} for {b_user}"
            st = static.get(r["route"])
            results.append({"route": r["route"], "handler": r["handler"], "file": r["file"],
                            "static": "flagged" if st else "not flagged",
                            "agreement": ("true_positive" if st and verdict == "confirmed" else
                                          "false_positive" if st and verdict == "refuted" else
                                          "false_negative" if not st and verdict == "confirmed" else
                                          "true_negative" if not st and verdict == "refuted" else "unknown"),
                            "verdict": verdict, "why": why, "cwe": "CWE-639",
                            "evidence": {"owner": {k: own[k] for k in ("status", "sha256", "bytes")},
                                         "cross_user": {k: cross[k] for k in ("status", "sha256", "bytes")},
                                         "anonymous": {k: anon[k] for k in ("status", "sha256", "bytes")},
                                         "request": f"GET {path} as {hdr}: {b_user}"}})
    finally:
        app.close()
    dyn_s = time.perf_counter() - t0
    t1 = time.perf_counter()
    authz.findings(src_routes)
    stat_ms = (time.perf_counter() - t1) * 1000
    agree = {k: sum(1 for x in results if x.get("agreement") == k) for k in ("true_positive", "false_positive", "false_negative", "true_negative")}
    return {"app": str(app_dir.relative_to(ROOT)) if app_dir.is_relative_to(ROOT) else str(app_dir),
            "routes_tested": len([x for x in results if x["verdict"] != "not_covered"]), "results": results,
            "static_vs_dynamic": agree, "dynamic_seconds": round(dyn_s, 2), "static_ms": round(stat_ms, 2),
            "requests_sent": 3 * len([x for x in results if x["verdict"] != "not_covered"])}


def main(argv=None):
    ap = argparse.ArgumentParser(prog="variantry.dynamic")
    ap.add_argument("--fixture", nargs="+", required=True)
    ap.add_argument("--out")
    a = ap.parse_args(argv)
    runs = [run(f) for f in a.fixture]
    tot = {k: sum(r["static_vs_dynamic"][k] for r in runs) for k in runs[0]["static_vs_dynamic"]}
    out = {"runs": runs, "totals": tot}
    print(json.dumps(out, indent=1))
    if a.out:
        Path(a.out).write_text(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
