"""Distributed fleet scanning: a durable job queue, many workers, and correctness under failure.

    python -m variantry.dist submit  --db q.db --pack results/pack.json --roots repos/ [--priority 0]
    python -m variantry.dist worker  --db q.db --pack results/pack.json [--id w1]
    python -m variantry.dist report  --db q.db --out results/dist.json
    python -m variantry.dist stats   --db q.db

Design (what each piece protects against):

  * Leases, not locks. A worker leases a job for LEASE_S seconds and renews it
    with heartbeats. If the worker dies (crash, OOM, node lost), the lease runs
    out and the job becomes leasable again. No coordinator has to notice.
  * Fencing tokens. Every lease bumps the job's fence. A result is accepted only
    if it carries the current fence and the lease is still held by that worker.
    A paused or partitioned "zombie" worker that wakes up after losing its lease
    cannot overwrite the newer result: its write is rejected and counted.
  * Exactly-once effect. Delivery is at-least-once (a job may run twice after a
    crash), but results are keyed by job id and guarded by the fence, so each
    job's result is committed exactly once. Scanning is pure, so re-running is safe.
  * Content-addressed sharding. Files are grouped by content hash; identical files
    (vendored copies, forks, branches) are scanned once. A job id is the hash of
    its file hashes + pack digest, so re-submitting the same work is a no-op.
  * Priority lanes. Pull-request scans (priority 0) are leased before nightly
    backfill (priority 1), so a big backfill never delays a developer's check.
  * Retries with backoff, then dead-letter. A job that keeps failing is retried
    with exponential backoff, then parked as `dead` with its last error instead
    of blocking the queue forever (poison-message handling).
  * Backpressure. `stats` exposes depth per lane and the oldest queued age, the
    signals an autoscaler (HPA / KEDA) uses to add workers.

Two storage backends run the same protocol:

  * SQLite in WAL mode with BEGIN IMMEDIATE (one writer at a time): many worker
    processes on one host. `--db q.db`
  * Postgres for many hosts: `--db postgresql://user@host/db`. Workers pick jobs
    with SELECT ... FOR UPDATE SKIP LOCKED, so they never wait on each other's
    row locks; completion and failure lock the job row (FOR UPDATE) so a fence
    check and its write are atomic against a concurrent lease expiry.

The chaos test (tools/chaos_scan.py) runs against both.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import signal
import sqlite3
import sys
import threading
import time
from pathlib import Path

LEASE_S = float(os.environ.get("VARIANTRY_LEASE_S", "4"))
HEARTBEAT_S = LEASE_S / 3
MAX_ATTEMPTS = 5   # jobs that raise: retry with backoff, then dead-letter
MAX_EXPIRIES = 10  # jobs whose worker keeps dying (OOM, crash loop): park after this many lost leases
BACKOFF_S = 0.5
SHARD = 25  # files per job

SCHEMA = """
PRAGMA journal_mode=WAL;
CREATE TABLE IF NOT EXISTS jobs(
  id TEXT PRIMARY KEY, priority INTEGER NOT NULL, payload TEXT NOT NULL,
  state TEXT NOT NULL DEFAULT 'queued',            -- queued | leased | done | dead
  attempts INTEGER NOT NULL DEFAULT 0, failures INTEGER NOT NULL DEFAULT 0, expiries INTEGER NOT NULL DEFAULT 0,
  fence INTEGER NOT NULL DEFAULT 0,
  owner TEXT, lease_until REAL, not_before REAL NOT NULL DEFAULT 0,
  last_error TEXT, created REAL NOT NULL, finished REAL);
CREATE INDEX IF NOT EXISTS jobs_ready ON jobs(state, priority, created);
CREATE TABLE IF NOT EXISTS results(job_id TEXT PRIMARY KEY, fence INTEGER NOT NULL,
  worker TEXT NOT NULL, data TEXT NOT NULL, committed REAL NOT NULL);
CREATE TABLE IF NOT EXISTS events(t REAL, kind TEXT, job_id TEXT, worker TEXT, detail TEXT);
"""


PG_SCHEMA = """
CREATE TABLE IF NOT EXISTS jobs(
  id TEXT PRIMARY KEY, priority INTEGER NOT NULL, payload TEXT NOT NULL,
  state TEXT NOT NULL DEFAULT 'queued',
  attempts INTEGER NOT NULL DEFAULT 0, failures INTEGER NOT NULL DEFAULT 0, expiries INTEGER NOT NULL DEFAULT 0,
  fence INTEGER NOT NULL DEFAULT 0,
  owner TEXT, lease_until DOUBLE PRECISION, not_before DOUBLE PRECISION NOT NULL DEFAULT 0,
  last_error TEXT, created DOUBLE PRECISION NOT NULL, finished DOUBLE PRECISION);
CREATE INDEX IF NOT EXISTS jobs_ready ON jobs(state, priority, created);
CREATE TABLE IF NOT EXISTS results(job_id TEXT PRIMARY KEY, fence INTEGER NOT NULL,
  worker TEXT NOT NULL, data TEXT NOT NULL, committed DOUBLE PRECISION NOT NULL);
CREATE TABLE IF NOT EXISTS events(t DOUBLE PRECISION, kind TEXT, job_id TEXT, worker TEXT, detail TEXT);
"""


_PG_READY: set = set()


class _PgConn:
    """Just enough of the sqlite3 connection API for this module, over psycopg 3."""
    dialect = "postgres"

    def __init__(self, url: str):
        import psycopg
        self.errors = psycopg.errors
        self.c = psycopg.connect(url, autocommit=True)
        # a worker frozen inside a transaction (SIGSTOP, GC pause, partition) would hold row locks
        # forever; the server ends such sessions so the job's lease can expire and be re-taken
        self.c.execute(f"SET idle_in_transaction_session_timeout = {int(max(1.0, LEASE_S) * 1000)}")
        if url not in _PG_READY:
            with self.c.transaction():
                self.c.execute("SELECT pg_advisory_xact_lock(4242)")  # one schema migration at a time
                for stmt in PG_SCHEMA.split(";"):
                    if stmt.strip():
                        self.c.execute(stmt)
            _PG_READY.add(url)

    def execute(self, sql: str, params=()):
        if sql.startswith("BEGIN"):
            sql = "BEGIN"
        sql = sql.replace("INSERT OR IGNORE INTO jobs", "INSERT INTO jobs")
        if sql.startswith("INSERT INTO jobs(") and "ON CONFLICT" not in sql:
            sql += " ON CONFLICT (id) DO NOTHING"
        return self.c.execute(sql.replace("?", "%s"), params)

    def close(self):
        self.c.close()


def connect(db: str):
    if db == "env":  # keep credentials out of the process list: read the URL from VARIANTRY_DB
        db = os.environ["VARIANTRY_DB"]
    if db.startswith(("postgres://", "postgresql://")):
        return _PgConn(db)
    c = sqlite3.connect(db, timeout=30, isolation_level=None)
    c.execute("PRAGMA busy_timeout=30000")
    c.executescript(SCHEMA)
    return c


def _is_pg(c) -> bool:
    return getattr(c, "dialect", "") == "postgres"


def _unique_violation(c, e) -> bool:
    return isinstance(e, sqlite3.IntegrityError) or (_is_pg(c) and isinstance(e, c.errors.UniqueViolation))


def _event(c, kind, job=None, worker=None, detail=""):
    c.execute("INSERT INTO events VALUES(?,?,?,?,?)", (time.time(), kind, job, worker, detail))


# ---------------------------------------------------------------- queue protocol
def submit_files(c, files: list[str], pack_digest: str, priority: int = 1) -> dict:
    """Shard files into content-addressed jobs. Identical content is scanned once."""
    by_hash: dict[str, str] = {}
    for f in sorted(files):
        try:
            h = hashlib.sha256(Path(f).read_bytes()).hexdigest()
        except OSError:
            continue
        by_hash.setdefault(h, f)  # first path wins; duplicates share the result
    items = sorted(by_hash.items())
    new = dup = 0
    now = time.time()
    for i in range(0, len(items), SHARD):
        chunk = items[i:i + SHARD]
        jid = hashlib.sha256((pack_digest + "".join(h for h, _ in chunk)).encode()).hexdigest()[:24]
        cur = c.execute("INSERT OR IGNORE INTO jobs(id, priority, payload, created) VALUES(?,?,?,?)",
                        (jid, priority, json.dumps([{"sha": h, "path": p} for h, p in chunk]), now))
        if cur.rowcount:
            new += 1
        else:
            dup += 1
    return {"files": len(files), "unique_contents": len(items), "jobs_new": new, "jobs_already_queued": dup}


def _lease_pg(c, worker: str, now: float):
    c.execute("BEGIN")
    try:
        # requeue (or park) jobs whose lease ran out; the row locks make concurrent sweeps safe
        for jid, owner, st in c.execute(
                "WITH lost AS (SELECT id, owner FROM jobs WHERE state='leased' AND lease_until<? FOR UPDATE SKIP LOCKED) "
                "UPDATE jobs j SET state=CASE WHEN j.expiries+1>=? THEN 'dead' ELSE 'queued' END, expiries=j.expiries+1, owner=NULL, "
                "last_error=CASE WHEN j.expiries+1>=? THEN 'worker lost ' || (j.expiries+1) || ' times (crash loop)' ELSE j.last_error END "
                "FROM lost WHERE j.id=lost.id RETURNING j.id, lost.owner, j.state", (now, MAX_EXPIRIES, MAX_EXPIRIES)).fetchall():
            _event(c, "dead" if st == "dead" else "lease_expired", jid, owner, "crash loop" if st == "dead" else "worker lost; job requeued")
        row = c.execute("SELECT id FROM jobs WHERE state='queued' AND not_before<=? ORDER BY priority, created, id "
                        "LIMIT 1 FOR UPDATE SKIP LOCKED", (now,)).fetchone()
        if not row:
            c.execute("COMMIT")
            return None
        fence, payload, attempts = c.execute(
            "UPDATE jobs SET state='leased', owner=?, lease_until=?, fence=fence+1, attempts=attempts+1 WHERE id=? "
            "RETURNING fence, payload, attempts", (worker, now + LEASE_S, row[0])).fetchone()
        _event(c, "lease", row[0], worker, f"fence={fence} attempt={attempts}")
        c.execute("COMMIT")
        return {"id": row[0], "fence": fence, "payload": json.loads(payload), "attempts": attempts}
    except Exception:
        c.execute("ROLLBACK")
        raise


def lease(c, worker: str, now: float | None = None):
    """Atomically take the next ready job: queued, or leased with an expired lease."""
    now = time.time() if now is None else now
    if _is_pg(c):
        return _lease_pg(c, worker, now)
    c.execute("BEGIN IMMEDIATE")
    try:
        # a lease that ran out means the worker died or stalled: count it, and park jobs
        # that keep taking workers down (a crash loop) instead of re-leasing them forever
        for jid, owner, exp in c.execute("SELECT id, owner, expiries FROM jobs WHERE state='leased' AND lease_until<?", (now,)).fetchall():
            if exp + 1 >= MAX_EXPIRIES:
                c.execute("UPDATE jobs SET state='dead', expiries=expiries+1, owner=NULL, last_error=? WHERE id=?",
                          (f"worker lost {exp + 1} times (crash loop)", jid))
                _event(c, "dead", jid, owner, "crash loop")
            else:
                c.execute("UPDATE jobs SET state='queued', expiries=expiries+1, owner=NULL WHERE id=?", (jid,))
                _event(c, "lease_expired", jid, owner, "worker lost; job requeued")
        row = c.execute(
            "SELECT id, state, owner FROM jobs WHERE not_before<=? AND state='queued' "
            "ORDER BY priority, created, id LIMIT 1", (now,)).fetchone()
        if not row:
            c.execute("COMMIT")
            return None
        jid = row[0]
        c.execute("UPDATE jobs SET state='leased', owner=?, lease_until=?, fence=fence+1, attempts=attempts+1 WHERE id=?",
                  (worker, now + LEASE_S, jid))
        fence, payload, attempts = c.execute("SELECT fence, payload, attempts FROM jobs WHERE id=?", (jid,)).fetchone()
        _event(c, "lease", jid, worker, f"fence={fence} attempt={attempts}")
        c.execute("COMMIT")
        return {"id": jid, "fence": fence, "payload": json.loads(payload), "attempts": attempts}
    except Exception:
        c.execute("ROLLBACK")
        raise


def heartbeat(c, jid: str, worker: str, fence: int) -> bool:
    cur = c.execute("UPDATE jobs SET lease_until=? WHERE id=? AND owner=? AND fence=? AND state='leased' AND lease_until>=?",
                    (time.time() + LEASE_S, jid, worker, fence, time.time()))
    return cur.rowcount == 1


def complete(c, jid: str, worker: str, fence: int, data) -> bool:
    """Commit a result only with the current fence and a live lease (fencing)."""
    now = time.time()
    c.execute("BEGIN IMMEDIATE")
    try:
        ok = c.execute("SELECT 1 FROM jobs WHERE id=? AND owner=? AND fence=? AND state='leased' AND lease_until>=?"
                       + (" FOR UPDATE" if _is_pg(c) else ""), (jid, worker, fence, now)).fetchone()
        if not ok:
            _event(c, "stale_write_rejected", jid, worker, f"fence={fence}")
            c.execute("COMMIT")
            return False
        c.execute("INSERT INTO results VALUES(?,?,?,?,?)", (jid, fence, worker, json.dumps(data), now))
        c.execute("UPDATE jobs SET state='done', finished=?, owner=NULL WHERE id=?", (now, jid))
        _event(c, "done", jid, worker, f"fence={fence}")
        c.execute("COMMIT")
        return True
    except Exception as e:
        c.execute("ROLLBACK")
        if _unique_violation(c, e):  # result already committed by an earlier lease
            return False
        raise


def fail(c, jid: str, worker: str, fence: int, error: str) -> str:
    """Give the job back with exponential backoff; dead-letter it after MAX_ATTEMPTS."""
    c.execute("BEGIN IMMEDIATE")
    row = c.execute("SELECT failures FROM jobs WHERE id=? AND owner=? AND fence=? AND state='leased'"
                    + (" FOR UPDATE" if _is_pg(c) else ""), (jid, worker, fence)).fetchone()
    if not row:
        c.execute("COMMIT")
        return "stale"
    attempts = row[0] + 1
    if attempts >= MAX_ATTEMPTS:
        c.execute("UPDATE jobs SET state='dead', failures=?, owner=NULL, last_error=? WHERE id=?", (attempts, error[:500], jid))
        _event(c, "dead", jid, worker, error[:200])
        state = "dead"
    else:
        c.execute("UPDATE jobs SET state='queued', failures=?, owner=NULL, last_error=?, not_before=? WHERE id=?",
                  (attempts, error[:500], time.time() + BACKOFF_S * 2 ** (attempts - 1), jid))
        _event(c, "retry", jid, worker, error[:200])
        state = "queued"
    c.execute("COMMIT")
    return state


def stats(c) -> dict:
    now = time.time()
    by = {s: n for s, n in c.execute("SELECT state, COUNT(*) FROM jobs GROUP BY state")}
    lanes = {f"p{p}": n for p, n in c.execute("SELECT priority, COUNT(*) FROM jobs WHERE state IN ('queued','leased') GROUP BY priority")}
    oldest = c.execute("SELECT MIN(created) FROM jobs WHERE state='queued'").fetchone()[0]
    ev = {k: n for k, n in c.execute("SELECT kind, COUNT(*) FROM events GROUP BY kind")}
    return {"jobs": by, "open_by_lane": lanes, "oldest_queued_s": round(now - oldest, 2) if oldest else 0, "events": ev}


LANES = {0: "pr", 1: "backfill"}


def metrics(c, target_s: float = 60.0) -> str:
    """Prometheus text for the queue (scrape via the node-exporter textfile collector
    or the API). Feeds the pr-scan-freshness SLO and the autoscaler."""
    out = ["# TYPE variantry_scan_jobs_completed_total counter",
           "# TYPE variantry_scan_jobs_completed_within_target_total counter",
           "# TYPE variantry_scan_queue_depth gauge", "# TYPE variantry_scan_oldest_queued_seconds gauge"]
    now = time.time()
    for p, lane in LANES.items():
        done, within = c.execute("SELECT COUNT(*), COALESCE(SUM(CASE WHEN finished-created<=? THEN 1 ELSE 0 END),0) FROM jobs WHERE state='done' AND priority=?",
                                 (target_s, p)).fetchone()
        depth = c.execute("SELECT COUNT(*) FROM jobs WHERE state IN ('queued','leased') AND priority=?", (p,)).fetchone()[0]
        oldest = c.execute("SELECT MIN(created) FROM jobs WHERE state='queued' AND priority=?", (p,)).fetchone()[0]
        out += [f'variantry_scan_jobs_completed_total{{lane="{lane}"}} {done}',
                f'variantry_scan_jobs_completed_within_target_total{{lane="{lane}"}} {within}',
                f'variantry_scan_queue_depth{{lane="{lane}"}} {depth}',
                f'variantry_scan_oldest_queued_seconds{{lane="{lane}"}} {round(now - oldest, 2) if oldest else 0}']
    dead = c.execute("SELECT COUNT(*) FROM jobs WHERE state='dead'").fetchone()[0]
    out += ["# TYPE variantry_scan_dead_letters gauge", f"variantry_scan_dead_letters {dead}"]
    return "\n".join(out) + "\n"


# ---------------------------------------------------------------- worker
def _scan_job(payload, rules) -> list:
    from . import scale
    scale._init(rules)
    out = []
    for it in payload:
        if os.environ.get("VARIANTRY_POISON") and it["path"].endswith(os.environ["VARIANTRY_POISON"]):
            raise RuntimeError("poison file " + it["path"])
        delay = float(os.environ.get("VARIANTRY_SCAN_DELAY", "0"))
        if delay:
            time.sleep(delay)
        _, res, lines = scale._scan_py(it["path"])
        out.append({"sha": it["sha"], "path": it["path"], "lines": lines, "findings": res or []})
    return out


def run_worker(db: str, pack: dict, worker: str, idle_exit: float = 3.0, max_jobs: int | None = None) -> dict:
    c = connect(db)
    rules = [r for r in pack["rules"] if r.get("lang", "python") == "python"]
    done = rejected = failed = 0
    idle_since = time.time()
    while max_jobs is None or done + rejected + failed < max_jobs:
        job = lease(c, worker)
        if not job:
            if time.time() - idle_since > idle_exit:
                break
            time.sleep(0.1)
            continue
        idle_since = time.time()
        stop = threading.Event()
        hb_conn = connect(db)

        def beat():
            while not stop.wait(HEARTBEAT_S):
                if not heartbeat(hb_conn, job["id"], worker, job["fence"]):
                    return
        t = threading.Thread(target=beat, daemon=True)
        t.start()
        try:
            data = _scan_job(job["payload"], rules)
        except Exception as e:  # noqa: BLE001 - any scan failure is retried, then dead-lettered
            stop.set(); t.join(); hb_conn.close()
            fail(c, job["id"], worker, job["fence"], f"{type(e).__name__}: {e}")
            failed += 1
            continue
        stop.set(); t.join(); hb_conn.close()
        if complete(c, job["id"], worker, job["fence"], data):
            done += 1
        else:
            rejected += 1
    return {"worker": worker, "done": done, "rejected": rejected, "failed": failed}


# ---------------------------------------------------------------- report
def report(c) -> dict:
    files = {}
    for (data,) in c.execute("SELECT data FROM results"):
        for it in json.loads(data):
            files[it["sha"]] = it
    findings = sorted((f["path"], x["rule"], x["line"]) for f in files.values() for x in f["findings"])
    return {"files_scanned": len(files), "lines": sum(f["lines"] for f in files.values()),
            "findings": [{"path": p, "rule": r, "line": l} for p, r, l in findings], **stats(c)}


def python_files(roots: list[str]) -> list[str]:
    from .scale import SKIP
    out = []
    for root in roots:
        for d, dirs, fs in os.walk(root):
            dirs[:] = [x for x in dirs if x not in SKIP and not x.startswith(".")]
            out += [os.path.join(d, f) for f in fs if f.endswith(".py")]
    return sorted(out)


def run_pool(db: str, pack_path: str, processes: int, prefix: str = "w") -> None:
    """Supervise N worker processes on one node: restart any that crash, forward
    SIGTERM for a graceful drain (in-flight jobs finish or their leases expire)."""
    import subprocess
    procs: dict[int, subprocess.Popen] = {}
    stopping = False

    def start(i):
        procs[i] = subprocess.Popen([sys.executable, "-m", "variantry.dist", "worker", "--db", db, "--pack", pack_path,
                                     "--id", f"{prefix}{i}-{os.getpid()}", "--idle-exit", "1e9"])

    def stop(*_):
        nonlocal stopping
        stopping = True
        for p in procs.values():
            if p.poll() is None:
                p.terminate()
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    for i in range(processes):
        start(i)
    while not stopping:
        for i, p in list(procs.items()):
            if p.poll() is not None and not stopping:
                print(json.dumps({"event": "worker_restarted", "slot": i, "exit": p.returncode}), flush=True)
                start(i)
        time.sleep(0.5)
    for p in procs.values():
        try:
            p.wait(timeout=LEASE_S * 2)
        except subprocess.TimeoutExpired:
            p.kill()


def main(argv=None):
    ap = argparse.ArgumentParser(prog="variantry.dist")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("submit", "worker", "report", "stats", "metrics", "pool"):
        p = sub.add_parser(name)
        p.add_argument("--db", required=True)
        if name in ("submit", "worker", "pool"):
            p.add_argument("--pack", required=True)
        if name == "pool":
            p.add_argument("--processes", type=int, default=os.cpu_count() or 2)
        if name == "submit":
            p.add_argument("--roots", nargs="+", required=True)
            p.add_argument("--priority", type=int, default=1)
        if name == "worker":
            p.add_argument("--id", default=f"w{os.getpid()}")
            p.add_argument("--idle-exit", type=float, default=3.0)
        if name == "report":
            p.add_argument("--out")
    a = ap.parse_args(argv)
    c = connect(a.db)
    if a.cmd == "submit":
        pack = json.loads(Path(a.pack).read_text())
        print(json.dumps(submit_files(c, python_files(a.roots), pack["digest"], a.priority)))
    elif a.cmd == "worker":
        signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
        pack = json.loads(Path(a.pack).read_text())
        print(json.dumps(run_worker(a.db, pack, a.id, a.idle_exit)))
    elif a.cmd == "report":
        r = report(c)
        if a.out:
            Path(a.out).write_text(json.dumps(r, indent=1))
        print(json.dumps({k: v for k, v in r.items() if k != "findings"}, indent=1))
    elif a.cmd == "pool":
        run_pool(a.db, a.pack, a.processes)
    elif a.cmd == "metrics":
        sys.stdout.write(metrics(c))
    else:
        print(json.dumps(stats(c), indent=1))


if __name__ == "__main__":
    main()
