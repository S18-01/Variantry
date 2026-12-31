"""Chaos test for the distributed scanner.

    python tools/chaos_scan.py --roots /usr/lib/python3.12 --limit 1500 --workers 4 --out results/dist-chaos.json

1. Scans the corpus in one process: the reference answer.
2. Submits the same corpus to the queue and starts N worker processes.
3. While they run: SIGKILLs a random worker every few hundred ms and starts a
   replacement; freezes one worker with SIGSTOP until its lease runs out, then
   wakes it (a "zombie" holding a stale fence); injects a high-priority PR job
   behind the backlog.
4. Checks: the distributed findings equal the reference exactly, every job has
   exactly one committed result, nothing is lost, the zombie's write was
   rejected, and the PR job jumped the backlog.
"""
from __future__ import annotations

import argparse
import json
import os
import random
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from variantry import dist, scale  # noqa: E402


def reference(files, rules):
    scale._init(rules)
    out = []
    seen = set()
    for f in files:
        import hashlib
        h = hashlib.sha256(Path(f).read_bytes()).hexdigest()
        if h in seen:
            continue
        seen.add(h)
        _, res, _ = scale._scan_py(f)
        out += [(f, x["rule"], x["line"]) for x in (res or [])]
    return sorted(out)


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--roots", nargs="+", required=True)
    ap.add_argument("--limit", type=int, default=1500)
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--pack", default=str(ROOT / "results" / "pack.json"))
    ap.add_argument("--kill-every", type=float, default=0.6)
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--out")
    ap.add_argument("--pg", help="run against Postgres: a server URL; a fresh database is created for the run")
    a = ap.parse_args(argv)
    rnd = random.Random(a.seed)
    pack = json.loads(Path(a.pack).read_text())
    rules = [r for r in pack["rules"] if r.get("lang", "python") == "python"]
    files = dist.python_files(a.roots)[: a.limit]
    pr_dir = Path(tempfile.mkdtemp(prefix="variantry-pr-"))
    pr_file = pr_dir / "pr_change.py"
    pr_file.write_text("import yaml\n\ndef load(s):\n    return yaml.load(s)\n")

    t0 = time.time()
    ref = reference(files + [str(pr_file)], rules)
    ref_s = time.time() - t0

    if a.pg:
        import uuid
        import psycopg
        name = "chaos_" + uuid.uuid4().hex[:10]
        with psycopg.connect(a.pg, autocommit=True) as admin:
            admin.execute(f"CREATE DATABASE {name}")
        db = a.pg.rsplit("/", 1)[0] + "/" + name
    else:
        db = str(Path(tempfile.mkdtemp(prefix="variantry-q-")) / "q.db")
    c = dist.connect(db)
    sub = dist.submit_files(c, files, pack["digest"], priority=1)
    resub = dist.submit_files(c, files, pack["digest"], priority=1)  # idempotent re-submit

    env = {**os.environ, "VARIANTRY_LEASE_S": os.environ.get("VARIANTRY_LEASE_S", "1.5"),
           "VARIANTRY_SCAN_DELAY": os.environ.get("VARIANTRY_SCAN_DELAY", "0.004"), "PYTHONPATH": str(ROOT)}
    lease_s = float(env["VARIANTRY_LEASE_S"])
    seq = [0]

    def spawn():
        seq[0] += 1
        p = subprocess.Popen([sys.executable, "-m", "variantry.dist", "worker", "--db", db, "--pack", a.pack,
                              "--id", f"w{seq[0]}", "--idle-exit", str(lease_s * 3)], env=env,
                             stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        p.wid = f"w{seq[0]}"
        return p
    procs = [spawn() for _ in range(a.workers)]
    kills = 0
    zombie = None
    zombie_woken = False
    pr_submitted = None
    t1 = time.time()
    last_kill = time.time()
    while True:
        st = dist.stats(c)
        open_jobs = st["jobs"].get("queued", 0) + st["jobs"].get("leased", 0)
        alive = [p for p in procs if p.poll() is None and p is not zombie]
        if pr_submitted is None and time.time() - t1 > 1.0:
            pr_submitted = time.time()
            dist.submit_files(c, [str(pr_file)], pack["digest"], priority=0)
        if zombie is None and time.time() - t1 > 1.5 and alive:
            # freeze a worker that holds a lease right now: that is the case fencing exists for
            owners = {o for (o,) in c.execute("SELECT owner FROM jobs WHERE state='leased'").fetchall()}
            holders = [p for p in alive if getattr(p, "wid", None) in owners]
            if holders:
                zombie = rnd.choice(holders)
                zombie.send_signal(signal.SIGSTOP)
                zombie_t = time.time()
        if zombie is not None and not zombie_woken and time.time() - zombie_t > lease_s * 2.5:
            zombie.send_signal(signal.SIGCONT)
            zombie_woken = True
        if open_jobs and time.time() - last_kill > a.kill_every and len(alive) > 1:
            victim = rnd.choice(alive)
            victim.kill()
            victim.wait()
            kills += 1
            procs.append(spawn())
            last_kill = time.time()
        if open_jobs == 0 and zombie_woken and all(p.poll() is not None for p in procs if p is not zombie):
            break
        if open_jobs == 0 and zombie_woken and time.time() - t1 > 120:
            break
        if not [p for p in procs if p.poll() is None]:
            procs.append(spawn())
        time.sleep(0.05)
    if zombie and zombie.poll() is None:
        try:
            zombie.wait(timeout=lease_s * 6)
        except subprocess.TimeoutExpired:
            zombie.kill()
    dist_s = time.time() - t1
    rep = dist.report(c)
    got = sorted((f["path"], f["rule"], f["line"]) for f in rep["findings"])
    jobs_total = c.execute("SELECT COUNT(*) FROM jobs").fetchone()[0]
    results_total = c.execute("SELECT COUNT(*) FROM results").fetchone()[0]
    pr_lease = c.execute("SELECT MIN(e.t) FROM events e JOIN jobs j ON j.id=e.job_id WHERE j.priority=0 AND e.kind='lease'").fetchone()[0]
    pr_done = c.execute("SELECT MAX(finished) FROM jobs WHERE priority=0").fetchone()[0]
    backlog_after_pr = c.execute("SELECT COUNT(*) FROM jobs WHERE priority=1 AND (finished IS NULL OR finished>?)", (pr_lease or 0,)).fetchone()[0]
    ev = rep["events"]
    checks = {
        "findings_identical_to_single_process": got == ref,
        "every_job_committed_exactly_once": results_total == jobs_total and rep["jobs"].get("done", 0) == jobs_total,
        "no_dead_letters": rep["jobs"].get("dead", 0) == 0,
        "zombie_stale_write_rejected": ev.get("stale_write_rejected", 0) >= 1,
        "expired_leases_recovered": ev.get("lease_expired", 0) >= 1,
        "resubmit_was_idempotent": resub["jobs_new"] == 0,
        "pr_job_jumped_backlog": pr_lease is not None and backlog_after_pr > 0 and pr_lease - pr_submitted < lease_s * 2,
    }
    out = {
        "backend": "postgres" if a.pg else "sqlite", "corpus_files": len(files), "unique_contents": sub["unique_contents"], "jobs": jobs_total,
        "findings": len(got), "workers": a.workers, "workers_killed": kills, "replacements_started": len(procs) - a.workers,
        "zombie_paused_s": round(lease_s * 2.5, 2), "lease_s": lease_s,
        "events": ev, "pr_wait_s": round(pr_lease - pr_submitted, 3) if pr_lease else None,
        "pr_done_s": round(pr_done - pr_submitted, 3) if pr_done else None,
        "backlog_jobs_still_open_when_pr_leased": backlog_after_pr,
        "reference_s": round(ref_s, 2), "distributed_s": round(dist_s, 2),
        "checks": checks, "passed": all(checks.values()),
    }
    print(json.dumps(out, indent=1))
    if a.out:
        Path(a.out).write_text(json.dumps(out, indent=1))
    return 0 if out["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
