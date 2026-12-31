import json
import time

import pytest

from variantry import dist


import os
import uuid

PG = os.environ.get("VARIANTRY_TEST_PG")  # e.g. postgresql://postgres@127.0.0.1:5432/postgres
BACKENDS = ["sqlite"] + (["postgres"] if PG else [])


def _fresh_pg():
    import psycopg
    name = "vq_" + uuid.uuid4().hex[:12]
    with psycopg.connect(PG, autocommit=True) as admin:
        admin.execute(f"CREATE DATABASE {name}")
    return PG.rsplit("/", 1)[0] + "/" + name


@pytest.fixture(params=BACKENDS)
def q(request, tmp_path, monkeypatch):
    monkeypatch.setattr(dist, "LEASE_S", 0.3)
    monkeypatch.setattr(dist, "BACKOFF_S", 0.01)
    return dist.connect(_fresh_pg() if request.param == "postgres" else str(tmp_path / "q.db"))


def _files(tmp_path, n, body="x = 1\n"):
    out = []
    for i in range(n):
        p = tmp_path / f"f{i}.py"
        p.write_text(body + f"# {i}\n")
        out.append(str(p))
    return out


def test_submit_is_content_addressed_and_idempotent(q, tmp_path):
    fs = _files(tmp_path, 30)
    dup = tmp_path / "copy.py"; dup.write_text((tmp_path / "f0.py").read_text())
    r1 = dist.submit_files(q, fs + [str(dup)], "pack")
    assert r1["unique_contents"] == 30 and r1["jobs_new"] == 2
    assert dist.submit_files(q, fs, "pack")["jobs_new"] == 0


def test_fencing_rejects_a_zombie_after_its_lease_expires(q, tmp_path):
    dist.submit_files(q, _files(tmp_path, 3), "pack")
    a = dist.lease(q, "A")
    time.sleep(0.35)                       # A stalls past its lease
    b = dist.lease(q, "B")                 # the job is re-leased with a new fence
    assert b["id"] == a["id"] and b["fence"] == a["fence"] + 1
    assert dist.complete(q, b["id"], "B", b["fence"], ["new"])
    assert not dist.complete(q, a["id"], "A", a["fence"], ["stale"])   # zombie write rejected
    assert json.loads(q.execute("SELECT data FROM results").fetchone()[0]) == ["new"]
    assert dist.stats(q)["events"]["stale_write_rejected"] == 1


def test_stale_worker_cannot_complete_even_before_the_new_owner(q, tmp_path):
    dist.submit_files(q, _files(tmp_path, 3), "pack")
    a = dist.lease(q, "A"); time.sleep(0.35)
    b = dist.lease(q, "B")
    assert not dist.complete(q, a["id"], "A", a["fence"], ["stale"])
    assert not dist.heartbeat(q, a["id"], "A", a["fence"])
    assert dist.complete(q, b["id"], "B", b["fence"], ["ok"])


def test_heartbeats_keep_a_slow_job_leased(q, tmp_path):
    dist.submit_files(q, _files(tmp_path, 3), "pack")
    a = dist.lease(q, "A")
    for _ in range(4):
        time.sleep(0.15); assert dist.heartbeat(q, a["id"], "A", a["fence"])
    assert dist.lease(q, "B") is None
    assert dist.complete(q, a["id"], "A", a["fence"], [])


def test_priority_lane_jumps_the_backlog(q, tmp_path):
    (tmp_path / "bulk").mkdir(); (tmp_path / "pr").mkdir()
    dist.submit_files(q, _files(tmp_path / "bulk", 100), "pack", priority=1)
    pr = dist.submit_files(q, _files(tmp_path / "pr", 1, "y = 2\n"), "pack", priority=0)
    j = dist.lease(q, "A")
    assert q.execute("SELECT priority FROM jobs WHERE id=?", (j["id"],)).fetchone()[0] == 0 and pr["jobs_new"] == 1


def test_failing_job_backs_off_then_dead_letters(q, tmp_path):
    dist.submit_files(q, _files(tmp_path, 2), "pack")
    for i in range(dist.MAX_ATTEMPTS):
        time.sleep(0.02 * 2 ** i)
        j = dist.lease(q, "A")
        assert j, f"attempt {i}"
        state = dist.fail(q, j["id"], "A", j["fence"], "boom")
    assert state == "dead"
    row = q.execute("SELECT state, failures, last_error FROM jobs").fetchone()
    assert row == ("dead", dist.MAX_ATTEMPTS, "boom")
    assert dist.lease(q, "A") is None


def test_crash_loop_is_parked_not_retried_forever(q, tmp_path, monkeypatch):
    monkeypatch.setattr(dist, "MAX_EXPIRIES", 3)
    dist.submit_files(q, _files(tmp_path, 2), "pack")
    for _ in range(3):
        assert dist.lease(q, "A"); time.sleep(0.32)
    assert dist.lease(q, "A") is None
    assert q.execute("SELECT state FROM jobs").fetchone()[0] == "dead"


def test_worker_end_to_end_matches_reference(tmp_path, monkeypatch):
    monkeypatch.setattr(dist, "LEASE_S", 2.0)
    db = str(tmp_path / "q.db")
    (tmp_path / "a.py").write_text("import yaml\ndef f(s):\n    return yaml.load(s)\n")
    (tmp_path / "b.py").write_text("import yaml\ndef f(s):\n    return yaml.safe_load(s)\n")
    pack = {"digest": "d", "rules": [{"id": "VRY-yaml", "lang": "python", "call": "yaml.load"}]}
    dist.submit_files(dist.connect(db), [str(tmp_path / "a.py"), str(tmp_path / "b.py")], "d")
    r = dist.run_worker(db, pack, "w1", idle_exit=0.2)
    assert r["done"] == 1
    rep = dist.report(dist.connect(db))
    assert [(f["path"].endswith("a.py"), f["rule"]) for f in rep["findings"]] == [(True, "VRY-yaml")]


def test_queue_metrics_feed_the_freshness_slo(q, tmp_path):
    (tmp_path / "pr").mkdir()
    dist.submit_files(q, _files(tmp_path / "pr", 2), "pack", priority=0)
    j = dist.lease(q, "A"); dist.complete(q, j["id"], "A", j["fence"], [])
    text = dist.metrics(q)
    assert 'variantry_scan_jobs_completed_total{lane="pr"} 1' in text
    assert 'variantry_scan_jobs_completed_within_target_total{lane="pr"} 1' in text
    assert "variantry_scan_dead_letters 0" in text
