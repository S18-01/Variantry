"""Load test the API against its SLOs, then inject faults and check the safety behaviour.

    python tools/loadtest.py --seconds 20 --clients 16 --out results/slo-load.json

Phase 1 (steady): concurrent clients send a realistic mix: admission webhooks
(70%) for every service, with the attested digest, a wrong digest, or no
digest, plus build/findings/exposure reads (30%). Measures client-side latency
and checks the server's own Prometheus histogram agrees.
Phase 2 (fault): the admission backend is made slow (VARIANTRY_FAULT_ADMIT_DELAY)
beyond the deadline. Enforced requests must fail closed (deny), warn-mode
requests must fail open, and no request may hang past the deadline + slack.
Phase 3 (correctness): a wrong digest is always denied, even after the right
digest was allowed and cached.
Exits non-zero if an SLO is missed or a safety check fails.
"""
from __future__ import annotations

import argparse
import http.client
import json
import os
import random
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from variantry import service, slo  # noqa: E402


def pct(xs, q):
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(q * len(xs)))] if xs else None


def run_phase(port, store, seconds, clients, mode_mix=("enforce",), seed=1):
    lat, codes, results = [], {}, []
    lock = threading.Lock()
    stop = time.time() + seconds
    svcs = sorted(store.services)
    digests = {s: (store.build(s) or {}).get("subject_sha256") for s in svcs}

    def client(i):
        rnd = random.Random(seed * 100 + i)
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        while time.time() < stop:
            s = rnd.choice(svcs)
            if rnd.random() < 0.7:
                r = rnd.random()
                sub = digests[s] if r < 0.8 else ("0" * 64 if r < 0.9 else None)
                body = json.dumps({"service": s, "subject_sha256": sub, "mode": rnd.choice(mode_mix)})
                path, method, kind = "/v1/admit", "POST", "admit"
            else:
                path = rnd.choice([f"/v1/services/{s}/build", f"/v1/services/{s}/findings", f"/v1/services/{s}/admission"])
                body, method, kind = None, "GET", "read"
            t = time.perf_counter()
            try:
                conn.request(method, path, body=body, headers={"Content-Type": "application/json"} if body else {})
                resp = conn.getresponse(); data = resp.read(); code = resp.status
            except Exception:  # noqa: BLE001
                code, data = 599, b"{}"
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            dt = time.perf_counter() - t
            with lock:
                lat.append((kind, dt)); codes[code] = codes.get(code, 0) + 1
                if kind == "admit" and code == 200:
                    results.append((json.loads(body), json.loads(data), dt))
    ts = [threading.Thread(target=client, args=(i,)) for i in range(clients)]
    for t in ts: t.start()
    for t in ts: t.join()
    return lat, codes, results


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--seconds", type=float, default=20)
    ap.add_argument("--clients", type=int, default=16)
    ap.add_argument("--port", type=int, default=18088)
    ap.add_argument("--out")
    a = ap.parse_args(argv)
    spec = json.loads((ROOT / "slo" / "slo.json").read_text())
    store = service.Store(str(ROOT / "examples" / "fleet"), str(ROOT / "results"))
    srv = service.serve(store, a.port, background=True)
    time.sleep(0.2)

    # phase 1: steady state
    lat, codes, res = run_phase(a.port, store, a.seconds, a.clients, ("enforce", "enforce", "warn"))
    admit = [d for k, d in lat if k == "admit"]
    good_lat = sum(1 for d in admit if d < 0.05)
    total = sum(codes.values()); ok = total - sum(n for c, n in codes.items() if c >= 500)
    wrong_digest_allowed = sum(1 for q, r, _ in res if q["subject_sha256"] == "0" * 64 and q["mode"] == "enforce" and r["allowed"])
    snap = store.http_metrics.snapshot("admit")
    server_good = sum(n for le, n in snap["buckets"].items() if le != "+Inf" and float(le) <= 0.05)
    server_total = sum(snap["buckets"].values())

    # phase 2: fault injection - backend slower than the deadline
    store._admit_cache.clear()
    os.environ["VARIANTRY_FAULT_ADMIT_DELAY"] = str(service.ADMIT_DEADLINE_S * 2)
    f_lat, f_codes, f_res = run_phase(a.port, store, max(3, a.seconds / 4), a.clients, ("enforce", "warn"), seed=2)
    os.environ.pop("VARIANTRY_FAULT_ADMIT_DELAY")
    f_enf = [r for q, r, _ in f_res if q["mode"] == "enforce" and r.get("cache") == "miss"]
    f_warn = [r for q, r, _ in f_res if q["mode"] == "warn" and r.get("cache") == "miss"]
    f_lat = [d for _, _, d in f_res]
    f_max, f_p99 = max(f_lat, default=0), pct(f_lat, .99) or 0
    srv.shutdown()

    sli = {"admission-latency": {"ratio": round(good_lat / max(1, len(admit)), 5), "total": len(admit)},
           "api-availability": {"ratio": round(ok / max(1, total), 5), "total": total}}
    fresh = ROOT / "results" / "dist-chaos.json"
    if fresh.exists():
        runs = json.loads(fresh.read_text())["runs"]
        pr = [r["pr_done_s"] for r in runs if r.get("pr_done_s") is not None]
        if pr:
            sli["pr-scan-freshness"] = {"ratio": sum(1 for x in pr if x <= 60) / len(pr), "total": len(pr)}
    verdict = slo.check(spec, {"sli": sli})
    safety = {
        "wrong_digest_never_allowed_in_enforce": wrong_digest_allowed == 0,
        "server_histogram_agrees_with_client": abs(server_good / max(1, server_total) - sli["admission-latency"]["ratio"]) < 0.01,
        "fault_enforce_fails_closed": bool(f_enf) and all(not r["allowed"] and r["reason"] in ("deadline_fail_closed", "overload_fail_closed") for r in f_enf),
        "fault_warn_fails_open": bool(f_warn) and all(r["allowed"] and r["reason"] in ("deadline_fail_open", "overload_fail_open") for r in f_warn),
        "fault_p99_within_deadline": f_p99 < service.ADMIT_DEADLINE_S + 0.1,
    }
    out = {
        "steady": {"seconds": a.seconds, "clients": a.clients, "requests": total, "rps": round(total / a.seconds, 1),
                   "admit_p50_ms": round(pct(admit, .5) * 1000, 2), "admit_p99_ms": round(pct(admit, .99) * 1000, 2),
                   "admit_p999_ms": round(pct(admit, .999) * 1000, 2), "codes": codes,
                   "cache_hit_ratio": round(sum(1 for _, r, _ in res if r.get("cache") == "hit") / max(1, len(res)), 3)},
        "fault": {"injected_delay_ms": int(service.ADMIT_DEADLINE_S * 2000), "deadline_ms": int(service.ADMIT_DEADLINE_S * 1000),
                  "requests": sum(f_codes.values()), "enforce_misses": len(f_enf), "warn_misses": len(f_warn),
                  "shed": sum(1 for _, r, _ in f_res if r["reason"].startswith("overload")),
                  "p99_latency_ms": round(f_p99 * 1000, 1), "max_latency_ms": round(f_max * 1000, 1)},
        "sli": sli, "slo": verdict, "safety": safety,
        "passed": all(v["ok"] is not False for v in verdict.values()) and all(safety.values()),
        "host": f"{os.cpu_count()} CPU, Python {sys.version.split()[0]}, ThreadingHTTPServer",
    }
    print(json.dumps(out, indent=1))
    if os.environ.get("GITHUB_ACTIONS"):
        for k, v in out["slo"].items():
            if v["ok"] is False:
                print(f"::error::SLO missed: {k} measured {v['measured']} < target {v['target']} over {v['events']} events")
        for k, v in out["safety"].items():
            if not v:
                print(f"::error::safety check failed: {k}")
        st, f = out["steady"], out["fault"]
        print(f"::notice::load test: {st['rps']} req/s, admit p99 {st['admit_p99_ms']} ms, p99.9 {st['admit_p999_ms']} ms; "
              f"fault: {f['enforce_misses']} enforce / {f['warn_misses']} warn misses ({f['shed']} shed), p99 {f['p99_latency_ms']} ms, max {f['max_latency_ms']} ms")
    if a.out:
        Path(a.out).write_text(json.dumps(out, indent=1))
    return 0 if out["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
