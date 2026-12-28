"""Service-level objectives: one spec drives the metrics, the alerts, the dashboard and the CI gate.

    python -m variantry.slo render --spec slo/slo.json --out deploy     # Prometheus rules + Grafana dashboard
    python -m variantry.slo check  --spec slo/slo.json --run results/slo-load.json

The spec (slo/slo.json) names each SLO, its SLI as a ratio of good to total
events, and its target. From it we generate:
  * recording rules for the SLI over 5m, 30m, 1h, 6h and 3d windows
  * multi-window, multi-burn-rate alerts (Google SRE workbook): page when the
    budget burns 14.4x too fast over 1h *and* 5m, or 6x over 6h *and* 30m;
    open a ticket at 1x over 3d *and* 6h. The short window makes alerts reset
    quickly once the problem is fixed; the long one stops brief blips paging.
  * a Grafana dashboard: SLI, remaining error budget and burn rate per SLO
and the CI gate checks a load-test run against the same targets.
"""
from __future__ import annotations

import argparse
import bisect
import json
import threading
from pathlib import Path

BUCKETS = (0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5)
WINDOWS = ("5m", "30m", "1h", "6h", "3d")
BURN = [  # (severity, long window, short window, burn rate) - SRE workbook ch.5
    ("page", "1h", "5m", 14.4),
    ("page", "6h", "30m", 6.0),
    ("ticket", "3d", "6h", 1.0),
]


class Metrics:
    """Thread-safe Prometheus histogram + counters for the HTTP API."""

    def __init__(self):
        self.lock = threading.Lock()
        self.h: dict[str, list[int]] = {}
        self.sum: dict[str, float] = {}
        self.codes: dict[tuple[str, int], int] = {}
        self.decisions: dict[tuple[str, str], int] = {}

    def observe(self, route: str, seconds: float, code: int):
        with self.lock:
            b = self.h.setdefault(route, [0] * (len(BUCKETS) + 1))
            b[bisect.bisect_left(BUCKETS, seconds)] += 1
            self.sum[route] = self.sum.get(route, 0.0) + seconds
            self.codes[(route, code)] = self.codes.get((route, code), 0) + 1

    def decision(self, decision: str, reason: str):
        with self.lock:
            self.decisions[(decision, reason)] = self.decisions.get((decision, reason), 0) + 1

    def render(self) -> str:
        out = ["# HELP variantry_http_request_duration_seconds API latency by route.",
               "# TYPE variantry_http_request_duration_seconds histogram"]
        with self.lock:
            for route, b in sorted(self.h.items()):
                acc = 0
                for le, n in zip(BUCKETS, b):
                    acc += n
                    out.append(f'variantry_http_request_duration_seconds_bucket{{route="{route}",le="{le}"}} {acc}')
                acc += b[-1]
                out.append(f'variantry_http_request_duration_seconds_bucket{{route="{route}",le="+Inf"}} {acc}')
                out.append(f'variantry_http_request_duration_seconds_count{{route="{route}"}} {acc}')
                out.append(f'variantry_http_request_duration_seconds_sum{{route="{route}"}} {self.sum[route]:.6f}')
            out += ["# HELP variantry_http_requests_total Requests by route and status code.",
                    "# TYPE variantry_http_requests_total counter"]
            out += [f'variantry_http_requests_total{{route="{r}",code="{c}"}} {n}' for (r, c), n in sorted(self.codes.items())]
            out += ["# HELP variantry_admission_decisions_total Admission decisions by outcome and reason.",
                    "# TYPE variantry_admission_decisions_total counter"]
            out += [f'variantry_admission_decisions_total{{decision="{d}",reason="{r}"}} {n}' for (d, r), n in sorted(self.decisions.items())]
        return "\n".join(out) + "\n"

    def snapshot(self, route: str) -> dict:
        with self.lock:
            b = list(self.h.get(route, []))
            codes = {c: n for (r, c), n in self.codes.items() if r == route}
        return {"buckets": dict(zip([*map(str, BUCKETS), "+Inf"], b)), "codes": codes}


# ------------------------------------------------------------------ spec -> rules
def _sli_expr(slo: dict, w: str) -> str:
    s = slo["sli"]
    if s["kind"] == "latency":
        good = f'sum(rate(variantry_http_request_duration_seconds_bucket{{route="{s["route"]}",le="{s["threshold_s"]}"}}[{w}]))'
        total = f'sum(rate(variantry_http_request_duration_seconds_count{{route="{s["route"]}"}}[{w}]))'
    elif s["kind"] == "availability":
        good = f'sum(rate(variantry_http_requests_total{{code!~"5.."}}[{w}]))'
        total = f"sum(rate(variantry_http_requests_total[{w}]))"
    elif s["kind"] == "freshness":
        good = f'sum(rate(variantry_scan_jobs_completed_within_target_total{{lane="{s["lane"]}"}}[{w}]))'
        total = f'sum(rate(variantry_scan_jobs_completed_total{{lane="{s["lane"]}"}}[{w}]))'
    else:
        raise ValueError(s["kind"])
    return f"1 - ({good} / clamp_min({total}, 1e-9))"   # error ratio


def rules(spec: dict) -> dict:
    groups = []
    for slo in spec["slos"]:
        name = slo["name"].replace("-", "_")
        budget = round(1 - slo["target"], 6)
        rec = [{"record": f"variantry:slo_error_ratio:{name}:{w}", "expr": _sli_expr(slo, w)} for w in WINDOWS]
        alerts = []
        for sev, long_w, short_w, rate in BURN:
            alerts.append({
                "alert": f"VariantrySLOBurn_{name}_{sev}_{long_w}",
                "expr": (f"variantry:slo_error_ratio:{name}:{long_w} > ({rate} * {budget}) and "
                         f"variantry:slo_error_ratio:{name}:{short_w} > ({rate} * {budget})"),
                "labels": {"severity": sev, "slo": slo["name"]},
                "annotations": {"summary": f"{slo['name']}: error budget burning {rate}x too fast ({long_w}/{short_w})",
                                "description": slo["description"], "runbook": f"docs/RUNBOOK.md#{slo['name']}"}})
        groups.append({"name": f"variantry-slo-{slo['name']}", "rules": rec + alerts})
    return {"groups": groups}


def dashboard(spec: dict) -> dict:
    panels, y = [], 0
    for slo in spec["slos"]:
        name = slo["name"].replace("-", "_")
        budget = 1 - slo["target"]
        panels += [
            {"type": "stat", "title": f"{slo['name']}: SLI (30d target {slo['target']*100:g}%)", "gridPos": {"x": 0, "y": y, "w": 8, "h": 6},
             "targets": [{"expr": f"1 - variantry:slo_error_ratio:{name}:3d"}], "fieldConfig": {"defaults": {"unit": "percentunit"}}},
            {"type": "gauge", "title": f"{slo['name']}: error budget left", "gridPos": {"x": 8, "y": y, "w": 8, "h": 6},
             "targets": [{"expr": f"1 - (variantry:slo_error_ratio:{name}:3d / {budget})"}],
             "fieldConfig": {"defaults": {"unit": "percentunit", "min": 0, "max": 1}}},
            {"type": "timeseries", "title": f"{slo['name']}: burn rate (1h / 6h)", "gridPos": {"x": 16, "y": y, "w": 8, "h": 6},
             "targets": [{"expr": f"variantry:slo_error_ratio:{name}:1h / {budget}", "legendFormat": "1h"},
                         {"expr": f"variantry:slo_error_ratio:{name}:6h / {budget}", "legendFormat": "6h"}]}]
        y += 6
    panels.append({"type": "timeseries", "title": "Admission decisions", "gridPos": {"x": 0, "y": y, "w": 24, "h": 7},
                   "targets": [{"expr": "sum by (decision, reason) (rate(variantry_admission_decisions_total[5m]))", "legendFormat": "{{decision}} {{reason}}"}]})
    return {"title": "Variantry SLOs", "uid": "variantry-slo", "schemaVersion": 39, "time": {"from": "now-7d", "to": "now"}, "panels": panels}


def check(spec: dict, run: dict) -> dict:
    """Compare a load-test run with the spec. Returns per-SLO verdicts."""
    out = {}
    for slo in spec["slos"]:
        m = run.get("sli", {}).get(slo["name"])
        if m is None:
            out[slo["name"]] = {"measured": None, "target": slo["target"], "ok": None}
            continue
        out[slo["name"]] = {"measured": m["ratio"], "target": slo["target"], "events": m["total"],
                            "budget_used": round((1 - m["ratio"]) / (1 - slo["target"]), 3) if slo["target"] < 1 else None,
                            "ok": m["ratio"] >= slo["target"]}
    return out


def _yaml(obj, ind=0) -> str:
    """Minimal YAML writer (no dependency) for the rules file."""
    pad = "  " * ind
    if isinstance(obj, dict):
        return "".join(f"{pad}{k}:\n{_yaml(v, ind + 1)}" if isinstance(v, (dict, list)) and v else f"{pad}{k}: {json.dumps(v)}\n"
                       for k, v in obj.items())
    if isinstance(obj, list):
        s = ""
        for it in obj:
            body = _yaml(it, ind + 1)
            s += f"{pad}- {body.lstrip()}" if isinstance(it, (dict, list)) else f"{pad}- {json.dumps(it)}\n"
        return s
    return f"{pad}{json.dumps(obj)}\n"


def main(argv=None):
    ap = argparse.ArgumentParser(prog="variantry.slo")
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("render"); r.add_argument("--spec", required=True); r.add_argument("--out", required=True)
    c = sub.add_parser("check"); c.add_argument("--spec", required=True); c.add_argument("--run", required=True)
    a = ap.parse_args(argv)
    spec = json.loads(Path(a.spec).read_text())
    if a.cmd == "render":
        o = Path(a.out)
        (o / "prometheus").mkdir(parents=True, exist_ok=True); (o / "grafana").mkdir(parents=True, exist_ok=True)
        (o / "prometheus" / "variantry-slo-rules.yaml").write_text("# generated by `python -m variantry.slo render` from slo/slo.json\n" + _yaml(rules(spec)))
        (o / "grafana" / "variantry-slo.json").write_text(json.dumps(dashboard(spec), indent=1))
        print(f"wrote {o}/prometheus/variantry-slo-rules.yaml and {o}/grafana/variantry-slo.json")
    else:
        res = check(spec, json.loads(Path(a.run).read_text()))
        print(json.dumps(res, indent=1))
        raise SystemExit(0 if all(v["ok"] is not False for v in res.values()) else 1)


if __name__ == "__main__":
    main()
