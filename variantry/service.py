"""Ask any service: what went into it, where its dependencies came from, who
owns its open issues, and whether it may deploy. Answers by construction,
from artifacts Variantry already produced (SBOMs, attestations, triage, origin,
ledger, CODEOWNERS), never from a model's memory.

    python -m variantry.service --fleet examples/fleet --results results --port 8088
    curl localhost:8088/v1/services/checkout-api/build
    curl -XPOST localhost:8088/v1/ask -d '{"question":"who owns the open issues in catalog-api?"}'

Endpoints (the same RPCs are defined for gRPC in proto/variantry.proto):
  GET  /v1/services                               all services, admission state
  GET  /v1/services/{s}                           summary
  GET  /v1/services/{s}/build                     what went in: SBOM, subject digest, pack, attestation
  GET  /v1/services/{s}/dependencies/{pkg}        where it came from: purl, usage, origin checks, vulns
  GET  /v1/services/{s}/findings                  triaged issues with evidence, owners, fixes
  GET  /v1/services/{s}/admission                 the admission decision and why
  GET  /v1/owners/{owner}                         open work for an owner
  POST /v1/ask   {"question": "..."}              natural-language question -> one of the above
  POST /v1/admit {"service", "subject_sha256", "mode"}  the admission hot path (SLO: 99.9% < 50 ms)
  POST /v1/k8s/admit  AdmissionReview v1         Kubernetes validating webhook (TLS), same decision path
  GET  /healthz  /metrics (Prometheus)

/v1/ask routes the question to exactly one endpoint. A model may do the
routing (it picks a tool and arguments from a fixed list, JSON only); its pick
is validated against the list and the known services/packages. The answer text
is rendered from the endpoint's JSON, so it can't say anything the data doesn't.
"""
from __future__ import annotations

import argparse
import json
import re
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import unquote

from . import attest as A
from .slo import Metrics

ADMIT_DEADLINE_S = float(__import__("os").environ.get("VARIANTRY_ADMIT_DEADLINE_S", "0.2"))
ADMIT_CACHE_TTL_S = 30.0
ADMIT_MAX_INFLIGHT = 32   # load shedding: beyond this many slow-path decisions in flight, answer by policy at once


class Store:
    def __init__(self, fleet: str, results: str, pub: str | None = None):
        import concurrent.futures as _cf
        self._admit_cache: dict = {}
        self._admit_pool = _cf.ThreadPoolExecutor(max_workers=8, thread_name_prefix="admit")
        self._admit_inflight = 0
        self._admit_lock = threading.Lock()
        self.fleet, self.results, self.pub = Path(fleet), Path(results), pub
        self.reload()

    def _j(self, name, default=None):
        p = self.results / name
        return json.loads(p.read_text()) if p.exists() else default

    def reload(self):
        self.services = sorted(p.name for p in self.fleet.iterdir() if p.is_dir() and (p / "sbom.cdx.json").exists())
        self.sbom = {s: json.loads((self.fleet / s / "sbom.cdx.json").read_text()) for s in self.services}
        self.ingest = self._j("ingest.json", {"issues": []})
        self.origin = self._j("origin.json", {"services": {}})
        self.ledger = self._j("ledger-report.json", {})
        self.admission = {d["service"]: d for d in self._j("admission.json", {"decisions": []})["decisions"]}
        self.att = {}
        for p in self.results.glob("att-*.json"):
            env = json.loads(p.read_text())
            try:
                st = A.verify(env, self.pub) if (self.pub and "payload" in env) else (
                    json.loads(__import__("base64").b64decode(env["payload"])) if "payload" in env else env)
                self.att[st["subject"][0]["name"]] = {"statement": st, "verified": bool(self.pub and "payload" in env)}
            except Exception as e:
                self.att[p.stem[4:]] = {"error": str(e)}
        self.loaded_at = time.time()

    # ---- queries ----
    def list(self):
        return [{"service": s, "components": len(self.sbom[s]["components"]),
                 "admission": self._adm(s).get("decision"), "open_exploitable": len(self._issues(s, "exploitable"))}
                for s in self.services]

    def _issues(self, s, verdict=None):
        return [i for i in self.ingest["issues"] if i["file"].split("/", 1)[0] == s and (verdict is None or i["verdict"] == verdict)]

    def _adm(self, s):
        d = self.admission.get(s)
        if not d:
            return {"service": s, "decision": "no attestation", "deny": ["no assurance attestation for this service"]}
        return {"service": s, "decision": "allow" if d["allow"] else "deny", "deny": d["deny"], "warn": d.get("warn", []),
                "waived": d.get("waived", []), "summary": d["summary"]}

    # ---- admission webhook (hot path) ----
    def admit_decision(self, service: str, subject: str | None, mode: str = "enforce") -> dict:
        """Decide whether a workload may run. Fast path: a TTL cache keyed by
        (service, digest). Slow path runs under a deadline; if it is missed the
        answer follows the failure policy: enforce -> deny (fail closed),
        warn/audit -> allow with a warning (fail open). The digest must match the
        attested subject, so a cached allow can never cover a different image."""
        import os
        import concurrent.futures as cf
        key = (service, subject or "")          # the cache holds the raw policy result, never a mode-adjusted one

        def apply_mode(raw: dict, cache: str) -> dict:
            res = {"service": service, **raw, "mode": mode, "cache": cache}
            if mode in ("warn", "audit") and not raw["allowed"]:
                res.update(allowed=True, warn=raw["detail"], reason=raw["reason"] + "_warn_only")
            return res

        now = time.time()
        hit = self._admit_cache.get(key)
        if hit and now - hit[0] < ADMIT_CACHE_TTL_S:
            return apply_mode(hit[1], "hit")

        def compute():
            delay = float(os.environ.get("VARIANTRY_FAULT_ADMIT_DELAY", "0") or 0)
            if delay:
                time.sleep(delay)  # fault injection for SLO / deadline tests
            if service not in self.services:
                return {"allowed": False, "reason": "unknown_service", "detail": ["service has no attestation"]}
            attested = (self.build(service) or {}).get("subject_sha256")
            if not subject:
                return {"allowed": False, "reason": "unpinned_image", "detail": ["deploys must reference an image by digest"]}
            if not attested or subject != attested:
                return {"allowed": False, "reason": "digest_mismatch",
                        "detail": [f"image {subject[:12]} is not the attested build {(attested or 'none')[:12]}"]}
            adm = self._adm(service)
            ok = adm.get("decision") == "allow"
            return {"allowed": ok, "reason": "policy_allow" if ok else "policy_deny", "detail": adm.get("deny", [])}
        fail_open = mode in ("warn", "audit")
        with self._admit_lock:
            shed = self._admit_inflight >= ADMIT_MAX_INFLIGHT
            if not shed:
                self._admit_inflight += 1
        if shed:  # the backend is already saturated: don't queue behind it, answer by policy now
            return {"service": service, "allowed": fail_open, "reason": "overload_fail_open" if fail_open else "overload_fail_closed",
                    "detail": [f"more than {ADMIT_MAX_INFLIGHT} decisions in flight"], "mode": mode, "cache": "miss"}

        def done(_):
            with self._admit_lock:
                self._admit_inflight -= 1
        fut = self._admit_pool.submit(compute)
        fut.add_done_callback(done)
        try:
            raw = fut.result(timeout=ADMIT_DEADLINE_S)
        except cf.TimeoutError:
            return {"service": service, "allowed": fail_open, "reason": "deadline_fail_open" if fail_open else "deadline_fail_closed",
                    "detail": [f"decision took longer than {int(ADMIT_DEADLINE_S * 1000)} ms"], "mode": mode, "cache": "miss"}
        self._admit_cache[key] = (now, raw)
        return apply_mode(raw, "miss")

    # ---- Kubernetes validating webhook ----
    POD_SPEC_PATHS = {"Pod": ("spec",), "Deployment": ("spec", "template", "spec"), "StatefulSet": ("spec", "template", "spec"),
                      "DaemonSet": ("spec", "template", "spec"), "ReplicaSet": ("spec", "template", "spec"),
                      "Job": ("spec", "template", "spec"), "CronJob": ("spec", "jobTemplate", "spec", "template", "spec")}

    def k8s_review(self, review: dict) -> dict:
        """AdmissionReview v1 in, AdmissionReview v1 out. Every container image must be
        pinned by digest and equal the attested build of the service named by the
        `variantry.dev/service` label; the policy decision is the same one /v1/admit makes."""
        import os
        import re as _re
        req = review.get("request") or {}
        uid = req.get("uid", "")
        obj = req.get("object") or {}
        kind = (req.get("kind") or {}).get("kind") or obj.get("kind", "")
        meta = obj.get("metadata") or {}
        spec = obj
        for k in self.POD_SPEC_PATHS.get(kind, ()):
            spec = (spec or {}).get(k) or {}
        tmeta = ((obj.get("spec") or {}).get("template") or {}).get("metadata") or {}
        labels = {**(meta.get("labels") or {}), **(tmeta.get("labels") or {})}
        ann = {**(meta.get("annotations") or {}), **(tmeta.get("annotations") or {})}
        mode = ann.get("variantry.dev/mode", "enforce")
        mode = mode if mode in ("enforce", "warn", "audit") else "enforce"
        exempt = [x for x in os.environ.get("VARIANTRY_EXEMPT_IMAGES", "").split(",") if x]
        svc = labels.get("variantry.dev/service")
        containers = [c for key in ("initContainers", "containers", "ephemeralContainers") for c in (spec.get(key) or [])]
        problems, warnings, decisions = [], [], []
        if kind not in self.POD_SPEC_PATHS:
            return self._review(uid, True, "", [f"kind {kind} is not checked"])
        if not svc:
            problems.append("missing label variantry.dev/service")
        for c in containers:
            img = c.get("image", "")
            if any(img.startswith(e) for e in exempt):
                continue
            m = _re.search(r"@sha256:([0-9a-f]{64})$", img)
            if not svc:
                continue
            d = self.admit_decision(svc, m.group(1) if m else None, mode)
            decisions.append(d)
            if not d["allowed"]:
                problems.append(f"{c.get('name')}: {d['reason']}: {'; '.join(d['detail'][:2])}")
            elif d.get("warn"):
                warnings.append(f"{c.get('name')}: {d['reason']}: {'; '.join(d['warn'][:2])}")
        if problems and mode in ("warn", "audit"):
            return self._review(uid, True, "", warnings + problems, decisions)
        return self._review(uid, not problems, "; ".join(problems), warnings, decisions)

    @staticmethod
    def _review(uid, allowed, message, warnings, decisions=()):
        resp = {"uid": uid, "allowed": allowed}
        if not allowed:
            resp["status"] = {"code": 403, "reason": "Forbidden", "message": "variantry: " + message}
        if warnings:
            resp["warnings"] = ["variantry: " + w for w in warnings][:20]
        return {"apiVersion": "admission.k8s.io/v1", "kind": "AdmissionReview", "response": resp}

    def summary(self, s):
        return {"service": s, "build": self.build(s), "admission": self._adm(s),
                "issues": {v: len(self._issues(s, v)) for v in ("exploitable", "needs_review", "not_exploitable")},
                "origin_risks": [o for o in self.origin["services"].get(s, []) if o["severity"] in ("high", "medium")]}

    def build(self, s):
        b = self.sbom[s]
        att = self.att.get(s, {})
        st = att.get("statement")
        return {"service": s, "subject_sha256": st["subject"][0]["digest"]["sha256"] if st else None,
                "sbom": {"format": f"CycloneDX {b['specVersion']}", "components": [
                    {"purl": c["purl"], "usage": c["properties"][0]["value"]} for c in b["components"]],
                    "source_sha256": b["metadata"]["component"]["hashes"][0]["content"]},
                "provenance": self._j(f"provv-{s}.json"),
                "scanned_with": st["predicate"]["pack"] if st else None,
                "attestation": {"present": bool(st), "signature_verified": att.get("verified", False),
                                "predicate_type": st["predicateType"] if st else None,
                                "timestamp": st["predicate"]["timestamp"] if st else None}}

    def dependency(self, s, pkg):
        comp = next((c for c in self.sbom[s]["components"] if c["name"].lower() == pkg.lower() or c["purl"].lower().endswith("/" + pkg.lower())), None)
        if not comp:
            return None
        vulns = [i for i in self._issues(s) if i["kind"] == "dep" and i["evidence"].get("package") == comp["name"]]
        return {"service": s, "purl": comp["purl"], "version": comp["version"], "usage": comp["properties"][0]["value"],
                "origin": [o for o in self.origin["services"].get(s, []) if o.get("package") in (comp["name"], None) or
                           comp["name"] in (o.get("packages") or [])],
                "vulnerabilities": [{"ids": [r.split(":", 1)[1] for r in v["reported_by"]], "verdict": v["verdict"], "why": v["why"]} for v in vulns]}

    def findings(self, s):
        return [{k: i[k] for k in ("file", "line", "cwes", "tools", "verdict", "why", "owners", "fix")} for i in self._issues(s)]

    def owner(self, o):
        o = o if o.startswith("@") else "@" + o
        mine = [i for i in self.ingest["issues"] if o in i["owners"] and i["verdict"] != "not_exploitable"]
        return {"owner": o, "open": [{k: i[k] for k in ("file", "line", "cwes", "verdict", "why")} | {"has_fix": bool(i["fix"])} for i in mine],
                "ledger": {k: self.ledger.get(k) for k in ("time_to_fix_days_median", "fixed_total")}}

    def metrics(self):
        lines = ["# TYPE variantry_open_issues gauge"]
        for s in self.services:
            for v in ("exploitable", "needs_review", "not_exploitable"):
                lines.append(f'variantry_open_issues{{service="{s}",verdict="{v}"}} {len(self._issues(s, v))}')
        lines += ["# TYPE variantry_admission_allowed gauge"] + [
            f'variantry_admission_allowed{{service="{s}"}} {1 if self._adm(s).get("decision") == "allow" else 0}' for s in self.services]
        return "\n".join(lines) + "\n"

    def exposure(self, package: str, below: str | None = None, ecosystem: str = "PyPI", advisory_dir: str | None = None):
        from . import exposure as X
        ix = X.Index(str(self.fleet), str(self.results))
        advs = [X.synthetic(package, below, ecosystem)]
        if advisory_dir:
            advs = list(X.advisories_for(advisory_dir, {(X.ECO[ecosystem], X.norm(X.ECO[ecosystem], package))})) or advs
        return X.query(ix, advs)

    # ---- ask ----
    TOOLS = {"build": "what went into a service's build", "dependency": "where one dependency came from and its risk",
             "findings": "a service's triaged security issues", "admission": "whether a service may deploy and why",
             "owner": "open work for an owner/team", "list": "all services",
             "exposure": "which services ship a package (optionally below a version), in the build or not, reachable, owners"}

    def route(self, q: str, client=None) -> dict:
        ql = q.lower()
        svc = next((s for s in self.services if s in ql or s.replace("-", " ") in ql), None)
        own = re.search(r"@[\w-]+|team[- ][\w-]+", ql)
        pkgs = {c["name"].lower() for s in self.services for c in self.sbom[s]["components"]}
        pkg = next((p for p in sorted(pkgs, key=len, reverse=True) if re.search(rf"\b{re.escape(p)}\b", ql)), None)
        pick = None
        if client is not None:
            try:
                text, _ = client.complete([
                    {"role": "system", "content": "Route the question to one tool. Tools: " + json.dumps(self.TOOLS) +
                     f". Services: {self.services}. Reply JSON only: {{\"tool\": ..., \"service\": ..., \"package\": ..., \"owner\": ...}}"},
                    {"role": "user", "content": q}], 120, 30)
                pick = json.loads(text)
                if pick.get("tool") not in self.TOOLS or (pick.get("service") and pick["service"] not in self.services):
                    pick = None  # invalid pick: fall back to the deterministic router
            except Exception:
                pick = None
        ver = re.search(r"(?:<|below|before|older than|under)\s*v?(\d+(?:\.\d+)*)", ql)
        if pick is None and pkg and not svc and re.search(r"which|what|every|all|fleet|services|who ships|exposed|uses", ql):
            pick = {"tool": "exposure", "package": pkg, "below": ver.group(1) if ver else None}
        if pick is None:
            if own and not svc:
                pick = {"tool": "owner", "owner": own.group(0).replace(" ", "-")}
            elif pkg and svc and re.search(r"come from|origin|where|depend|version|trust|provenance|typo|index", ql):
                pick = {"tool": "dependency", "service": svc, "package": pkg}
            elif svc and re.search(r"deploy|admi|allow|block|ship|release", ql):
                pick = {"tool": "admission", "service": svc}
            elif svc and re.search(r"went into|build|sbom|made of|contain|component|digest", ql):
                pick = {"tool": "build", "service": svc}
            elif svc and re.search(r"own|who|fix|issue|finding|vuln|risk|open", ql):
                pick = {"tool": "findings", "service": svc}
            elif svc:
                pick = {"tool": "findings", "service": svc}
            else:
                pick = {"tool": "list"}
        return pick

    def answer(self, q: str, client=None) -> dict:
        pick = self.route(q, client)
        t = pick["tool"]
        if t == "list":
            data = self.list()
            text = "; ".join(f"{d['service']}: {d['admission']}, {d['open_exploitable']} exploitable" for d in data)
        elif t == "build":
            data = self.build(pick["service"])
            pv = data.get("provenance")
            if pv:
                text = (f"{pick['service']}: build provenance {'verified' if pv['verified'] else 'NOT verified'} (builder {pv.get('builder')}). "
                        f"The build used {len(pv['used'])} package(s): {', '.join(pv['used']) or 'none beyond the standard library'}. "
                        + (f"Declared but not in the build: {', '.join(n['name'] + ' ' + n['version'] + ' (' + n['why'] + ')' for n in pv['not_in_build'])}. " if pv["not_in_build"] else "")
                        + (f"Problems: {'; '.join(pv['deny'])}. " if pv["deny"] else ""))
            else:
                used = [c for c in data["sbom"]["components"] if c["usage"] == "imported"]
                text = (f"{pick['service']} was built from source {data['sbom']['source_sha256'][:12]}… with {len(data['sbom']['components'])} "
                        f"declared dependencies ({len(used)} imported: {', '.join(c['purl'] for c in used) or 'none'}). ")
            text += ((f"Scanned with pack {data['scanned_with']['digest'][:19]}… ({data['scanned_with']['verification']}); "
                       f"attestation signed: {data['attestation']['signature_verified']}." if data["scanned_with"] else "No attestation."))
        elif t == "dependency":
            data = self.dependency(pick["service"], pick["package"])
            if not data:
                text = f"{pick['package']} is not in {pick['service']}'s SBOM."
            else:
                risks = [o["why"] for o in data["origin"] if o["severity"] in ("high", "medium")]
                text = (f"{data['purl']} ({data['usage']}). " + (f"Origin risks: {' | '.join(risks)}. " if risks else "No high/medium origin risks. ")
                        + (f"Vulnerabilities: " + "; ".join(f"{','.join(v['ids'])} → {v['verdict']} ({v['why']})" for v in data["vulnerabilities"])
                           if data["vulnerabilities"] else "No known vulnerabilities in the triage queue."))
        elif t == "admission":
            data = self._adm(pick["service"])
            text = f"{pick['service']}: {data['decision']}." + (f" Because: {'; '.join(data['deny'])}." if data.get("deny") else "")
        elif t == "exposure":
            data = self.exposure(pick["package"], pick.get("below"))
            act = [r for r in data["rows"] if r["verdict"] in ("exposed", "exposed-unproven")]
            text = (f"{len({r['service'] for r in data['rows']})} service(s) declare or build {pick['package']}"
                    + (f" below {pick['below']}" if pick.get("below") else "") + ". "
                    + ("; ".join(f"{r['service']} {r['built'] or r['declared']}: {r['verdict']} ({r['build_evidence']}), "
                                 f"{' '.join(r['owners'])}, {r['deploy']}" for r in data["rows"] if r["verdict"] != "not-affected")
                       or "None affected.")
                    + (f" Act on {len(act)}." if act else ""))
        elif t == "owner":
            data = self.owner(pick["owner"])
            text = f"{data['owner']} has {len(data['open'])} open issue(s): " + "; ".join(f"{i['file']}:{i['line']} ({i['verdict']})" for i in data["open"])
        else:
            data = self.findings(pick["service"])
            ex = [i for i in data if i["verdict"] == "exploitable"]
            text = (f"{pick['service']} has {len(ex)} exploitable issue(s)"
                    + (": " + "; ".join(f"{i['file']}:{i['line']} {'/'.join('CWE-' + c for c in i['cwes'])} → {' '.join(i['owners'])}"
                                       + (" (verified fix available)" if i["fix"] else "") for i in ex) if ex else "")
                    + f", {sum(i['verdict'] == 'needs_review' for i in data)} need review, "
                      f"{sum(i['verdict'] == 'not_exploitable' for i in data)} closed with evidence.")
        return {"question": q, "routed_to": pick, "answer": text, "evidence": data}


def make_handler(store: Store, client=None, authz=None):
    routes = [
        (r"^/v1/services/?$", lambda m: store.list()),
        (r"^/v1/services/([\w.-]+)/?$", lambda m: store.summary(m[1]) if m[1] in store.services else None),
        (r"^/v1/services/([\w.-]+)/build$", lambda m: store.build(m[1]) if m[1] in store.services else None),
        (r"^/v1/services/([\w.-]+)/dependencies/(.+)$", lambda m: store.dependency(m[1], unquote(m[2])) if m[1] in store.services else None),
        (r"^/v1/services/([\w.-]+)/findings$", lambda m: store.findings(m[1]) if m[1] in store.services else None),
        (r"^/v1/services/([\w.-]+)/admission$", lambda m: store._adm(m[1]) if m[1] in store.services else None),
        (r"^/v1/owners/([@\w.-]+)$", lambda m: store.owner(m[1])),
        (r"^/v1/exposure/([\w.@/-]+)$", lambda m: store.exposure(unquote(m[1]).split("@<")[0], (unquote(m[1]).split("@<") + [None])[1])),
    ]

    metrics = Metrics()
    store.http_metrics = metrics
    names = ["list", "summary", "build", "dependency", "findings", "admission", "owner", "exposure"]

    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def setup(self):
            super().setup()
            import socket
            # one response = headers + body in two writes; without this, Nagle + delayed ACK
            # adds ~40 ms to every keep-alive request (found by tools/loadtest.py)
            self.connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)

        def handle_one_request(self):
            self._t0 = time.perf_counter()
            self._route = "other"
            super().handle_one_request()

        def _send(self, code, body, ctype="application/json"):
            metrics.observe(getattr(self, "_route", "other"), time.perf_counter() - getattr(self, "_t0", time.perf_counter()), code)
            data = body if isinstance(body, bytes) else (json.dumps(body, indent=2).encode() if ctype == "application/json" else body.encode())
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _authorized(self, method):
            if authz is None:
                return True
            from .auth import AuthError
            try:
                peer = self.connection.getpeercert() if hasattr(self.connection, "getpeercert") else None
                authz.check(method, self.path, self.headers, peer)
                return True
            except AuthError as e:
                n = int(self.headers.get("Content-Length", "0") or 0) if method == "POST" else 0
                if 0 < n <= 1_000_000:
                    self.rfile.read(n)  # keep the connection usable
                self._route = "auth"
                self._send(e.status, {"error": "unauthorized" if e.status == 401 else "forbidden", "reason": e.reason})
                return False

        def do_GET(self):
            if not self._authorized("GET"):
                return
            if self.path == "/healthz":
                self._route = "healthz"
                return self._send(200, {"ok": True, "services": len(store.services)})
            if self.path == "/metrics":
                self._route = "metrics"
                return self._send(200, store.metrics() + metrics.render() + (authz.metrics() if authz else ""), "text/plain; version=0.0.4")
            for (rx, fn), name in zip(routes, names):
                m = re.match(rx, self.path.split("?")[0])
                if m:
                    self._route = name
                    res = fn(m)
                    return self._send(200, res) if res is not None else self._send(404, {"error": "not found"})
            self._send(404, {"error": "no such endpoint"})

        def do_POST(self):
            if not self._authorized("POST"):
                return
            n = int(self.headers.get("Content-Length", "0") or 0)
            path = self.path.split("?", 1)[0]   # the kube-apiserver calls /v1/k8s/admit?timeout=2s
            if path == "/v1/admit":
                self._route = "admit"
                if n > 2048:
                    return self._send(413, {"error": "request too large"})
                try:
                    req = json.loads(self.rfile.read(n) or b"{}")
                except json.JSONDecodeError:
                    return self._send(400, {"error": "JSON body required"})
                svc, mode = str(req.get("service", "")), str(req.get("mode", "enforce"))
                if mode not in ("enforce", "warn", "audit"):
                    return self._send(400, {"error": "mode must be enforce, warn or audit"})
                res = store.admit_decision(svc, req.get("subject_sha256"), mode)
                metrics.decision("allow" if res["allowed"] else "deny", res["reason"])
                return self._send(200, res)
            if path == "/v1/k8s/admit":
                self._route = "admit"
                if n > 1_000_000:
                    return self._send(413, {"error": "request too large"})
                try:
                    review = json.loads(self.rfile.read(n) or b"{}")
                except json.JSONDecodeError:
                    return self._send(400, {"error": "AdmissionReview JSON required"})
                out = store.k8s_review(review)
                metrics.decision("allow" if out["response"]["allowed"] else "deny", "k8s")
                return self._send(200, out)
            if path != "/v1/ask":
                return self._send(404, {"error": "no such endpoint"})
            self._route = "ask"
            if n > 4096:
                return self._send(413, {"error": "question too long"})
            try:
                q = json.loads(self.rfile.read(n) or b"{}").get("question", "")
            except json.JSONDecodeError:
                return self._send(400, {"error": "JSON body with a question"})
            if not isinstance(q, str) or not q.strip():
                return self._send(400, {"error": "question required"})
            self._send(200, store.answer(q[:500], client))

        def log_message(self, *a):
            pass
    return H


LOOPBACK = ("127.0.0.1", "::1", "localhost")


def serve(store: Store, port: int, client=None, background=False, host: str = "127.0.0.1",
          tls_cert: str | None = None, tls_key: str | None = None, authz=None, insecure_no_auth: bool = False):
    if authz is None and host not in LOOPBACK and not insecure_no_auth:
        raise SystemExit("refusing to serve findings on a non-loopback address without --auth "
                         "(pass --insecure-no-auth only behind an authenticating proxy)")
    if authz is not None and authz.client_ca and not tls_cert:
        raise SystemExit("mTLS needs --tls-cert/--tls-key")
    srv = ThreadingHTTPServer((host, port), make_handler(store, client, authz=authz))
    srv.daemon_threads = True
    if tls_cert:
        import ssl
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(tls_cert, tls_key)
        if authz is not None and authz.client_ca:
            ctx.load_verify_locations(authz.client_ca)
            ctx.verify_mode = ssl.CERT_OPTIONAL  # a cert, if sent, must chain to the client CA; bearer tokens also work
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    if background:
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        return srv
    print(f"variantry service on {'https' if tls_cert else 'http'}://{host}:{port}", flush=True)
    srv.serve_forever()


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--fleet", default="examples/fleet")
    ap.add_argument("--results", default="results")
    ap.add_argument("--pub", help="public key to verify attestations")
    ap.add_argument("--port", type=int, default=8088)
    ap.add_argument("--host", default="127.0.0.1", help="bind address (0.0.0.0 inside a container)")
    ap.add_argument("--tls-cert"); ap.add_argument("--tls-key")
    ap.add_argument("--auth", help="auth policy JSON (mTLS client CA, OIDC issuer/JWKS, roles)")
    ap.add_argument("--insecure-no-auth", action="store_true", help="serve without auth on a non-loopback address")
    ap.add_argument("--model", action="store_true")
    ap.add_argument("--ask", help="answer one question and exit")
    a = ap.parse_args(argv)
    client = None
    if a.model:
        from .llm import OpenAICompatClient
        client = OpenAICompatClient.from_env()
    st = Store(a.fleet, a.results, a.pub)
    if a.ask:
        r = st.answer(a.ask, client)
        print(json.dumps({"routed_to": r["routed_to"], "answer": r["answer"]}, indent=2))
        return 0
    authz = None
    if a.auth:
        import os
        from .auth import Authorizer
        authz = Authorizer(json.load(open(a.auth)), os.path.dirname(os.path.abspath(a.auth)))
    serve(st, a.port, client, host=a.host, tls_cert=a.tls_cert, tls_key=a.tls_key, authz=authz,
          insecure_no_auth=a.insecure_no_auth)


if __name__ == "__main__":
    raise SystemExit(main())
