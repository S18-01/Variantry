import json
import os

import pytest

from variantry import service, slo

SPEC = json.loads(open(os.path.join(os.path.dirname(__file__), "..", "slo", "slo.json")).read())


@pytest.fixture(scope="module")
def store():
    return service.Store("examples/fleet", "results")


def _digest(store, s):
    return store.build(s)["subject_sha256"]


def test_warn_mode_allow_is_never_served_to_enforce_from_cache(store):
    # regression: the cache once stored mode-adjusted results, so a warn-mode
    # "allow with warning" for a wrong digest was replayed to enforce mode
    store._admit_cache.clear()
    bad = "0" * 64
    assert store.admit_decision("search-api", bad, "warn")["allowed"] is True
    r = store.admit_decision("search-api", bad, "enforce")
    assert r["allowed"] is False and r["reason"] == "digest_mismatch" and r["cache"] == "hit"


def test_enforce_requires_a_pinned_attested_digest(store):
    store._admit_cache.clear()
    assert store.admit_decision("search-api", None, "enforce")["reason"] == "unpinned_image"
    assert store.admit_decision("search-api", _digest(store, "search-api"), "enforce")["allowed"] is True
    assert store.admit_decision("catalog-api", _digest(store, "catalog-api"), "enforce")["reason"] == "policy_deny"
    assert store.admit_decision("nope", "a" * 64, "enforce")["reason"] == "unknown_service"


def test_deadline_fails_closed_in_enforce_and_open_in_warn(store, monkeypatch):
    store._admit_cache.clear()
    monkeypatch.setattr(service, "ADMIT_DEADLINE_S", 0.05)
    monkeypatch.setenv("VARIANTRY_FAULT_ADMIT_DELAY", "0.2")
    d = _digest(store, "search-api")
    e = store.admit_decision("search-api", d, "enforce")
    w = store.admit_decision("search-api", d, "warn")
    assert (e["allowed"], e["reason"]) == (False, "deadline_fail_closed")
    assert (w["allowed"], w["reason"]) == (True, "deadline_fail_open")
    assert store._admit_cache == {}          # a timeout is never cached


def test_metrics_expose_the_histogram_the_alerts_query():
    m = slo.Metrics()
    m.observe("admit", 0.003, 200); m.observe("admit", 0.2, 200); m.observe("admit", 0.01, 503)
    text = m.render()
    assert 'variantry_http_request_duration_seconds_bucket{route="admit",le="0.05"} 2' in text
    assert 'variantry_http_request_duration_seconds_count{route="admit"} 3' in text
    assert 'variantry_http_requests_total{route="admit",code="503"} 1' in text
    rules = slo.rules(SPEC)
    exprs = " ".join(r.get("expr", "") for g in rules["groups"] for r in g["rules"])
    assert 'route="admit",le="0.05"' in exprs and "variantry_http_requests_total" in exprs


def test_every_slo_gets_multiwindow_burn_alerts():
    rules = slo.rules(SPEC)
    for g in rules["groups"]:
        alerts = [r for r in g["rules"] if "alert" in r]
        assert [a["labels"]["severity"] for a in alerts] == ["page", "page", "ticket"]
        assert all(" and " in a["expr"] for a in alerts)     # long AND short window
        assert len([r for r in g["rules"] if "record" in r]) == len(slo.WINDOWS)


def test_check_flags_a_missed_slo():
    v = slo.check(SPEC, {"sli": {"admission-latency": {"ratio": 0.998, "total": 1000}}})
    assert v["admission-latency"]["ok"] is False and v["admission-latency"]["budget_used"] == 2.0


def test_http_endpoint_records_latency_and_decisions(store):
    import http.client
    srv = service.serve(store, 18199, background=True)
    try:
        c = http.client.HTTPConnection("127.0.0.1", 18199, timeout=5)
        c.request("POST", "/v1/admit", json.dumps({"service": "search-api", "subject_sha256": _digest(store, "search-api")}))
        assert json.loads(c.getresponse().read())["allowed"] is True
        c.request("GET", "/metrics"); text = c.getresponse().read().decode()
        assert 'variantry_admission_decisions_total{decision="allow",reason="policy_allow"}' in text
        assert 'route="admit"' in text
    finally:
        srv.shutdown()


def test_overload_sheds_by_failure_policy_instead_of_queueing(store, monkeypatch):
    store._admit_cache.clear()
    monkeypatch.setattr(service, "ADMIT_MAX_INFLIGHT", 0)
    d = _digest(store, "search-api")
    assert store.admit_decision("search-api", d, "enforce")["reason"] == "overload_fail_closed"
    assert store.admit_decision("search-api", d, "warn")["reason"] == "overload_fail_open"
