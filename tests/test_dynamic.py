import pytest

pytest.importorskip("flask")
from variantry import dynamic  # noqa: E402


@pytest.fixture(scope="module")
def orders():
    return {r["route"]: r for r in dynamic.run("examples/dynamic/orders-api/dynamic.json")["results"]}


def test_dynamic_refutes_a_static_false_positive(orders):
    r = orders["/invoices/<int:invoice_id>"]
    assert (r["static"], r["verdict"], r["agreement"]) == ("flagged", "refuted", "false_positive")
    assert r["evidence"]["cross_user"]["status"] == 404


def test_dynamic_catches_what_static_missed(orders):
    r = orders["/receipts/<int:receipt_id>"]
    assert (r["static"], r["verdict"], r["agreement"]) == ("not flagged", "confirmed", "false_negative")
    assert r["evidence"]["cross_user"]["sha256"] == r["evidence"]["owner"]["sha256"]


def test_fleet_idor_is_confirmed_and_scoped_route_is_safe():
    res = {r["route"]: r for r in dynamic.run("examples/dynamic/catalog-api/dynamic.json")["results"]}
    assert res["/orders/<int:order_id>"]["agreement"] == "true_positive"
    assert res["/me/orders/<int:order_id>"]["agreement"] == "true_negative"


def test_harness_only_sends_get_to_its_own_sandboxed_app():
    import inspect
    src = inspect.getsource(dynamic)
    assert 'method="GET"' in src and "127.0.0.1" in src
    assert "POST" not in src.split('"""', 2)[2]          # no state-changing requests in the code
