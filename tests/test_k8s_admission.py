import json
import ssl

import pytest

from variantry import service


@pytest.fixture(scope="module")
def store():
    return service.Store("examples/fleet", "results")


def review(kind, image, svc="search-api", mode=None, template=True):
    labels = {"variantry.dev/service": svc} if svc else {}
    ann = {"variantry.dev/mode": mode} if mode else {}
    pod = {"containers": [{"name": "app", "image": image}]}
    obj = ({"kind": kind, "metadata": {"name": "x"}, "spec": {"template": {"metadata": {"labels": labels, "annotations": ann}, "spec": pod}}}
           if template else {"kind": kind, "metadata": {"name": "x", "labels": labels, "annotations": ann}, "spec": pod})
    return {"apiVersion": "admission.k8s.io/v1", "kind": "AdmissionReview",
            "request": {"uid": "u-1", "kind": {"kind": kind}, "object": obj}}


def test_attested_digest_is_admitted_for_deployment_and_pod(store):
    d = store.build("search-api")["subject_sha256"]
    for kind, tpl in (("Deployment", True), ("Pod", False)):
        out = store.k8s_review(review(kind, f"registry.example/search-api@sha256:{d}", template=tpl))
        assert out["response"] == {"uid": "u-1", "allowed": True}, kind


def test_wrong_digest_tag_and_missing_label_are_denied(store):
    deny = lambda r: store.k8s_review(r)["response"]
    assert "digest_mismatch" in deny(review("Deployment", "registry.example/search-api@sha256:" + "0" * 64))["status"]["message"]
    assert "unpinned_image" in deny(review("Deployment", "registry.example/search-api:latest"))["status"]["message"]
    assert "missing label" in deny(review("Deployment", "x@sha256:" + "1" * 64, svc=None))["status"]["message"]
    d = store.build("catalog-api")["subject_sha256"]
    r = deny(review("Deployment", f"r/catalog-api@sha256:{d}", svc="catalog-api"))
    assert r["allowed"] is False and "policy_deny" in r["status"]["message"]


def test_warn_mode_admits_with_warnings(store):
    r = store.k8s_review(review("Deployment", "r/search-api:latest", mode="warn"))["response"]
    assert r["allowed"] is True and any("unpinned_image" in w for w in r["warnings"])


def _self_signed(tmp_path):
    import datetime
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(minutes=1)).not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False)
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(key, hashes.SHA256()))
    k, c = tmp_path / "k.pem", tmp_path / "c.pem"
    k.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    c.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return k, c


def test_webhook_serves_over_tls(store, tmp_path):
    key, crt = _self_signed(tmp_path)
    srv = service.serve(store, 0, background=True, tls_cert=str(crt), tls_key=str(key))
    port = srv.server_address[1]
    try:
        import http.client
        ctx = ssl.create_default_context(cafile=str(crt))
        c = http.client.HTTPSConnection("localhost", port, context=ctx, timeout=5)
        d = store.build("search-api")["subject_sha256"]
        # the kube-apiserver appends ?timeout=...; this once returned 404 (found by the kind e2e test)
        c.request("POST", "/v1/k8s/admit?timeout=2s", json.dumps(review("Pod", f"r/search-api@sha256:{d}", template=False)))
        assert json.loads(c.getresponse().read())["response"]["allowed"] is True
    finally:
        srv.shutdown()
        srv.server_close()
