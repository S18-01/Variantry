import base64
import datetime
import http.client
import json
import os
import ssl
import sys
import tempfile

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "tools"))
os.chdir(ROOT)

cryptography = pytest.importorskip("cryptography")
from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
from cryptography.x509.oid import NameOID  # noqa: E402

import auth_testkit as kit  # noqa: E402
from variantry import service  # noqa: E402
from variantry.auth import AuthError, Authorizer  # noqa: E402

STORE = None


def store():
    global STORE
    if STORE is None:
        STORE = service.Store("examples/fleet", "results")
    return STORE


@pytest.fixture(scope="module")
def idp():
    d = tempfile.mkdtemp()
    kit.init(d)
    return d


def _serve(authz, **kw):
    srv = service.serve(store(), 0, background=True, authz=authz, **kw)
    return srv, srv.server_address[1]


def _get(port, path, token=None, ctx=None):
    c = http.client.HTTPSConnection("127.0.0.1", port, context=ctx, timeout=5) if ctx else http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    c.request("GET", path, headers={"Authorization": f"Bearer {token}"} if token else {})
    r = c.getresponse()
    body = r.read()
    c.close()
    return r.status, body


def test_oidc_roles_and_team_scoping(idp):
    az = Authorizer(json.load(open(f"{idp}/policy.json")), idp)
    srv, port = _serve(az)
    try:
        pay, sec = kit.token(idp, "alice", "payments"), kit.token(idp, "sam", "security-eng")
        assert _get(port, "/healthz")[0] == 200                                   # always open
        assert _get(port, "/v1/services/checkout-api/findings")[0] == 401          # no credentials
        assert _get(port, "/v1/services/checkout-api/findings", pay)[0] == 200     # own service
        assert _get(port, "/v1/services/catalog-api/findings", pay)[0] == 403      # another team's
        assert _get(port, "/v1/services/catalog-api/findings", sec)[0] == 200      # security sees all
        assert _get(port, "/v1/exposure/pyyaml", kit.token(idp, "bob", "marketing"))[0] == 403   # valid token, no role
        st, body = _get(port, "/metrics")                                          # anonymous by policy
        assert st == 200 and b'variantry_auth_denied_total{reason="no_credentials"}' in body
    finally:
        srv.shutdown()
        srv.server_close()


@pytest.mark.parametrize("bad,reason", [
    ("expired", "expired"), ("aud", "wrong_audience"), ("iss", "wrong_issuer"),
    ("none", "alg_not_allowed"), ("hs256", "alg_not_allowed"), ("tamper", "bad_signature"), ("garbage", "malformed_token"),
])
def test_bad_tokens_are_refused(idp, bad, reason):
    az = Authorizer(json.load(open(f"{idp}/policy.json")), idp)
    good = kit.token(idp, "alice", "payments")
    h, p, s = good.split(".")
    tok = {
        "expired": kit.token(idp, "alice", "payments", ttl=-3600),
        "aud": kit.token(idp, "alice", "payments", aud="someone-else"),
        "iss": kit.token(idp, "alice", "payments", iss="https://evil.example"),
        "none": kit.b64(json.dumps({"alg": "none"}).encode()) + "." + p + ".",
        "hs256": kit.b64(json.dumps({"alg": "HS256", "kid": "e2e"}).encode()) + "." + p + "." + s,
        "tamper": h + "." + kit.b64(json.dumps({**json.loads(base64.urlsafe_b64decode(p + "==")), "groups": ["security-eng"]}).encode()) + "." + s,
        "garbage": "not-a-jwt",
    }[bad]
    with pytest.raises(AuthError) as e:
        az.check("GET", "/v1/services/checkout-api/findings", {"Authorization": f"Bearer {tok}"}, None)
    assert e.value.status == 401 and e.value.reason == reason


def _cert(subject_cn, issuer_key, issuer_name, key, uri=None, ca=False, dns=None):
    now = datetime.datetime.now(datetime.timezone.utc)
    b = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject_cn)]))
         .issuer_name(issuer_name).public_key(key.public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(now - datetime.timedelta(minutes=1)).not_valid_after(now + datetime.timedelta(hours=1))
         .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
         .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
         .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()), critical=False))
    if ca:
        b = b.add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False,
                                          data_encipherment=False, key_agreement=False, key_cert_sign=True, crl_sign=True,
                                          encipher_only=False, decipher_only=False), critical=True)
    else:
        b = b.add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH, x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
    sans = ([x509.UniformResourceIdentifier(uri)] if uri else []) + ([x509.DNSName(dns), x509.IPAddress(__import__("ipaddress").ip_address("127.0.0.1"))] if dns else [])
    if sans:
        b = b.add_extension(x509.SubjectAlternativeName(sans), critical=False)
    return b.sign(issuer_key, hashes.SHA256())


def _pem(d, name, cert=None, key=None):
    if cert is not None:
        open(f"{d}/{name}.crt", "wb").write(cert.public_bytes(serialization.Encoding.PEM))
    if key is not None:
        open(f"{d}/{name}.key", "wb").write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))


def test_mtls_identity_roles_and_untrusted_ca():
    d = tempfile.mkdtemp()
    cak = ec.generate_private_key(ec.SECP256R1())
    can = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "clients-ca")])
    ca = _cert("clients-ca", cak, can, cak, ca=True)
    _pem(d, "ca", ca)
    sk = ec.generate_private_key(ec.SECP256R1())
    _pem(d, "server", _cert("localhost", cak, can, sk, dns="localhost"), sk)
    ck = ec.generate_private_key(ec.SECP256R1())
    spiffe = "spiffe://prod/ns/ci/sa/scanner"
    _pem(d, "client", _cert("scanner", cak, can, ck, uri=spiffe), ck)
    ok_other = ec.generate_private_key(ec.SECP256R1())  # a client from a CA we don't trust
    on = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "other-ca")])
    _pem(d, "rogue", _cert("scanner", ok_other, on, ok_other, uri=spiffe), ok_other)

    az = Authorizer({"mtls": {"client_ca": "ca.crt"},
                     "roles": {"ci": {"permissions": ["read:services", "admit"]}},
                     "bindings": {f"cert:{spiffe}": ["ci"]}}, d)
    srv, port = _serve(az, tls_cert=f"{d}/server.crt", tls_key=f"{d}/server.key")
    try:
        def ctx(client=None):
            c = ssl.create_default_context(cafile=f"{d}/ca.crt")
            if client:
                c.load_cert_chain(f"{d}/{client}.crt", f"{d}/{client}.key")
            return c
        assert _get(port, "/v1/services", ctx=ctx("client"))[0] == 200               # cert identity -> role
        assert _get(port, "/v1/services/search-api/findings", ctx=ctx("client"))[0] == 403  # role lacks read:findings
        assert _get(port, "/v1/services", ctx=ctx())[0] == 401                        # TLS but no client cert
        with pytest.raises((ssl.SSLError, ConnectionError, http.client.RemoteDisconnected, OSError)):
            _get(port, "/v1/services", ctx=ctx("rogue"))                               # cert from an untrusted CA
    finally:
        srv.shutdown()
        srv.server_close()


def test_refuses_to_serve_findings_on_a_pod_ip_without_auth():
    with pytest.raises(SystemExit):
        service.serve(store(), 0, background=True, host="0.0.0.0")
    srv = service.serve(store(), 0, background=True, host="0.0.0.0", insecure_no_auth=True)   # explicit opt-out still works
    srv.shutdown()


def test_unknown_permission_in_policy_is_rejected():
    with pytest.raises(ValueError):
        Authorizer({"roles": {"x": {"permissions": ["read:everything"]}}})
