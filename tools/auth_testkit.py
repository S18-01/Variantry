"""Test identity provider for the assurance API: an ES256 key, its JWKS, a policy, and tokens.

    python tools/auth_testkit.py init DIR            writes DIR/{signing.pem, jwks.json, policy.json}
    python tools/auth_testkit.py token DIR SUB GROUP [--ttl S] [--aud A] [--iss I]

For tests and the kind e2e only; production points the policy at a real issuer's JWKS.
"""
import base64
import json
import os
import sys
import time

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

ISS, AUD = "https://idp.e2e.variantry.dev", "variantry"


def b64(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def init(d):
    os.makedirs(d, exist_ok=True)
    key = ec.generate_private_key(ec.SECP256R1())
    open(f"{d}/signing.pem", "wb").write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    n = key.public_key().public_numbers()
    jwk = {"kty": "EC", "crv": "P-256", "kid": "e2e", "x": b64(n.x.to_bytes(32, "big")), "y": b64(n.y.to_bytes(32, "big"))}
    json.dump({"keys": [jwk]}, open(f"{d}/jwks.json", "w"))
    json.dump({
        "oidc": {"issuer": ISS, "audience": AUD, "jwks_file": "jwks.json", "groups_claim": "groups"},
        "roles": {"security": {"permissions": ["*"]},
                  "payments-team": {"permissions": ["read:services", "read:findings", "ask"], "services": ["checkout-api", "payments-go"]}},
        "bindings": {"group:security-eng": ["security"], "group:payments": ["payments-team"]},
        "anonymous": ["metrics"],
    }, open(f"{d}/policy.json", "w"), indent=1)


def token(d, sub, group, ttl=600, aud=AUD, iss=ISS, now=None):
    key = serialization.load_pem_private_key(open(f"{d}/signing.pem", "rb").read(), None)
    now = int(time.time() if now is None else now)
    h = b64(json.dumps({"alg": "ES256", "typ": "JWT", "kid": "e2e"}).encode())
    p = b64(json.dumps({"iss": iss, "aud": aud, "sub": sub, "groups": [group], "iat": now, "exp": now + ttl}).encode())
    r, s = decode_dss_signature(key.sign(f"{h}.{p}".encode(), ec.ECDSA(hashes.SHA256())))
    return f"{h}.{p}.{b64(r.to_bytes(32, 'big') + s.to_bytes(32, 'big'))}"


if __name__ == "__main__":
    a = sys.argv[1:]
    if a[0] == "init":
        init(a[1])
    else:
        kw = {}
        rest = a[4:]
        for i in range(0, len(rest), 2):
            kw[rest[i].lstrip("-")] = int(rest[i + 1]) if rest[i] == "--ttl" else rest[i + 1]
        print(token(a[1], a[2], a[3], **kw))
