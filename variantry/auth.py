"""Authentication and authorization for the assurance API (closes threat T21).

Two ways to prove who you are, either or both:

  mTLS   the client presents a certificate signed by the configured client CA.
         Identity: the first URI SAN (e.g. spiffe://cluster/ns/ci/sa/scanner),
         else the subject CN.
  OIDC   `Authorization: Bearer <JWT>` signed by the configured issuer.
         RS256 or ES256 only (no "none", no HMAC with a public key), checked
         against JWKS from a file; `iss`, `aud`, `exp` and `nbf` are enforced
         with 60 s of clock skew. Identity: `sub`; groups from a claim.

Authorization is role-based. Each route needs one permission:

  read:services   /v1/services, /v1/services/{s}, .../build, .../admission
  read:findings   .../findings, .../dependencies/{pkg}, /v1/owners/{o}, /v1/exposure/{p}
  ask             POST /v1/ask
  admit           POST /v1/admit, POST /v1/k8s/admit
  metrics         GET /metrics

A role grants permissions and, optionally, limits service-scoped routes to
named services (a team sees its own findings, the security team sees all).
`/healthz` is always open. Every denial is counted by reason.

Policy file (JSON):

  {"oidc": {"issuer": "https://token.actions.githubusercontent.com",
            "audience": "variantry", "jwks_file": "jwks.json", "groups_claim": "groups"},
   "mtls": {"client_ca": "clients-ca.pem"},
   "roles": {"security": {"permissions": ["*"]},
             "payments-team": {"permissions": ["read:services", "read:findings", "ask"],
                               "services": ["checkout-api", "payments-go"]},
             "apiserver": {"permissions": ["admit"]},
             "prometheus": {"permissions": ["metrics"]}},
   "bindings": {"group:security-eng": ["security"],
                "group:payments": ["payments-team"],
                "cert:kube-apiserver": ["apiserver"],
                "sub:system:serviceaccount:monitoring:prometheus": ["prometheus"]},
   "anonymous": []}
"""
from __future__ import annotations

import base64
import json
import re
import time
from dataclasses import dataclass, field

PERMISSIONS = {"read:services", "read:findings", "ask", "admit", "metrics"}
SKEW = 60

ROUTE_PERMS = [
    ("GET", re.compile(r"^/v1/services/?$"), "read:services", None),
    ("GET", re.compile(r"^/v1/services/([\w.-]+)/?$"), "read:services", 1),
    ("GET", re.compile(r"^/v1/services/([\w.-]+)/(build|admission)$"), "read:services", 1),
    ("GET", re.compile(r"^/v1/services/([\w.-]+)/(findings|dependencies/.+)$"), "read:findings", 1),
    ("GET", re.compile(r"^/v1/owners/"), "read:findings", None),
    ("GET", re.compile(r"^/v1/exposure/"), "read:findings", None),
    ("GET", re.compile(r"^/metrics$"), "metrics", None),
    ("POST", re.compile(r"^/v1/ask$"), "ask", None),
    ("POST", re.compile(r"^/v1/admit$"), "admit", None),
    ("POST", re.compile(r"^/v1/k8s/admit$"), "admit", None),
]


class AuthError(Exception):
    def __init__(self, status: int, reason: str):
        super().__init__(reason)
        self.status, self.reason = status, reason


@dataclass
class Principal:
    id: str
    via: str
    groups: list[str] = field(default_factory=list)
    roles: list[str] = field(default_factory=list)


def _b64(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def _int(b64: str) -> int:
    return int.from_bytes(_b64(b64), "big")


def _load_jwks(keys: list[dict]):
    from cryptography.hazmat.primitives.asymmetric import ec, rsa
    out = {}
    for k in keys:
        kid = k.get("kid", "")
        if k.get("kty") == "RSA":
            out[kid] = ("RS256", rsa.RSAPublicNumbers(_int(k["e"]), _int(k["n"])).public_key())
        elif k.get("kty") == "EC" and k.get("crv") == "P-256":
            out[kid] = ("ES256", ec.EllipticCurvePublicNumbers(_int(k["x"]), _int(k["y"]), ec.SECP256R1()).public_key())
    return out


def verify_jwt(token: str, keys: dict, issuer: str, audience: str, now: float | None = None) -> dict:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, padding
    from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
    try:
        h64, p64, s64 = token.split(".")
        header, claims, sig = json.loads(_b64(h64)), json.loads(_b64(p64)), _b64(s64)
    except Exception:
        raise AuthError(401, "malformed_token")
    alg, kid = header.get("alg"), header.get("kid", "")
    if alg not in ("RS256", "ES256"):
        raise AuthError(401, "alg_not_allowed")
    if kid not in keys and not (len(keys) == 1 and not kid):
        raise AuthError(401, "unknown_key")
    kalg, pub = keys.get(kid) or next(iter(keys.values()))
    if kalg != alg:
        raise AuthError(401, "alg_key_mismatch")
    signed = f"{h64}.{p64}".encode()
    try:
        if alg == "RS256":
            pub.verify(sig, signed, padding.PKCS1v15(), hashes.SHA256())
        else:
            if len(sig) != 64:
                raise AuthError(401, "bad_signature")
            der = encode_dss_signature(int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big"))
            pub.verify(der, signed, ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        raise AuthError(401, "bad_signature")
    now = time.time() if now is None else now
    if claims.get("iss") != issuer:
        raise AuthError(401, "wrong_issuer")
    aud = claims.get("aud")
    if audience not in (aud if isinstance(aud, list) else [aud]):
        raise AuthError(401, "wrong_audience")
    if not isinstance(claims.get("exp"), (int, float)) or now > claims["exp"] + SKEW:
        raise AuthError(401, "expired")
    if isinstance(claims.get("nbf"), (int, float)) and now + SKEW < claims["nbf"]:
        raise AuthError(401, "not_yet_valid")
    return claims


def cert_identity(cert: dict | None) -> str | None:
    """Identity from ssl.getpeercert(): first URI SAN, else subject CN."""
    if not cert:
        return None
    for kind, val in cert.get("subjectAltName", ()):
        if kind == "URI":
            return val
    for rdn in cert.get("subject", ()):
        for k, v in rdn:
            if k == "commonName":
                return v
    return None


class Authorizer:
    def __init__(self, policy: dict, base_dir: str = "."):
        import os
        self.policy = policy
        self.roles = policy.get("roles") or {}
        for name, r in self.roles.items():
            bad = set(r.get("permissions", [])) - PERMISSIONS - {"*"}
            if bad:
                raise ValueError(f"role {name}: unknown permissions {sorted(bad)}")
        self.bindings = policy.get("bindings") or {}
        self.anonymous = set(policy.get("anonymous") or [])
        o = policy.get("oidc")
        self.oidc = None
        if o:
            jw = o.get("jwks") or json.load(open(os.path.join(base_dir, o["jwks_file"])))
            self.oidc = {"issuer": o["issuer"], "audience": o["audience"], "groups_claim": o.get("groups_claim", "groups"),
                         "keys": _load_jwks(jw["keys"] if isinstance(jw, dict) else jw)}
        m = policy.get("mtls")
        self.client_ca = os.path.join(base_dir, m["client_ca"]) if m and m.get("client_ca") else None
        self.denied: dict[str, int] = {}

    # ---------------------------------------------------------------- identity
    def authenticate(self, headers, peercert: dict | None) -> Principal | None:
        auth = headers.get("Authorization", "")
        if auth.startswith("Bearer ") and self.oidc:
            c = verify_jwt(auth[7:].strip(), self.oidc["keys"], self.oidc["issuer"], self.oidc["audience"])
            groups = c.get(self.oidc["groups_claim"]) or []
            groups = groups if isinstance(groups, list) else [groups]
            p = Principal(str(c.get("sub", "")), "oidc", [str(g) for g in groups])
            keys = [f"sub:{p.id}"] + [f"group:{g}" for g in p.groups]
        elif auth:
            raise AuthError(401, "unsupported_credentials")
        else:
            ident = cert_identity(peercert)
            if not ident:
                return None
            p = Principal(ident, "mtls")
            keys = [f"cert:{ident}"]
        roles = []
        for k in keys:
            roles += self.bindings.get(k, [])
        p.roles = sorted(set(roles))
        return p

    # ---------------------------------------------------------------- decision
    @staticmethod
    def required(method: str, path: str):
        for m, rx, perm, svc_group in ROUTE_PERMS:
            if m == method:
                mt = rx.match(path)
                if mt:
                    return perm, (mt[svc_group] if svc_group else None)
        return None, None

    def check(self, method: str, path: str, headers, peercert) -> Principal | None:
        """Raise AuthError unless the caller may make this request. /healthz is open."""
        path = path.split("?", 1)[0]
        if path == "/healthz":
            return None
        perm, service = self.required(method, path)
        if perm is None:
            return None  # unknown route: the handler answers 404, which reveals nothing
        try:
            p = self.authenticate(headers, peercert)
            if p is None:
                if perm in self.anonymous:
                    return None
                raise AuthError(401, "no_credentials")
            for r in p.roles:
                role = self.roles.get(r) or {}
                perms = set(role.get("permissions", []))
                if "*" in perms or perm in perms:
                    allowed = role.get("services")
                    if service is None or not allowed or "*" in allowed or service in allowed:
                        return p
            raise AuthError(403, "forbidden" if p.roles else "no_role")
        except AuthError as e:
            self.denied[e.reason] = self.denied.get(e.reason, 0) + 1
            raise

    def metrics(self) -> str:
        lines = ["# HELP variantry_auth_denied_total Requests refused by authentication or authorization",
                 "# TYPE variantry_auth_denied_total counter"]
        lines += [f'variantry_auth_denied_total{{reason="{r}"}} {n}' for r, n in sorted(self.denied.items())]
        return "\n".join(lines) + "\n"
