#!/usr/bin/env bash
# End-to-end on a real Kubernetes cluster (kind in CI). Needs: docker, kind, kubectl, helm, openssl.
#   CLUSTER=variantry-e2e tools/k8s_e2e.sh
set -euo pipefail
cd "$(dirname "$0")/.."
CLUSTER="${CLUSTER:-variantry-e2e}"; NS=variantry; APPS=apps; IMG=variantry:e2e
pass=0; fail=0
GHA="${GITHUB_ACTIONS:-}"
trap 'echo "${GHA:+::error::}e2e step failed (line $LINENO): $BASH_COMMAND"' ERR
ok()  { echo "PASS  $*"; pass=$((pass+1)); }
bad() { echo "${GHA:+::error::}FAIL  $(echo "$*" | tr '\n' ' ' | cut -c1-600)"; fail=$((fail+1)); }
expect_admit() { # name, manifest
  if out=$(kubectl apply --dry-run=server -f - <<<"$2" 2>&1); then ok "$1"; echo "      $out" | head -3; else bad "$1: $out"; fi; }
expect_deny() { # name, manifest, expected substring
  if out=$(kubectl apply --dry-run=server -f - <<<"$2" 2>&1); then bad "$1: was admitted"; \
  elif grep -q "$3" <<<"$out"; then ok "$1"; echo "      $(grep -o 'variantry: .*' <<<"$out" | head -1 | cut -c1-160)"; else bad "$1: denied for the wrong reason: $out"; fi; }
deploy() { # name, ns, service-label ('' for none), image, [annotation "key: value"]
  local labels="app: $1" ann="{}"
  [ -n "$3" ] && labels="$labels, variantry.dev/service: $3"
  [ -n "${5:-}" ] && ann="{ $5 }"
  cat <<YAML
apiVersion: apps/v1
kind: Deployment
metadata: { name: $1, namespace: $2 }
spec:
  replicas: 1
  selector: { matchLabels: { app: $1 } }
  template:
    metadata:
      labels: { $labels }
      annotations: $ann
    spec:
      containers: [{ name: app, image: "$4" }]
YAML
}

kind get clusters | grep -qx "$CLUSTER" || kind create cluster --name "$CLUSTER" --wait 120s
docker build -q -t "$IMG" .
kind load docker-image "$IMG" --name "$CLUSTER"

tmp=$(mktemp -d)
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$tmp/ca.key" -out "$tmp/ca.crt" -days 1 -subj "/CN=variantry-e2e-ca" 2>/dev/null
openssl req -newkey rsa:2048 -nodes -keyout "$tmp/tls.key" -out "$tmp/tls.csr" -subj "/CN=variantry.$NS.svc" 2>/dev/null
printf "subjectAltName=DNS:variantry.%s.svc,DNS:variantry.%s.svc.cluster.local" "$NS" "$NS" > "$tmp/ext"
openssl x509 -req -in "$tmp/tls.csr" -CA "$tmp/ca.crt" -CAkey "$tmp/ca.key" -CAcreateserial -out "$tmp/tls.crt" -days 1 -extfile "$tmp/ext" 2>/dev/null

kubectl create namespace "$NS" --dry-run=client -o yaml | kubectl apply -f -
kubectl -n "$NS" create secret tls variantry-webhook-tls --cert "$tmp/tls.crt" --key "$tmp/tls.key" --dry-run=client -o yaml | kubectl apply -f -
python3 tools/auth_testkit.py init "$tmp/auth"
kubectl -n "$NS" create secret generic variantry-auth --from-file=policy.json="$tmp/auth/policy.json" \
  --from-file=jwks.json="$tmp/auth/jwks.json" --dry-run=client -o yaml | kubectl apply -f -
helm upgrade --install variantry charts/variantry -n "$NS" \
  --set image.repository=variantry --set image.tag=e2e --set image.pullPolicy=Never \
  --set auth.existingSecret=variantry-auth \
  --set webhook.enabled=true --set webhook.caBundle="$(base64 -w0 "$tmp/ca.crt")" \
  --set api.autoscaling.enabled=false --wait --timeout 240s
kubectl -n "$NS" rollout status deploy/variantry-api --timeout=120s
kubectl -n "$NS" rollout status sts/variantry-workers --timeout=120s
ok "chart installed: API (2 replicas, TLS webhook sidecar) and worker pool are ready"

kubectl create namespace "$APPS" --dry-run=client -o yaml | kubectl apply -f -
kubectl label namespace "$APPS" variantry.dev/enforce=true --overwrite
DIGEST=$(python3 -c "from variantry import service; print(service.Store('examples/fleet','results').build('search-api')['subject_sha256'])")
DENIED=$(python3 -c "from variantry import service; print(service.Store('examples/fleet','results').build('catalog-api')['subject_sha256'])")

echo "--- admission webhook"
expect_admit "attested digest is admitted" "$(deploy search "$APPS" search-api "registry.example/search-api@sha256:$DIGEST")"
expect_deny  "wrong digest is denied" "$(deploy search "$APPS" search-api "registry.example/search-api@sha256:$(printf '0%.0s' {1..64})")" digest_mismatch
expect_deny  "tag instead of digest is denied" "$(deploy search "$APPS" search-api "registry.example/search-api:latest")" unpinned_image
expect_deny  "service with open exploitable issues is denied" "$(deploy catalog "$APPS" catalog-api "registry.example/catalog-api@sha256:$DENIED")" policy_deny
expect_deny  "workload without a service label is denied" "$(deploy anon "$APPS" '' "registry.example/x@sha256:$DIGEST")" "missing label"
expect_admit "warn mode admits with a warning" "$(deploy search "$APPS" search-api "registry.example/search-api:latest" 'variantry.dev/mode: warn')"
expect_admit "namespaces without the enforce label are not checked" "$(deploy search default search-api "registry.example/search-api:latest")"

echo "--- fail closed"
kubectl -n "$NS" scale deploy/variantry-api --replicas=0
kubectl -n "$NS" wait --for=delete pod -l app.kubernetes.io/component=api --timeout=90s || true
expect_deny  "with Variantry down, enforced namespaces admit nothing (failurePolicy: Fail)" \
  "$(deploy search "$APPS" search-api "registry.example/search-api@sha256:$DIGEST")" "failed calling webhook"
kubectl -n "$NS" scale deploy/variantry-api --replicas=2
kubectl -n "$NS" rollout status deploy/variantry-api --timeout=120s
# "rolled out" can come before the Service endpoints are reachable: wait until the webhook answers
m=$(deploy search "$APPS" search-api "registry.example/search-api@sha256:$DIGEST")
for i in $(seq 1 30); do
  r=$(kubectl apply --dry-run=server -f - <<<"$m" 2>&1 || true)
  grep -q "failed calling webhook" <<<"$r" || break
  sleep 2
done
expect_admit "back up: the attested build is admitted again" "$m"

echo "--- metrics"
kubectl -n "$NS" port-forward svc/variantry 18080:80 >/dev/null 2>&1 & PF=$!
sleep 3
m=$(curl -sf localhost:18080/metrics || true)
if grep -q 'variantry_admission_decisions_total' <<<"$m"; then ok "Prometheus metrics exported (admission decisions, latency histogram)"; else bad "metrics missing"; fi

echo "--- API authentication (threat T21)"
code() { curl -s -o /dev/null -w '%{http_code}' "$@"; }
PAY=$(python3 tools/auth_testkit.py token "$tmp/auth" alice payments)
SEC=$(python3 tools/auth_testkit.py token "$tmp/auth" sam security-eng)
OLD=$(python3 tools/auth_testkit.py token "$tmp/auth" alice payments --ttl -3600)
c=$(code localhost:18080/v1/services/checkout-api/findings); [ "$c" = 401 ] && ok "findings without credentials: 401" || bad "findings without credentials returned $c"
c=$(code -H "Authorization: Bearer $PAY" localhost:18080/v1/services/checkout-api/findings); [ "$c" = 200 ] && ok "payments team reads its own service: 200" || bad "own service returned $c"
c=$(code -H "Authorization: Bearer $PAY" localhost:18080/v1/services/catalog-api/findings); [ "$c" = 403 ] && ok "payments team reads another team's findings: 403" || bad "other team returned $c"
c=$(code -H "Authorization: Bearer $SEC" localhost:18080/v1/services/catalog-api/findings); [ "$c" = 200 ] && ok "security role reads every service: 200" || bad "security role returned $c"
c=$(code -H "Authorization: Bearer $OLD" localhost:18080/v1/services/checkout-api/findings); [ "$c" = 401 ] && ok "expired token: 401" || bad "expired token returned $c"
kill $PF || true

echo "--- distributed workers"
W="kubectl -n $NS exec sts/variantry-workers -c pool --"
$W python -m variantry.dist submit --db /data/queue.db --pack /app/results/pack.json --roots /app/examples/fleet --priority 0
$W python -c "import os,signal; p=[int(d) for d in os.listdir('/proc') if d.isdigit() and b'dist\x00worker' in open(f'/proc/{d}/cmdline','rb').read()]; os.kill(p[0], signal.SIGKILL); print('killed worker pid', p[0])"
for i in $(seq 1 30); do
  st=$($W python -m variantry.dist stats --db /data/queue.db)
  python3 -c "import json,sys; j=json.loads(sys.argv[1])['jobs']; sys.exit(0 if j.get('queued',0)+j.get('leased',0)==0 and j.get('done',0)>0 else 1)" "$st" && break
  sleep 2
done
echo "$st"
python3 -c "import json,sys; j=json.loads(sys.argv[1])['jobs']; sys.exit(0 if j.get('done',0)>0 and j.get('dead',0)==0 and j.get('queued',0)+j.get('leased',0)==0 else 1)" "$st" \
  && ok "scan finished after a worker was SIGKILLed mid-run (no dead letters)" || bad "scan did not finish cleanly"
logs=$(kubectl -n "$NS" logs sts/variantry-workers -c pool)   # not piped into grep -q: with pipefail that reports SIGPIPE as failure
if grep -q worker_restarted <<<"$logs"; then ok "supervisor restarted the killed worker"; else bad "no restart logged: $(tail -5 <<<"$logs")"; fi

echo "=== $pass passed, $fail failed"
[ "$fail" -eq 0 ]
