# Variantry runbook

Every alert in `deploy/prometheus/variantry-slo-rules.yaml` links here. The rules and the
Grafana dashboard are generated from `slo/slo.json` (`python -m variantry.slo render`), so
the targets below and the alerts can't drift apart.

Alert policy (Google SRE workbook, multi-window multi-burn-rate):

| Severity | Long window | Short window | Burn rate | Budget spent if it continues |
|---|---|---|---|---|
| page | 1h | 5m | 14.4x | 2% of the 30-day budget in an hour |
| page | 6h | 30m | 6x | 5% in six hours |
| ticket | 3d | 6h | 1x | the whole budget by the end of the window |

Both windows must be over the threshold: the long window stops a brief blip from paging,
and the short one makes the alert clear soon after the problem is fixed.

## admission-latency

**SLO:** 99.9% of `/v1/admit` decisions in under 50 ms (30 days). Deploys block on this call.

1. Grafana "Variantry SLOs": is it all services or one? Check `variantry_admission_decisions_total`
   by `reason`. A rise in `deadline_fail_closed` means the slow path is timing out.
2. Cache: a sudden drop in cache hits (rollout of many new digests) is expected and recovers
   within the 30 s TTL. Sustained misses point at the attestation store.
3. Saturation: CPU on the API pods, and the `admit` thread pool (8 workers per pod). Scale
   out: the decision is stateless apart from a per-pod cache.
4. **Do not switch enforced namespaces to fail-open to make the alert go away.** Failing open
   lets unverified images run. If deploys must proceed during an outage, move the affected
   namespace to `warn` mode explicitly, with an expiring exception, and record it.

## api-availability

**SLO:** 99.9% of API requests without a 5xx (30 days).

1. `variantry_http_requests_total{code=~"5.."}` by `route`: which endpoint.
2. Recent deploys of Variantry itself (`helm history variantry`); roll back if it lines up.
3. Data: a 5xx on `/v1/services/*` usually means a results file failed to parse; the pod logs
   name the file. Re-run the pipeline job that writes it.

## pr-scan-freshness

**SLO:** 95% of pull-request scan jobs finish within 60 s of submission (30 days).

1. `variantry_scan_queue_depth{lane="pr"}` and `variantry_scan_oldest_queued_seconds{lane="pr"}`.
   PR jobs are always leased before backfill, so a deep PR lane means too few workers.
2. Workers: the HPA scales on queue depth; check it isn't at `maxReplicas`.
3. `variantry_scan_dead_letters` rising: a job keeps failing or keeps killing its worker
   (crash loop). `python -m variantry.dist stats --db ...` shows `last_error`. Dead jobs are
   parked, not retried forever, so they don't block the queue; fix and re-submit.
4. Many `lease_expired` events with no crashes: the lease (`VARIANTRY_LEASE_S`) is shorter than
   a heartbeat round-trip under load. Raise it; fencing keeps late writes safe either way.
