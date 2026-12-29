# A load test found two bugs in my admission controller (and one in its webhook)

*Siddharth Muragundla · December 2026 · code and data: this repository*

Variantry has an admission endpoint, `POST /v1/admit`, that decides whether an image may be
deployed: does it have a signed assurance attestation, is its digest the one the attestation
covers, does the policy pass. In `enforce` mode a "no" blocks the deploy; in `warn` mode it is
logged. I gave it an SLO (99.9% of decisions under 50 ms) and wrote a load test that gates CI on
it. I expected the test to confirm the number. It found bugs instead.

## Bug 1: every response took 40 ms, whatever it did

First run: **361 requests/s, p50 44 ms, p99 49 ms.** The decision itself took well under a
millisecond and the cache hit rate was 99.9%, yet p50 sat just above 40 ms with almost no spread.
A floor that flat is not computation; it is a timer.

It was Nagle's algorithm meeting delayed ACK. The server wrote headers and body in separate small
writes on a keep-alive connection; Nagle held the second write until the first was acknowledged,
and the client's TCP stack delayed that ACK by about 40 ms. Fix: `TCP_NODELAY` on accepted
sockets. Same code, same machine: **2,490 requests/s, p50 5.9 ms, p99 17.1 ms.**

The lesson is not "set TCP_NODELAY" (you should). It is that a p50 almost equal to the p99 is a
signal: real work has variance, and a fixed delay does not.

## Bug 2: the cache could allow a wrong image in enforce mode

This is the one that matters for security. To make admission fast I cached decisions keyed by
`(service, digest)`. The cached value was the *final* decision, after the mode was applied. A warn
mode request for an image with a wrong digest is stored as "allowed (warned)". A later enforce mode
request for the same key hit the cache and was **allowed**.

The load test caught it because one of its safety checks sends deliberately wrong digests in
enforce mode and requires that none is ever allowed; with a mixed workload, the cache served one.
Fix: cache only the raw policy result and apply the mode after the cache lookup, plus a regression
test that replays exactly this sequence. The check now runs on every CI run
(`wrong_digest_never_allowed_in_enforce`).

The general shape: **a cache key must include every input that can change the answer.** Mode was
an input; it was not in the key.

## Bug 3: the Kubernetes webhook returned 404 in a real cluster

Unit tests passed; the kind end-to-end test failed. The Kubernetes API server calls admission
webhooks with `?timeout=2s` appended to the path, and my router matched the path exactly, so
`/v1/k8s/admit?timeout=2s` was a 404. With `failurePolicy: Fail`, every pod was rejected (the
fail-closed behaviour worked, which is the good news). Fix: route on the path without the query
string, plus a test that sends the exact URL the API server sends.

## The long tail under failure

With a fault injected (the slow path delayed 400 ms against a 200 ms deadline), one request in the
first CI run took 1.2 s: requests queued behind slow decisions. I added load shedding: beyond 32
in-flight slow-path decisions, new requests are answered at once by the failure policy (enforce
fails closed, warn fails open). Under the same fault now: **p99 205 ms, max 215 ms**, enforce
always fails closed and warn always fails open, and the gate checks all four.

## What I take from it

- Write the safety property into the load test, not just the latency target. Bug 2 was not slow;
  it was wrong, and only a check that asserted "never allowed" could see it.
- Run the real integration (here: a kind cluster with the real API server) before believing unit
  tests about the boundary.
- Publish the before numbers. `results/slo-load.json` keeps them next to the after numbers.

Code: `variantry/service.py`, `tools/loadtest.py`, `tests/test_slo.py`, `tests/test_k8s_admission.py`,
`tools/k8s_e2e.sh`. Results: `results/slo-load.json`.
