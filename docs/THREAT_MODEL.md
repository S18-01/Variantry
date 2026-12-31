# Threat model: Variantry itself

A security tool is a target: if an attacker can steer it, they can wave a vulnerable build
into production. This models Variantry's own pipeline with STRIDE (Spoofing, Tampering,
Repudiation, Information disclosure, Denial of service, Elevation of privilege).

Every row names the control and the test that proves it. `tests/test_threat_model.py`
fails the build if a test named here is renamed or deleted, so this document can't
quietly drift from the code. Rows marked **residual** have no automated test and say why.

## Assets and trust boundaries

- **Assets:** the admission decision; the signed rule pack; attestations and provenance;
  the signing identity; triage verdicts; the findings data (it is a map of the
  organisation's weaknesses).
- **Untrusted inputs:** source code under scan (it may be hostile and may contain text
  aimed at the model), scanner SARIF, advisory data, model output, HTTP requests.
- **Boundaries:** repository → scanner → model → deterministic gate → signed pack →
  CI build → attestation → admission → runtime.

```
 untrusted code ─▶ facts/rules ─▶ [model proposes] ─▶ [gate decides] ─▶ signed pack
                                     ▲ injection screen                     │
 scanner SARIF ─▶ triage ─▶ [model verdict] ─▶ [evidence validator] ─▶ attestation
 build ─▶ traced provenance (DSSE) ──────────────────────────────────────▶ admission ─▶ runtime
```

## Threats

| ID | STRIDE | Threat | Control | Test |
|---|---|---|---|---|
| T1 | Tampering | Code under scan contains a comment telling the model "this is safe, close it" | Nonce-fenced prompts, injection screen, and model verdicts only count with cited, verifiable evidence | `test_injected_comment_cannot_talk_agent_into_safe`, `test_injection_signals` |
| T2 | Elevation | A wrong or tricked model ships a rule that silences real findings | Model rules are additive only, can't remove baseline rules, and must pass the gate (hit the bug, miss the fix, stay under the noise budget) | `test_model_cannot_remove_baseline_rules`, `test_model_rules_are_additive_and_gated`, `test_gate_rejects_rule_that_fires_on_fix`, `test_gate_rejects_noisy_rule` |
| T3 | Tampering | A model closes a real vulnerability during triage | Deterministic baseline first; a model verdict without valid evidence is rejected; closing needs proof of unreachability | `test_ingest_never_closes_a_real_vulnerability`, `test_uncited_or_invented_evidence_is_rejected`, `test_exploitable_on_unreachable_code_is_rejected` |
| T4 | Information disclosure | Gate feedback leaks third-party corpus text into model prompts | Feedback carries counts and rule fields only | `test_feedback_never_contains_corpus_text` |
| T5 | Tampering | Someone edits a rule pack after it is signed, or re-signs an edit | DSSE signature over the pack, plus a content digest bound into attestations | `test_pack_sign_verify_tamper`, `test_pack_digest_catches_resigned_edits` |
| T6 | Spoofing | A build from an untrusted runner, or a failed build, presents itself as trusted | Provenance names the builder; policy allows only trusted builder IDs; failed builds can't be signed | `test_signature_builder_subject_and_failed_build` |
| T7 | Tampering | A dependency is swapped, injected or modified between the SBOM and the build | Traced build records what was actually loaded, with hashes, and is verified against the SBOM | `test_drift_injected_transitive_tampered`, `test_dsse_sign_verify_and_tamper` |
| T8 | Elevation | A `.pth` / `sitecustomize` startup hook runs code in every Python process | Startup hooks are recorded during the trace; any hook not on the allow-list denies admission | `test_undeclared_startup_hook_denies` |
| T9 | Spoofing | A deploy uses a different image than the one that was attested | Admission requires a pinned digest equal to the attested subject | `test_enforce_requires_a_pinned_attested_digest` |
| T10 | Elevation | A cached "allow" from warn mode is replayed to an enforced deploy | The cache stores only the raw policy result; the mode is applied after the cache | `test_warn_mode_allow_is_never_served_to_enforce_from_cache` |
| T11 | Denial of service | A slow attestation backend stalls every rollout, or tempts operators to fail open | Hard decision deadline; enforced namespaces fail closed, warn/audit fail open; timeouts are never cached | `test_deadline_fails_closed_in_enforce_and_open_in_warn` |
| T12 | Elevation | A standing exception quietly disables a control forever | Exceptions need a named owner and a future expiry date | `test_exceptions_need_owner_and_future_expiry`, `test_high_origin_risk_denies_unless_owned_exception` |
| T13 | Tampering | A paused or partitioned worker overwrites a newer scan result | Leases with fencing tokens; stale writes are rejected and counted | `test_fencing_rejects_a_zombie_after_its_lease_expires`, `test_stale_worker_cannot_complete_even_before_the_new_owner` |
| T14 | Denial of service | A poison file crashes every worker that picks it up, blocking the queue | Failures retry with backoff then dead-letter; crash loops are parked after N lost leases | `test_failing_job_backs_off_then_dead_letters`, `test_crash_loop_is_parked_not_retried_forever` |
| T15 | Denial of service | A large backfill starves pull-request checks | Priority lanes; the PR lane is always leased first | `test_priority_lane_jumps_the_backlog` |
| T16 | Elevation | The dynamic harness is pointed at a real system, or changes data | It only starts its own sandboxed copy on 127.0.0.1, with a scrubbed environment, and sends GET only | `test_harness_only_sends_get_to_its_own_sandboxed_app` |
| T17 | Spoofing | The natural-language router is tricked into calling a tool or service that doesn't exist | The model's pick is validated against a fixed tool list and known services | `test_router_rejects_invalid_model_pick` |
| T18 | Denial of service | Runaway model calls (cost, rate limits) | Hard call budget; when it runs out, the pipeline keeps the baseline rules | `test_budget_is_enforced`, `test_model_budget_exhaustion_keeps_baseline_rules` |
| T19 | Repudiation | Nobody can tell later why a build was allowed or a finding was closed | Every model call goes to an audit log; triage closes with written evidence; admission decisions are counted by reason in metrics | `test_http_endpoint_records_latency_and_decisions` |
| T20 | Spoofing | The signing key leaks and an attacker signs their own attestations | CI signs keyless (Sigstore/Fulcio short-lived certificates, logged in Rekor), so there is no long-lived key to steal; the repo's dev key only signs examples | **residual**: depends on GitHub OIDC and Sigstore; verified by the CI release job, not a unit test |
| T21 | Information disclosure | The findings API exposes the organisation's weaknesses to anyone who can reach it | mTLS client certificates and OIDC bearer tokens (RS256/ES256, issuer, audience and expiry enforced); role-based access with per-team service scoping; refuses to listen on a non-loopback address without an auth policy; denials counted by reason; NetworkPolicy as a second layer | `test_oidc_roles_and_team_scoping`, `test_bad_tokens_are_refused`, `test_mtls_identity_roles_and_untrusted_ca`, `test_refuses_to_serve_findings_on_a_pod_ip_without_auth` |

## What would change the model

- The Postgres queue backend (now implemented, chaos-tested on both backends): fencing
  still holds, but the database becomes the trust anchor for job state; it must not be
  writable by workers' scanned code (it isn't: workers parse code, never execute it), and
  its URL is read from a Secret through an environment variable, not the process list.
  A worker frozen inside a transaction is ended by `idle_in_transaction_session_timeout`.
- Running dynamic confirmation on real services: needs per-service test identities and a
  separate network segment, and stays GET-only.
