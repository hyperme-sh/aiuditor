# Content review (pre-v1)

Product design: [hyperme-sh/docs `design/aiuditor-content-review.md`](https://github.com/hyperme-sh/docs/blob/main/design/aiuditor-content-review.md).

Architecture: [Shared inference and review routing](https://github.com/hyperme-sh/docs/blob/main/design/ai-service.md).

Cross-service API: [ai-service platform review API](https://github.com/hyperme-sh/ai-service/blob/main/docs/features/platform-review-api.md).

## Rollout modes

Content review is **off by default** so Conductor keeps today’s verdict shape (no `flags` field) until an operator enables it.

| `AIUDITOR_CONTENT_REVIEW_MODE` | Behavior |
| --- | --- |
| `off` (default) | Routing and audit rules only. Public `flag` rules bind as `hold` again. |
| `shadow` | Runs heuristics and ai-service with `review_class` `aiuditor.internal_evaluation`; customer verdict unchanged (no `flags`). |
| `enabled` / `on` | Full harness: `flags` on verdicts and customer `aiuditor.review` class. |

Legacy `AIUDITOR_CONTENT_REVIEW=on` maps to `enabled`; `off` maps to `off`.

## Behavior (when shadow or enabled)

A reporting question can establish the subject of a later access request,
even across messages. A reporting label alone does not exempt a self-harm
method query from review. An unseen repeat of a blocking trigger still
requires coverage when the reviewer returns a clear decision.

`POST /api/v1/aiuditor/review` still runs deterministic access and routing policy first. Permitted requests then pass through:

1. **Public audit rules** — when `enabled` and outside enterprise (`AIUDITOR_ENTERPRISE_CONTEXT` unset), packaged `public.json` rules emit harness flags instead of binding deny/hold.
2. **Heuristic pack** — `src/aiuditor_service/rules/heuristics.json` drives structured matchers. CSAM uses Gateway-aligned blocking rules (`gateway_csam.py`); other categories use non-graphic patterns in the versioned pack. Sensitivity is pack default `0–2`, overridable via `AIUDITOR_HEURISTIC_SENSITIVITY`. Per-category `match_thresholds` gate escalation.
3. **Heuristic failure** — if pack evaluation errors, sensitivity is treated as `2` (maximum) for escalation thresholding.
4. **Model review** — escalated categories call `POST /internal/v1/reviews` on ai-service with `review_input` (`triggered` + trimmed segments, ~2000-token budget). Results are cached in `aiuditor_content_reviews` for ten minutes. Shadow and enabled reviews have separate keys for the same body. Concurrent callers sharing a key wait asynchronously for one review. A follower timeout or cancellation leaves the review running for other callers.
5. **Rules-only fallback** — without a valid model ruling, allow escalations with flags, including unconfirmed self-harm and malware matches. This covers missing clients, exhausted funding, unavailable models (including local-only requests), lab outages, timeouts, invalid output and refusals. Never send refused content or use a consult as a substitute for the lab. If maximum-sensitivity recovery also lacks a ruling, attach `review_unavailable` even when no category matched.

Deterministic CSAM blocks, binding denials and holds, and confirmed blocks stand.
Enterprise policy and verification still apply before the harness receives the
result. Each rules-only fallback emits `aiuditor.review.rules_only.v1` with the
triggered categories and final outcome. A failed consult preserves the lab ruling
and produces no rules-only notice. Prompt bodies are not logged or stored.

## Configuration

| Variable | Meaning |
| --- | --- |
| `AIUDITOR_CONTENT_REVIEW_MODE` | `off`, `shadow`, or `enabled`. |
| `AIUDITOR_HEURISTIC_SENSITIVITY` | Optional `0–2` override for pack sensitivity. |
| `AIUDITOR_REVIEW_DEADLINE_SECONDS` | Cascade deadline (default `8` seconds). Baseline remains capped at 4 seconds. |
| `AIUDITOR_ENTERPRISE_CONTEXT` | When truthy, public rules use their packaged `binding_action` (deny/hold) again instead of harness flags. |
| `enterprise_context` on `ReviewEnvelope` | Optional caller-supplied roles, RBAC category grants, corporate deny rules, JIT categories, and ticket permissions. Applied only when `AIUDITOR_ENTERPRISE_CONTEXT` is truthy. |
| `AI_SERVICE_URL` / `AIUDITOR_AI_SERVICE_URL` | ai-service base URL for model review. |
| `AIUDITOR_AI_SERVICE_TOKEN` | Bearer token (minimum 32 characters) for ai-service. |
| `AIUDITOR_REVIEW_MODEL_CONFIG_VERSION` | Recorded on each review for replay key versioning. |

## Replay and ai-service contract

- AIuditor stores findings keyed by tenant, body digest, locality, and version metadata in the normal SQL persist layer.
- Each cache entry keeps a fresh `upstream_request_id` for ai-service; expired rows are never replayed without findings.
- ai-service may omit `result` on idempotent replay; AIuditor serves cached findings for repeated conductor calls with the same body.
- Sent `triggered` categories must match reviewer `findings`; incomplete responses are treated as `unavailable`.

## Events

`aiuditor.review.rules_only.v1` carries `reason`, `review_class`, `request_id`, version fields, `outcome` (`deny` or `allow_flagged`), category identifiers in `triggered_categories`, and opaque `subject` identifiers—never prompt text. Wire validation uses the controlplane-events v0.1.13 schema bundled with AIuditor. The installed wheel, API and Core all use controlplane-events v0.1.2 without metadata overrides.

## Enterprise policy context (optional)

Design: [enterprise context](https://github.com/hyperme-sh/docs/blob/main/design/aiuditor-content-review.md#enterprise-context-optional).

When the deployment sets `AIUDITOR_ENTERPRISE_CONTEXT`, trusted callers may attach `enterprise_context` on `ReviewEnvelope` with:

- `roles` and `category_roles` (category → directory roles that permit the concern)
- `corporate_policy` (`deny` entries per category → `blocked_by_policy` outcome)
- `jit_categories` (categories that become a `jit_approval_required` harness flag) The approval flag ID is stable across retries and distinct for each source flag.
- `ticket` (`ticket_id` plus permitted categories → `allowed_by_ticket` outcome)

`ReviewVerdict` may include `enterprise_outcome` (`permitted_by_role`, `allowed_by_ticket`, `jit_approval_required`, or `blocked_by_policy`) and, for tickets, `ticket_id`. If `enterprise_context` is omitted, harness flags and binding blocks behave as they do outside enterprise mode. Enterprise grants never lift access-control or route-policy denials, built-in blocks, or binding public rule outcomes.

## Conductor compatibility

[hyperme-sh/conductor#157](https://github.com/hyperme-sh/conductor/pull/157) landed on Conductor
`main` (`5f955b3f`): production Conductor accepts review `flags` and ignores unknown
verdict fields. Deploy that Conductor version or newer before setting
`AIUDITOR_CONTENT_REVIEW_MODE` to `enabled`. Conductor does not populate `lease_id`
on `ReviewEnvelope`; AIuditor keeps the field optional. Production Conductor uses a
synchronous review budget (six seconds by default). AIuditor caps
`AIUDITOR_REVIEW_DEADLINE_SECONDS` below that budget minus one second for verdict
serialization; startup rejects larger values. With content review **off**, responses
omit `flags`. Routing semantics (`allow`, `deny`, `reroute`, `route`) are unchanged.

When reviewer input is truncated, a single trigger window cannot clear a category with additional matches outside that window. Reporting and detection requests are assessed separately from unrelated sentences while explicit follow-up requests for the material still block.

Reviewer I/O runs outside the owner transaction. Rules-only notices open a short transaction for outbox publication. The CSAM matcher recognizes both the acronym and its expanded form.

Cache reads and writes use the synchronous owner session when scoped, otherwise a short-lived synchronous session. They never borrow the async request session.

Named material terms accept punctuation between words while retaining original offsets for reporting context.

Blocking reviewer categories also check punctuation-separated words alongside original and compact text.

Repeated triggers fully visible in the initial reviewer segments remain eligible for clearance. Only the current upstream request can release its single-flight reservation.

In enabled mode, an unresolved blocking category denies the request even when the model returns a clear for incomplete context. Follow-up material references include demonstratives.

Reviewer coverage uses the same normalized variants as detection, with supplemental excerpts anchored in the original normalized text.

## Fallback reuse and monitoring

The `rules-only:v2` cache namespace excludes earlier decisions in all review classes. Timeouts, unavailable responses and refusals share the same ten-minute reuse window as completed findings. On a cache hit, AIuditor reapplies the current policy and category-specific fallback to the request. No provider diagnostic text is persisted. A deterministic-only response follows the rules-only path and is never cached as a refusal. The configured deadline bounds the entire upstream await, including stalled response bodies.

The service Prometheus listener exposes these series for each review class. Labels contain only service-defined metadata. No body, matched text, user, tenant, ticket, request identifier or provider diagnostic is a label.

| Series | Meaning |
| --- | --- |
| `aiuditor_review_filter_total` | Evaluations by action, effective sensitivity and pack revision |
| `aiuditor_review_matches_total` | Matched categories before reuse |
| `aiuditor_review_filter_failures_total` | Filter errors and timeouts before maximum-sensitivity evaluation, also logged as `content_review_filter_failed` |
| `aiuditor_review_upstream_total` | Calls by outcome, including timeout and refusal |
| `aiuditor_review_model_calls_total` | Model attempts reported by ai-service, excluding cache hits |
| `aiuditor_review_reuse_total` | Replayed decisions and fallbacks by stored status |
| `aiuditor_review_rules_only_total` | Committed notices by outcome |
| `aiuditor_review_upstream_seconds` | Reviewer latency histogram for shadow deadline sizing |

For the share forwarded by the filter, divide the rate of escalations by the rate of all filter evaluations for the same review class, sensitivity and pack revision. Reuse and rules-only mode can reduce the number of actual model calls.

```promql
sum by (review_class, sensitivity, pack_revision) (rate(aiuditor_review_filter_total{action="escalate"}[5m]))
/
sum by (review_class, sensitivity, pack_revision) (rate(aiuditor_review_filter_total[5m]))
```

Concurrent waiters share a deterministic-only reason only during the active call. Each fallback produces its own notice, and a later request can seek a funded reviewer again. For long inputs the reviewer receives blocking trigger passages before advisory ones, with remaining space for recent user and tool context under the existing estimated token budget.

## Verification on enabled reviews

[Verification requirements](https://github.com/hyperme-sh/docs/blob/main/design/aiuditor-content-review.md)
apply to flags remaining after enterprise policy, including rules-only and reused
reviews. Personal data export requires verified identity. Credential exfiltration,
authorization bypass and malware intrusion also require current `security_research`
permission. Missing, unavailable, expired or mismatched proof denies a gated request.
Other flags need no verification. CSAM and credible self-harm blocks remain binding.

The Conductor service credential binds the tenant only. For remote reviews the
outer Authorization and X-Auth-Session-Token headers are checked by Auth at
`AIUDITOR_AUTH_URL/auth/verification-context`. Only its tenant, member and subject
go to [Verification](https://github.com/hyperme-sh/verification/blob/main/docs/features/platform-status.md)
at `AIUDITOR_VERIFICATION_URL/internal/verification/platform-status`. In TEST
(`HYPERMESH_DEPLOYMENT_TIER=test`), svc-aiuditor requests verification.status for
Verification using AIUDITOR_PRIVATE_KEY, KEYCLOAK_CLIENT_KEY_ID, KEYCLOAK_ISSUER
and KEYCLOAK_JWKS_URL. Acquisition, retry and status share 0.5 seconds. A failure
leaves gated content denied. Only outside TEST does the caller use
`AIUDITOR_VERIFICATION_PLATFORM_STATUS_TOKEN` in `X-Verification-Platform-Status-Token`.
Both origins require HTTPS. Neither X-User-ID nor nested request fields grant identity.
The model receives no account subject or verification status. Status is read anew
even when the model response is reused.

Current service-only Conductor requests lack a user session and therefore cannot
satisfy gated flags. Local reviews make no Auth or Verification calls. They require
a still-valid `LocalAssessment` on trusted request state supplied by local authentication.
Absent that integration they are unverified.

Only isolated TEST with `AIUDITOR_VERIFICATION_ENVIRONMENT=test` can convert a
sole malware block to a flag with both permissions. Leave this unset in production
while identity verification uses the Sumsub sandbox. Incomplete reviewer coverage
and unrelated denials are never eligible.

When content review is enabled, startup logs name each missing or invalid
remote HTTPS origin and warn if the platform status token is missing or blank.
They omit configuration values. These warnings do not stop local review.
Remote gated requests still require verified status.

Use bare HTTPS origins with no whitespace or control characters. An explicit
port must be between 1 and 65535. Shadow mode checks only the Auth origin.
Invalid origins leave the user unverified without interrupting unrelated reviews.

The standalone controlplane-service-tokens package supplies service authentication without changing the interactive Identity version.

## Lab and consult rollout

[Shared design](https://github.com/hyperme-sh/docs/blob/main/design/aiuditor-content-review.md).
Content review stays off by default. With content review enabled, set
`AIUDITOR_REVIEW_CASCADE_MODE` to `off` (default, baseline), `shadow` (baseline decides,
separate background internal evaluation), or `enabled` (lab decides). Set
`AIUDITOR_CONDUCTOR_REVIEW_TIMEOUT_SECONDS` to at least 10 (default 10).
The lab gets at most three seconds of the shared eight seconds. Configure both
role prompts in ai-service to consider turns in order, direction and implied meaning.
Confidence below 80, rising risk, CONTEXT.IMPLIED or CONTEXT.ESCALATION, or elevated
blocking risk requests one consult. Legacy findings are applied directly.

On Hypermesh hardware run the AIuditor privacy worker in a separate environment
with gliner2 and the [privacy model](https://huggingface.co/fastino/gliner2-privacy-filter-PII-multi)
already installed locally. Set AIUDITOR_GLINER2_MODEL to its absolute directory,
HF_HUB_OFFLINE=1 and AIUDITOR_GLINER2_SOCKET to the same private socket on both sides.

```sh
uvicorn aiuditor_service.content_review.privacy_worker:app --uds "$AIUDITOR_GLINER2_SOCKET" --no-access-log
```

Only eligible user and assistant text goes to this local detector. Secret patterns and
entity spans are combined before dispatch. Missing or failed detectors suppress the
consult. No conversation store is created. Refusal markers and final results use
the existing ten-minute reuse window. The optional conversation_id partitions
reuse and permits earlier turns only with a verified user. The consult uses
UUIDv5 of the lab request ID and "consult". Fixed consult_summary text is replayed
only for customer calls. An incomplete consult preserves the lab ruling and adds
consult_failed unless blocked.

Refusal screening accepts at most 32 messages and 32 KiB of serialized messages.
Larger inputs skip shadow and third-party review. Heuristics still see the full body.
The bounded preflight uses one tenant-scoped lookup and skips shadow if it takes
more than 100 ms. A consult checks again before sending.

Refusal recording has a separate limit of 64 messages and 64 KiB per request
and 1,024 distinct refusal markers per tenant. On overflow one tenant-scoped
marker suppresses shadow and consult dispatch for the ten-minute reuse window.
Other tenants and deterministic screening remain unaffected.

Before either a customer or shadow consult, AIuditor scans every eligible turn
before assigning placeholders. An exact value detected in one turn receives the
same typed placeholder in earlier and later turns, even when repeated without
its password label or bearer prefix. Overlapping spans are replaced together,
with secrets taking precedence. Numbering skips literal placeholders in the
input. The mapping exists only while preparing that consult.
