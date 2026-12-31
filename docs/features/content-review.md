# Content review (pre-v1)

Product design: [hyperme-sh/docs `design/aiuditor-content-review.md`](https://github.com/hyperme-sh/docs/blob/main/design/aiuditor-content-review.md).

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
5. **Rules-only fallback** — when no ai-service client is configured or ai-service returns `deterministic_only`, heuristics continue without charging review tokens and AIuditor emits `aiuditor.review.rules_only.v1`. Default-block categories (`csam`, `malware_intrusion`, `self_harm`) still **deny** when the heuristic pack determined the match without a filter failure. Blocking-category escalations after a heuristic evaluation failure continue with **flags** because they still need model confirmation.

Blocking reviewer categories that cannot complete (unavailable / incomplete) yield retryable `deny` when `enabled`. Prompt bodies are not logged or stored.

## Configuration

| Variable | Meaning |
| --- | --- |
| `AIUDITOR_CONTENT_REVIEW_MODE` | `off`, `shadow`, or `enabled`. |
| `AIUDITOR_HEURISTIC_SENSITIVITY` | Optional `0–2` override for pack sensitivity. |
| `AIUDITOR_REVIEW_DEADLINE_SECONDS` | Model reviewer deadline (default `4`, aligned with Conductor). |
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
