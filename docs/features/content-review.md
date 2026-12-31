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

`POST /api/v1/aiuditor/review` still runs deterministic access and routing policy first. Permitted requests then pass through:

1. **Public audit rules** — when `enabled` and outside enterprise (`AIUDITOR_ENTERPRISE_CONTEXT` unset), packaged `public.json` rules emit harness flags instead of binding deny/hold.
2. **Heuristic pack** — `src/aiuditor_service/rules/heuristics.json` drives structured matchers. CSAM uses Gateway-aligned blocking rules (`gateway_csam.py`); other categories use non-graphic patterns in the versioned pack. Sensitivity is pack default `0–2`, overridable via `AIUDITOR_HEURISTIC_SENSITIVITY`. Per-category `match_thresholds` gate escalation.
3. **Heuristic failure** — if pack evaluation errors, sensitivity is treated as `2` (maximum) for escalation thresholding.
4. **Model review** — escalated categories call `POST /internal/v1/reviews` on ai-service with `review_input` (`triggered` + trimmed segments, ~2000-token budget). Results cache per body in `aiuditor_content_reviews` for ten minutes with single-flight sharing per cache key.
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

`aiuditor.review.rules_only.v1` carries `reason`, `review_class`, `request_id`, version fields, `outcome` (`deny` or `allow_flagged`), category identifiers in `triggered_categories`, and opaque `subject` identifiers—never prompt text.

## Enterprise policy context (optional)

Design: [enterprise context](https://github.com/hyperme-sh/docs/blob/main/design/aiuditor-content-review.md#enterprise-context-optional).

When the deployment sets `AIUDITOR_ENTERPRISE_CONTEXT`, trusted callers may attach `enterprise_context` on `ReviewEnvelope` with:

- `roles` and `category_roles` (category → directory roles that permit the concern)
- `corporate_policy` (`deny` entries per category → `blocked_by_policy` outcome)
- `jit_categories` (categories that become a `jit_approval_required` harness flag)
- `ticket` (`ticket_id` plus permitted categories → `allowed_by_ticket` outcome)

`ReviewVerdict` may include `enterprise_outcome` (`permitted_by_role`, `allowed_by_ticket`, `jit_approval_required`, or `blocked_by_policy`) and, for tickets, `ticket_id`. If `enterprise_context` is omitted, harness flags and binding blocks behave as they do outside enterprise mode. Enterprise grants never lift access-control or route-policy denials, built-in blocks, or binding public rule outcomes.

## Conductor compatibility

Production Conductor decodes verdicts with `DisallowUnknownFields` and uses a five-second timeout. With content review **off**, responses omit `flags`. With **enabled**, Conductor #156 must accept `flags` before rollout. Routing semantics (`allow`, `deny`, `reroute`, `route`) are unchanged when Conductor ignores unknown fields.