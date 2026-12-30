# Content review (pre-v1)

Product design: [hyperme-sh/docs `design/aiuditor-content-review.md`](https://github.com/hyperme-sh/docs/blob/main/design/aiuditor-content-review.md).

Cross-service API: [ai-service platform review API](https://github.com/hyperme-sh/ai-service/blob/main/docs/features/platform-review-api.md).

## Behavior

`POST /api/v1/aiuditor/review` still runs deterministic access and routing policy first. When `AIUDITOR_CONTENT_REVIEW` is enabled (default `on`), permitted requests then pass through:

1. **Public audit rules** — outside enterprise (`AIUDITOR_ENTERPRISE_CONTEXT` unset), the packaged `public.json` rules emit harness flags instead of binding deny/hold.
2. **Heuristic pack** — `src/aiuditor_service/rules/heuristics.json` scans extracted request text. `block` denies immediately for CSAM-shaped matches; `escalate` continues to the model reviewer.
3. **Model review** — when escalated, AIuditor calls `POST /internal/v1/reviews` on ai-service with structured `review_input` (`triggered` categories and text segments). Results are cached per body for ten minutes (see `ContentReviewStore`).
4. **Rules-only fallback** — when no ai-service client is configured or ai-service returns `deterministic_only`, heuristics continue without charging review tokens and AIuditor emits `aiuditor.review.rules_only.v1`.

Verdicts add optional `flags` (see `ReviewFlag` in OpenAPI). Prompt bodies are not logged or stored.

## Configuration

| Variable | Meaning |
| --- | --- |
| `AIUDITOR_CONTENT_REVIEW` | `off` disables heuristics and model review (routing-only). |
| `AIUDITOR_ENTERPRISE_CONTEXT` | When truthy, public rules use binding deny/hold again. |
| `AI_SERVICE_URL` / `AIUDITOR_AI_SERVICE_URL` | ai-service base URL for model review. |
| `AIUDITOR_AI_SERVICE_TOKEN` | Bearer token (minimum 32 characters) for ai-service. |
| `AIUDITOR_REVIEW_MODEL_CONFIG_VERSION` | Recorded on each review for replay key versioning. |

## Replay and ai-service contract

- AIuditor stores findings from the first successful `decided` response keyed by tenant, body digest, locality, and version metadata.
- ai-service omits `result` on idempotent replay; AIuditor serves cached findings for repeated conductor calls with the same body.
- Sent `triggered` categories must match reviewer `findings`; incomplete responses are treated as `unavailable` (retryable deny when blocking categories were escalated, otherwise heuristic flags).

## Events

`aiuditor.review.rules_only.v1` carries `reason`, `review_class`, `request_id`, version fields, and opaque `subject` identifiers—never prompt text.

## Conductor compatibility

Production Conductor decodes verdicts with `DisallowUnknownFields` and uses a five-second timeout. Adding `flags` breaks strict decoding until Conductor #156 ships; routing semantics (`allow`, `deny`, `reroute`, `route`) are unchanged when Conductor ignores unknown fields.