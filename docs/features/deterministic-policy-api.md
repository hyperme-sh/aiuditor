# Deterministic policy API for ai-service

Parent roadmap: [hyperme-sh/ai-service#19](https://github.com/hyperme-sh/ai-service/issues/19) (HM-046).

Cross-service design: [hyperme-sh/docs `design/ai-service.md`](https://github.com/hyperme-sh/docs/blob/main/design/ai-service.md).

## Purpose

`POST /api/v1/aiuditor/deterministic-policy` answers whether a tenant may proceed under **deterministic** policy only: packaged audit rules, explicit allow/hold/deny policies, and routing constraints. ai-service reads this before `decision.*` platform classes run a model. The route never calls ai-service or a model, so it cannot loop or spend review tokens.

Conductor continues to use `POST /api/v1/aiuditor/review` with its dedicated credential (see [conductor-review](../conductor-review.md)). HM-045 content review on that path is unchanged.

## Authentication

| Setting | Meaning |
| --- | --- |
| `AIUDITOR_AI_SERVICE_READER_TOKEN` | `X-Internal-Token` for ai-service only (minimum 32 ASCII characters). Do not reuse `AIUDITOR_CONDUCTOR_TOKEN`, `AIUDITOR_AI_SERVICE_TOKEN` (AIuditor→ai-service), or `AIUDITOR_INTERNAL_TOKEN`. |
| `AIUDITOR_AI_SERVICE_READER_TENANT_ID` | Platform tenant bound to the reader credential (ai-service caller identity). |

Headers:

- `X-Caller-Tenant-ID` must equal `AIUDITOR_AI_SERVICE_READER_TENANT_ID`.
- `X-Tenant-ID` and `subject.tenant_id` name the tenant whose policy is evaluated.

Deploy the token and tenant binding through FyberLabs/infra before enabling decision classes ([infra R57](https://github.com/FyberLabs/infra/blob/main/AGENTS.md#r57-cross-repo-pr-ordering-and-feature-to-pr-shapes)).

## Request

| Field | Meaning |
| --- | --- |
| `purpose` | `renter`, `ir`, or `service` |
| `prompt_class` | Class selector (for example Conductor `job_class`) |
| `connection_id` | Optional connection scope for policy selection |
| `subject.tenant_id` | Tenant under review |
| `subject.local_only` | When true, only `local` candidates may remain |
| `candidates` | Optional model list to filter (may be empty to return static routing constraints only) |
| `event` | `review` or `upstream_refusal` |
| `refusal` | Required for `upstream_refusal`; refused model must not appear in `candidates` |

## Response

| Field | Meaning |
| --- | --- |
| `action` | `allow`, `deny`, `hold`, or `reroute` |
| `reason` | Operator-safe explanation (no prompt content) |
| `route` | Remaining allow/deny selectors after candidate filtering |
| `permitted_models` | Model IDs still allowed when candidates were supplied |
| `allow_external_reroute` | Whether a remote reroute after upstream refusal is permitted |
| `avoid_providers` | Providers blocked by routing policy |
| `locality.require_local` | Mirrors `subject.local_only` |
| `policy_id` | Winning allow/hold/deny policy when one matched |

A `deny` or `hold` action ends the ai-service decision without a model call. When audit rule configuration cannot be loaded, AIuditor returns HTTP `503` and the caller must not proceed to a model.

## Logging

Structured `deterministic_policy` log lines include subject tenant id, policy id, and locality flag only (no caller-supplied strings).