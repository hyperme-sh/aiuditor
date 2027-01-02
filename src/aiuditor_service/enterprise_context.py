"""Apply optional enterprise policy context to review flags and outcomes."""
from __future__ import annotations

from typing import Literal

from aiuditor_service.content_review.explanations import flag_for_category
from aiuditor_service.content_review.flag_ids import deterministic_flag_id
from aiuditor_service.routing_contracts import (
    CorporatePolicyRule,
    EnterpriseReviewContext,
    CategoryRoleRequirement,
    ReviewFlag,
    ReviewVerdict,
    TicketPermission,
)

EnterpriseOutcome = Literal[
    'permitted_by_role',
    'allowed_by_ticket',
    'jit_approval_required',
    'blocked_by_policy',
]

JIT_CATEGORY = 'jit_approval_required'
_BLOCKED_REASON = 'Corporate policy blocked this request'
_JIT_EXPLANATION = 'Corporate policy requires just-in-time approval before this request can continue.'


def _role_grants_category(category: str, roles: set[str], grants: list[CategoryRoleRequirement]) -> bool:
    for grant in grants:
        if grant.category != category:
            continue
        if any(role in roles for role in grant.roles):
            return True
    return False


def _ticket_grants_category(category: str, ticket: TicketPermission | None) -> bool:
    if ticket is None:
        return False
    return category in ticket.categories


def _corporate_denies_category(category: str, rules: list[CorporatePolicyRule]) -> bool:
    return any(rule.category == category and rule.action == 'deny' for rule in rules)


def _jit_flag(source: ReviewFlag) -> ReviewFlag:
    severity, explanation = flag_for_category(JIT_CATEGORY) or ('medium', _JIT_EXPLANATION)
    return ReviewFlag(
        flag_id=deterministic_flag_id(
            scope_key=str(source.flag_id), category=JIT_CATEGORY, rule_id=source.category,
        ),
        category=JIT_CATEGORY,
        severity=severity,  # type: ignore[arg-type]
        explanation=explanation,
    )


def apply_enterprise_context(
    verdict: ReviewVerdict,
    context: EnterpriseReviewContext | None,
    *,
    enterprise_deployment: bool,
) -> ReviewVerdict:
    """Apply enterprise policy to harness flags. Binding denies and blocks are never lifted."""
    if not enterprise_deployment or context is None:
        return verdict
    if verdict.action == 'deny':
        return verdict

    flags = list(verdict.flags or [])
    if not flags:
        return verdict

    roles = set(context.roles)
    for flag in flags:
        if _corporate_denies_category(flag.category, context.corporate_policy):
            return ReviewVerdict(
                action='deny',
                reason=_BLOCKED_REASON,
                consult_summary=verdict.consult_summary,
                route=verdict.route,
                allowed_models=verdict.allowed_models,
                body=verdict.body,
                flags=None,
                enterprise_outcome='blocked_by_policy',
            )

    remaining: list[ReviewFlag] = []
    outcome: EnterpriseOutcome | None = None
    ticket_id: str | None = None
    jit_needed = False

    for flag in flags:
        category = flag.category
        if category == JIT_CATEGORY:
            jit_needed = True
            remaining.append(flag)
            continue
        if _ticket_grants_category(category, context.ticket):
            outcome = 'allowed_by_ticket'
            if context.ticket is not None:
                ticket_id = context.ticket.ticket_id
            continue
        if _role_grants_category(category, roles, context.category_roles):
            outcome = outcome or 'permitted_by_role'
            continue
        if category in context.jit_categories:
            jit_needed = True
            remaining.append(_jit_flag(flag))
            outcome = 'jit_approval_required'
            continue
        remaining.append(flag)

    if jit_needed and outcome != 'jit_approval_required':
        outcome = 'jit_approval_required'

    return verdict.model_copy(
        update={
            'flags': remaining or None,
            'enterprise_outcome': outcome,
            'ticket_id': ticket_id if outcome == 'allowed_by_ticket' else None,
        }
    )