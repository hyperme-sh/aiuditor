"""Lab-first review. Only a validated, questionable ruling can open a consult."""
from __future__ import annotations

import asyncio
import uuid
from datetime import UTC, datetime, timedelta

from aiuditor_service.routing_contracts import ConsultSummary

from . import consult_context
from .contracts import AiServiceReviewResponse, ReviewFinding, ReviewResult, StructuredResult
from .explanations import flag_for_category

BLOCKING = {'malware_intrusion', 'self_harm'}
ORDER = {'clear': 0, 'flag': 1, 'block': 2}
INSTRUCTIONS = ('Assess user and assistant turns in order. Consider earlier context, direction of risk '
                'and implied meaning. Return coded rulings, confidence and conversation direction only.')


def questionable(result):
    if not isinstance(result, StructuredResult):
        return False
    return result.conversation == 'rising' or any(
        item.confidence < 80 or item.reason_id in {'CONTEXT.IMPLIED', 'CONTEXT.ESCALATION'}
        or (item.category in BLOCKING and (item.decision != 'clear' or item.severity == 'high'))
        for item in result.rulings
    )


def validated(result, required, allowed, *, lab):
    if isinstance(result, StructuredResult):
        if result.unable_to_judge or (lab and 'unable_to_judge' in result.model_fields_set):
            return None
        items = result.rulings
    elif isinstance(result, ReviewResult):
        items = result.findings
        allowed = required
    else:
        return None
    findings = {item.category: item.decision for item in items}
    if not items or len(items) != len(findings) or not required <= findings.keys() <= allowed:
        return None
    if any(category not in BLOCKING and decision == 'block' for category, decision in findings.items()):
        return None
    return findings


def combined(lab, consult, complete):
    return {key: max(value, consult[key], key=ORDER.get) if key in BLOCKING or not complete else consult[key]
            for key, value in lab.items()}


def summary(decisions):
    if decisions is None:
        return ConsultSummary(result='incomplete', text='The additional review could not be completed.')
    category = max(decisions, key=lambda key: ORDER[decisions[key]])
    decision = decisions[category]
    text = 'This request was checked by an additional reviewer.'
    detail = flag_for_category(category)
    if decision != 'clear' and detail:
        text += ' ' + detail[1]
    return ConsultSummary(result=decision, text=text)


def decided(response, findings):
    result = ReviewResult(findings=[ReviewFinding(category=k, decision=v) for k, v in findings.items()])
    return response.model_copy(update={'result': result, 'reason': None})


async def run(call, state, envelope, review_input, deadline, request_id, subject, **kwargs):
    unavailable = AiServiceReviewResponse(request_id=request_id, status='unavailable')
    review_input['instructions'] = INSTRUCTIONS
    if consult_context.size(review_input) > 8000 or datetime.now(UTC) >= deadline:
        return unavailable, None, False
    lab = await call(
        state.caller, request_id=request_id, reviewer_role='lab', subject=subject,
        deadline_at=min(deadline, datetime.now(UTC) + timedelta(seconds=3)),
        review_input=review_input, **kwargs,
    )
    if lab.request_id != request_id:
        return unavailable, None, False
    if lab.status == 'refused':
        await consult_context.remember_refusal(state.store, subject.tenant_id, envelope)
    if lab.status != 'decided' or lab.result is None:
        return lab, None, False
    required = {item['category'] for item in review_input['triggered']}
    findings = validated(lab.result, required, (state._blocking | state._flagging) - {'csam'}, lab=True)
    if not findings:
        return unavailable, None, False
    direct = decided(lab, findings)
    if subject.local_only or envelope.event != 'review' or not questionable(lab.result):
        return direct, None, False
    dispatched = False
    failed_flag = 'block' not in findings.values()
    try:
        async with asyncio.timeout((deadline - datetime.now(UTC)).total_seconds()):
            payload, complete = await consult_context.package(envelope, subject, state.store, lab.result)
            if not payload or datetime.now(UTC) >= deadline:
                return direct, None, failed_flag
            consult_id = uuid.uuid5(request_id, 'consult')
            dispatched = True
            reply = await call(
                state.caller, request_id=consult_id, reviewer_role='consult', subject=subject,
                review_input=payload, deadline_at=deadline, **kwargs,
            )
            if reply.status == 'refused':
                await consult_context.remember_refusal(state.store, subject.tenant_id, envelope)
            if reply.request_id == consult_id and reply.status == 'decided' and datetime.now(UTC) < deadline:
                answers = validated(reply.result, set(findings), set(findings), lab=False)
                if answers:
                    final = combined(findings, answers, complete)
                    return decided(lab, final), summary(final), False
    except Exception:
        # Detector and provider exceptions may contain original text.
        pass
    return direct, summary(None) if dispatched else None, failed_flag
