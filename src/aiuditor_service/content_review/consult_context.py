"""Select eligible text from this envelope only. Never use heuristic excerpts."""
import hashlib
import json
import uuid

from .contracts import AiServiceReviewResponse
from .privacy import redact


def size(payload):
    return len(json.dumps(payload, ensure_ascii=False, separators=(',', ':')))


def _messages(envelope):
    messages = envelope.request.body.get('messages')
    return messages if isinstance(messages, list) else []


def _plain(message):
    if not isinstance(message, dict) or message.get('role') not in ('user', 'assistant'):
        return None
    content = message.get('content')
    if isinstance(content, str):
        return content
    if isinstance(content, list) and all(
        isinstance(part, dict) and set(part) == {'type', 'text'}
        and part['type'] in ('text', 'input_text', 'output_text') and isinstance(part['text'], str)
        for part in content
    ):
        return ''.join(part['text'] for part in content)
    return None


def _key(tenant, text):
    return hashlib.sha256(f'refused:{tenant}:{text}'.encode()).hexdigest()


def remember_refusal(store, tenant, envelope):
    # Only opaque denial markers, with the same TTL as review reuse. Never
    # partition by caller-supplied conversation ID, lease or message role.
    for message in _messages(envelope):
        text = _plain(message)
        if text:
            request_id = uuid.uuid4()
            store.store_model_response(
                tenant_id=tenant, body_key=_key(tenant, text), upstream_request_id=request_id,
                response=AiServiceReviewResponse(request_id=request_id, status='refused'),
                policy_version='refusal', heuristic_version='-', prompt_version='-', model_config_version='-',
            )


def was_refused(store, tenant, envelope):
    return any(store.read(tenant, _key(tenant, text))
               for message in _messages(envelope) if (text := _plain(message)))


def eligible(envelope, subject, store):
    if subject.local_only or envelope.event != 'review':
        return []
    messages = _messages(envelope)
    current = max((i for i, m in enumerate(messages)
                   if isinstance(m, dict) and m.get('role') == 'user'), default=-1)
    if current < 0:
        return []
    history = subject.user_id and (envelope.conversation_id or '').strip()
    turns = []
    allowed = False
    for message in messages if history else messages[current:]:
        if not isinstance(message, dict) or message.get('role') not in ('user', 'assistant'):
            allowed = False
            continue
        text = _plain(message)
        if (not text or set(message) != {'role', 'content'}
                or store.read(subject.tenant_id, _key(subject.tenant_id, text))):
            allowed = False
            continue
        if message['role'] == 'user':
            turns.append([])
            allowed = True
        if allowed:
            turns[-1].append({'role': message['role'], 'text': text})
    if not turns or not _plain(messages[current]) or set(messages[current]) != {'role', 'content'}:
        return []
    if store.read(subject.tenant_id, _key(subject.tenant_id, _plain(messages[current]))):
        return []
    selected = []
    budget = 8000
    for turn in reversed(turns):
        length = sum(len(item['text']) for item in turn)
        if length > budget:
            break
        budget -= length
        selected[:0] = turn
    return selected


async def package(envelope, subject, store, result):
    segments = eligible(envelope, subject, store)
    if not segments:
        return None
    clean = await redact(segments)
    # Never forward provider-supplied codes as arbitrary text.
    lab = result.model_dump(exclude_none=True)
    for item in lab['rulings']:
        item['reason_id'] = 'CATEGORY.DEFAULT'
    payload = {
        'triggered': [item.category for item in result.rulings],
        'lab': lab, 'segments': clean,
        'instructions': 'Judge the redacted turns in order, including implied meaning and direction. '
                        'Return coded rulings only, or unable_to_judge if redaction prevents judgment.',
    }
    while clean and size(payload) > 8000:
        clean.pop(0)
        while clean and clean[0]['role'] != 'user':
            clean.pop(0)
    return payload if clean else None
