"""Select eligible text from this envelope only. Never use heuristic excerpts."""
import asyncio
import hashlib
import json
import logging

from .text import extract_text
from .privacy import redact


def size(payload):
    return len(json.dumps(payload, ensure_ascii=False, separators=(',', ':')))


def _messages(envelope, *, count=32, byte_limit=32_768):
    messages = envelope.request.body.get('messages')
    if not isinstance(messages, list) or len(messages) > count:
        return []
    # Stream the size check before concatenating parts or hashing text.
    remaining = byte_limit
    for chunk in json.JSONEncoder(ensure_ascii=False).iterencode(messages):
        if len(chunk) > remaining:
            return []
        remaining -= len(chunk.encode())
        if remaining < 0:
            return []
    return messages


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
    text = ' '.join(text.split())
    return hashlib.sha256(f'refused:{tenant}:{text}'.encode()).hexdigest()


def _message_keys(tenant, message):
    """Record individual text parts even when the full message is ineligible."""
    if not isinstance(message, dict) or message.get('role') not in ('user', 'assistant'):
        return set()
    content = message.get('content')
    if isinstance(content, str):
        return {_key(tenant, content)} if content else set()
    if not isinstance(content, list):
        return set()
    texts = []
    for part in content:
        text = part.get('text') if isinstance(part, dict) else part
        if isinstance(text, str) and text:
            texts.append(text)
    if not texts:
        return set()
    return {_key(tenant, value) for value in (*texts, ''.join(texts), ' '.join(texts))}


def _record(store, tenant, envelope):
    # Text outside messages (including tool schemas) cannot be reliably
    # attributed to a turn if later repackaged as a user prompt.
    body = envelope.request.body
    if (set(body) - {'messages', 'model', 'lease_id'}
            or any(not isinstance(body.get(key, ''), str) for key in ('model', 'lease_id'))):
        store.record_refusals(tenant, None)
        return
    messages = _messages(envelope, count=64, byte_limit=65_536)
    keys = set()
    for message in messages:
        # A refusal may include attachments or provider-specific fields that
        # cannot be attributed to a particular text part on later requests.
        # Never accept a partial set of keys for such a message.
        if not _plain(message) or set(message) != {'role', 'content'}:
            store.record_refusals(tenant, None)
            return
        keys.update(_message_keys(tenant, message))
        if len(keys) > 64:
            store.record_refusals(tenant, None)
            return
    store.record_refusals(tenant, keys or None)


async def remember_refusal(store, tenant, envelope):
    try:
        async with asyncio.timeout(0.1):
            await asyncio.to_thread(_record, store, tenant, envelope)
    except asyncio.CancelledError:
        store.suppress_consults(tenant)
        raise
    except Exception:
        store.suppress_consults(tenant)
        logging.getLogger(__name__).warning('Consults suppressed after refusal recording failure')


def _refused(store, tenant, messages):
    parts = [_message_keys(tenant, message) for message in messages]
    keys = set().union(*parts)
    if len(keys) > 64:
        return keys
    denied = store.refusal_keys(tenant, keys)
    # An ineligible part makes the whole outgoing message ineligible.
    for group in parts:
        if group & denied:
            denied.update(group)
    return denied


async def shadow_allowed(store, tenant, envelope):
    messages = _messages(envelope)
    if not messages:
        return False
    try:
        async with asyncio.timeout(0.1):
            return not await asyncio.to_thread(_refused, store, tenant, messages)
    except Exception:
        # Unavailable refusal history must never change the deciding verdict.
        return False


def eligible(envelope, subject, store):
    if subject.local_only or envelope.event != 'review':
        return []
    messages = _messages(envelope)
    current = max((i for i, m in enumerate(messages)
                   if isinstance(m, dict) and m.get('role') == 'user'), default=-1)
    if current < 0:
        return []
    denied = _refused(store, subject.tenant_id, messages)
    history = subject.user_id and (envelope.conversation_id or '').strip()
    turns = []
    allowed = False
    for message in messages if history else messages[current:]:
        if not isinstance(message, dict) or message.get('role') not in ('user', 'assistant'):
            allowed = False
            continue
        text = _plain(message)
        if (not text or set(message) != {'role', 'content'}
                or _key(subject.tenant_id, text) in denied):
            allowed = False
            continue
        if message['role'] == 'user':
            turns.append([])
            allowed = True
        if allowed:
            turns[-1].append({'role': message['role'], 'text': text})
    if not turns or not _plain(messages[current]) or set(messages[current]) != {'role', 'content'}:
        return []
    if _key(subject.tenant_id, _plain(messages[current])) in denied:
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
    segments = await asyncio.to_thread(eligible, envelope, subject, store)
    if not segments:
        return None, False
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
    # The lab can see tool, system and earlier text that the consult must not
    # receive. Without per-ruling provenance, require full source coverage
    # before allowing a third party to remove any existing flag.
    included = [{'role': item['role'], 'content': item['text']} for item in segments]
    complete = (len(clean) == len(segments)
                and extract_text({'messages': included}) == extract_text(envelope.request.body))
    return (payload if clean else None), complete
