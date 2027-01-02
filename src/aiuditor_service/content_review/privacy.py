"""Ephemeral redaction on the same machine, before any consult dispatch."""
from __future__ import annotations

import asyncio
import os
import re
from collections import Counter

import httpx
from pydantic import BaseModel, ConfigDict, Field

LABELS = {
    'SECRET': 'password secret api_key access_token recovery_code',
    'NAME': 'person full_name first_name middle_name last_name username',
    'EMAIL': 'email',
    'PHONE': 'phone_number',
    'ADDRESS': 'address street_address postal_code',
    'GOV_ID': 'government_id national_id_number passport_number drivers_license_number license_number tax_id tax_number',
    'CARD': 'payment_card card_number card_expiry card_cvv bank_account account_number iban',
    'IP': 'ip_address',
}
TYPES = {label: kind for kind, labels in LABELS.items() for label in labels.split()}

# Detection is independent of the escalation heuristics. Scan intact messages
# before trimming so a budget boundary cannot split a credential.
_PATTERNS = [
    r'-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\Z)',
    r'''(?:api[_ -]?key|token|password|passwd|pwd|secret|accountkey|signature|sig|connectionstring)["']?\s*[:=]\s*(?:"[^"]*"|'[^']*'|[^\s]+)''',
    r'\b(?:bearer|basic)\s+\S+',
    r'\b(?:sk-|gh[pousr]_|github_pat_|AKIA|xox[baprs]-|AIza)[\w.-]+',
    r'\beyJ[\w-]+\.[\w-]+\.[\w-]+',
    r'\b[a-z][a-z0-9+.-]*://[^\s/]*@[^\s]+',
    r'\b(?:Server|Data Source|DefaultEndpointsProtocol|Host)\s*=[^\n]+',
]


class Span(BaseModel):
    model_config = ConfigDict(strict=True, extra='forbid')
    start: int = Field(ge=0)
    end: int = Field(gt=0)
    kind: str


def secrets(text: str) -> list[Span]:
    return [Span(start=m.start(), end=m.end(), kind='SECRET')
            for pattern in _PATTERNS for m in re.finditer(pattern, text, re.I)]


class Detection(BaseModel):
    model_config = ConfigDict(strict=True, extra='forbid')
    length: int
    spans: list[Span]


async def gliner(text: str) -> list[Span]:
    path = os.getenv('AIUDITOR_GLINER2_SOCKET', '')
    if not path.startswith('/'):
        raise ValueError('Missing AIUDITOR_GLINER2_SOCKET')
    async with httpx.AsyncClient(transport=httpx.AsyncHTTPTransport(uds=path), trust_env=False) as client:
        response = await client.post('http://localhost/detect', json={'text': text})
        response.raise_for_status()
        result = Detection.model_validate_json(response.content)
    if result.length != len(text):
        raise ValueError('Partial privacy scan')
    return result.spans


def union(text: str, spans: list[Span]) -> list[Span]:
    merged: list[Span] = []
    for item in sorted(spans, key=lambda s: (s.start, -s.end)):
        if item.kind not in LABELS or not item.start < item.end <= len(text):
            raise ValueError('Invalid privacy span')
        if merged and item.start < merged[-1].end:
            merged[-1].end = max(merged[-1].end, item.end)
            if item.kind == 'SECRET':
                merged[-1].kind = 'SECRET'
        else:
            merged.append(item.model_copy())
    return merged


async def redact(segments: list[dict]) -> list[dict]:
    replacements = {}
    counts = Counter()
    clean = []
    for segment in segments:
        text = segment['text']
        matches = await asyncio.to_thread(secrets, text)
        matches.extend(await gliner(text))
        cursor = 0
        pieces = []
        for span in union(text, matches):
            pieces.append(text[cursor:span.start])
            value = text[span.start:span.end]
            if value not in replacements:
                counts[span.kind] += 1
                replacements[value] = f'[{span.kind}_{counts[span.kind]}]'
            pieces.append(replacements[value])
            cursor = span.end
        pieces.append(text[cursor:])
        clean.append({'role': segment['role'], 'text': ''.join(pieces)})
    return clean
