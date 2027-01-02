"""Run separately on Hypermesh hardware behind a private Unix socket."""
import os
from functools import lru_cache
from pathlib import Path

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

from .privacy import Detection, Span, TYPES

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)


@lru_cache(maxsize=1)
def _model():
    from gliner2 import GLiNER2  # Installed only in the privacy worker.

    directory = Path(os.environ['AIUDITOR_GLINER2_MODEL'])
    if not directory.is_absolute() or not directory.is_dir():
        raise RuntimeError('Invalid AIUDITOR_GLINER2_MODEL directory')
    return GLiNER2.from_pretrained(str(directory))


class Document(BaseModel):
    text: str = Field(min_length=1, max_length=8000)


@app.post('/detect')
def detect(document: Document) -> Detection:
    text = document.text
    spans = []
    try:
        model = _model()
        # Overlap short windows to cover entities crossing a boundary.
        for offset in range(0, len(text), 256):
            chunk = text[offset:offset + 384]
            entities = model.extract_entities(chunk, list(TYPES), include_spans=True)['entities']
            for label, matches in entities.items():
                for match in matches:
                    start, end = match['start'], match['end']
                    if not 0 <= start < end <= len(chunk) or chunk[start:end] != match['text']:
                        raise ValueError('Invalid offsets')
                    spans.append(Span(start=offset + start, end=offset + end, kind=TYPES[label]))
    except Exception:
        raise HTTPException(503, 'Privacy scan unavailable') from None
    return Detection(length=len(text), spans=spans)
