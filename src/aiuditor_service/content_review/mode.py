"""Operator-controlled content review rollout modes."""
from __future__ import annotations

import os
from enum import Enum


class ContentReviewMode(str, Enum):
    OFF = 'off'
    SHADOW = 'shadow'
    ENABLED = 'enabled'


def content_review_mode() -> ContentReviewMode:
    raw = (os.environ.get('AIUDITOR_CONTENT_REVIEW_MODE') or os.environ.get('AIUDITOR_CONTENT_REVIEW') or 'off').strip().lower()
    if raw in {'shadow', 'internal_evaluation', 'internal-evaluation'}:
        return ContentReviewMode.SHADOW
    if raw in {'on', 'enabled', 'true', '1', 'yes'}:
        return ContentReviewMode.ENABLED
    return ContentReviewMode.OFF


def exposes_flags(mode: ContentReviewMode | None = None) -> bool:
    return (mode or content_review_mode()) == ContentReviewMode.ENABLED


def runs_content_pipeline(mode: ContentReviewMode | None = None) -> bool:
    resolved = mode or content_review_mode()
    return resolved in {ContentReviewMode.SHADOW, ContentReviewMode.ENABLED}


def review_class_for_mode(mode: ContentReviewMode | None = None) -> str:
    resolved = mode or content_review_mode()
    if resolved == ContentReviewMode.SHADOW:
        return 'aiuditor.internal_evaluation'
    return 'aiuditor.review'


def review_deadline_seconds() -> float:
    raw = (os.environ.get('AIUDITOR_REVIEW_DEADLINE_SECONDS') or '4').strip()
    try:
        value = float(raw)
    except ValueError:
        value = 4.0
    return max(1.0, min(value, 30.0))