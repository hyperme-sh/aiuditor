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


CONDUCTOR_REVIEW_TIMEOUT_ENV = 'AIUDITOR_CONDUCTOR_REVIEW_TIMEOUT_SECONDS'
REVIEW_DEADLINE_ENV = 'AIUDITOR_REVIEW_DEADLINE_SECONDS'
_DEFAULT_CONDUCTOR_TIMEOUT_SECONDS = 6.0
_DEFAULT_REVIEW_DEADLINE_SECONDS = 4.0
_REVIEW_DEADLINE_MARGIN_SECONDS = 1.0


def conductor_review_timeout_seconds() -> float:
    raw = (os.environ.get(CONDUCTOR_REVIEW_TIMEOUT_ENV) or str(_DEFAULT_CONDUCTOR_TIMEOUT_SECONDS)).strip()
    try:
        value = float(raw)
    except ValueError:
        value = _DEFAULT_CONDUCTOR_TIMEOUT_SECONDS
    return max(2.0, min(value, 30.0))


def review_deadline_cap_seconds() -> float:
    return max(1.0, conductor_review_timeout_seconds() - _REVIEW_DEADLINE_MARGIN_SECONDS)


def review_deadline_seconds() -> float:
    raw = (os.environ.get(REVIEW_DEADLINE_ENV) or str(_DEFAULT_REVIEW_DEADLINE_SECONDS)).strip()
    try:
        value = float(raw)
    except ValueError:
        value = _DEFAULT_REVIEW_DEADLINE_SECONDS
    return max(1.0, min(value, review_deadline_cap_seconds()))


def validate_review_deadline_config() -> None:
    """Fail fast when the review deadline cannot fit inside Conductor's synchronous budget."""

    raw = (os.environ.get(REVIEW_DEADLINE_ENV) or '').strip()
    if not raw:
        return
    try:
        requested = float(raw)
    except ValueError:
        raise ValueError(
            f'{REVIEW_DEADLINE_ENV} must be a number of seconds (got {raw!r})'
        ) from None
    cap = review_deadline_cap_seconds()
    if requested > cap:
        raise ValueError(
            f'{REVIEW_DEADLINE_ENV}={requested} exceeds the Conductor budget; use at most {cap} '
            f'(Conductor timeout {conductor_review_timeout_seconds()}s minus '
            f'{_REVIEW_DEADLINE_MARGIN_SECONDS}s for verdict serialization)'
        )