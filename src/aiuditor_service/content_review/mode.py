"""Operator-controlled content review rollout modes."""
from __future__ import annotations

import math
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
_DEFAULT_CONDUCTOR_TIMEOUT_SECONDS = 10.0
_DEFAULT_REVIEW_DEADLINE_SECONDS = 8.0
_REVIEW_DEADLINE_MARGIN_SECONDS = 1.0


def cascade_mode() -> ContentReviewMode:
    return ContentReviewMode(os.getenv('AIUDITOR_REVIEW_CASCADE_MODE', 'off').strip().lower())


def _seconds(name: str, default: float) -> float:
    try:
        value = float(os.getenv(name, str(default)))
    except ValueError:
        raise ValueError(f'{name} must be a number of seconds') from None
    if not math.isfinite(value) or value <= 0:
        raise ValueError(f'{name} must be finite and positive')
    return value


def conductor_review_timeout_seconds() -> float:
    return _seconds(CONDUCTOR_REVIEW_TIMEOUT_ENV, _DEFAULT_CONDUCTOR_TIMEOUT_SECONDS)


def review_deadline_cap_seconds() -> float:
    return conductor_review_timeout_seconds() - _REVIEW_DEADLINE_MARGIN_SECONDS


def review_deadline_seconds() -> float:
    return _seconds(REVIEW_DEADLINE_ENV, _DEFAULT_REVIEW_DEADLINE_SECONDS)


def validate_review_deadline_config() -> None:
    try:
        mode = cascade_mode()
    except ValueError:
        raise ValueError('AIUDITOR_REVIEW_CASCADE_MODE must be off, shadow or enabled') from None
    requested = review_deadline_seconds()
    cap = review_deadline_cap_seconds()
    if mode != ContentReviewMode.OFF and conductor_review_timeout_seconds() < 10:
        raise ValueError(f'{CONDUCTOR_REVIEW_TIMEOUT_ENV} must be at least 10 for cascade')
    if mode == ContentReviewMode.OFF and REVIEW_DEADLINE_ENV not in os.environ:
        requested = 4
    if requested > cap:
        raise ValueError(f'{REVIEW_DEADLINE_ENV} exceeds the Conductor budget from {CONDUCTOR_REVIEW_TIMEOUT_ENV}')
