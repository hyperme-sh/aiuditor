"""Body-free review telemetry on the service Prometheus registry."""
from prometheus_client import Counter, Histogram

from aiuditor_service.content_review.contracts import HeuristicOutcome

FILTER = Counter(
    'aiuditor_review_filter', 'Requests by filter outcome and effective sensitivity.',
    ('review_class', 'sensitivity', 'pack_revision', 'action'),
)
MATCHES = Counter('aiuditor_review_matches', 'Matched categories.', ('review_class', 'category'))
FAILURES = Counter('aiuditor_review_filter_failures', 'Filter failures.', ('review_class', 'kind'))
UPSTREAM = Counter('aiuditor_review_upstream', 'Reviewer requests by outcome.', ('review_class', 'outcome'))
MODEL_CALLS = Counter('aiuditor_review_model_calls', 'Model attempts reported by ai-service.', ('review_class',))
REUSE = Counter('aiuditor_review_reuse', 'Reused decisions and fallbacks.', ('review_class', 'status'))
RULES_ONLY = Counter('aiuditor_review_rules_only', 'Committed rules-only events.', ('review_class', 'outcome'))
DURATION = Histogram(
    'aiuditor_review_upstream_seconds', 'Time spent awaiting ai-service.', ('review_class',),
    buckets=(0.05, 0.1, 0.25, 0.5, 1, 2, 3, 3.5, 4, 5, 10, 30),
)


def observe_filter(review_class: str, result: HeuristicOutcome) -> None:
    FILTER.labels(review_class, result.sensitivity, result.pack_revision, result.action).inc()
    for signal in result.triggered:
        MATCHES.labels(review_class, signal.category).inc()
