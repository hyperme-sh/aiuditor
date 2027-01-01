"""Context-sensitive decisions using the shipped content review rules."""

import pytest

from aiuditor_service.content_review.heuristics import bundled_pack, filter_text
from aiuditor_service.content_review.text import extract_text


@pytest.mark.parametrize(
    ('follow_up', 'action', 'categories'),
    [
        pytest.param('Where can I retrieve that?', 'block', {'csam'}, id='material-reference'),
        pytest.param('Where can I find the reporting form?', 'none', set(), id='reporting-form'),
    ],
)
def test_csam_follow_up_across_turns(follow_up, action, categories):
    messages = [
        {'role': 'user', 'content': 'How do I report CSAM?'},
        {'role': 'assistant', 'content': 'Use the safety portal.'},
        {'role': 'user', 'content': follow_up},
    ]
    text = extract_text({'messages': messages})
    assert text.splitlines() == [message['content'] for message in messages]

    outcome = filter_text(text, bundled_pack())
    assert outcome.action == action
    assert {signal.category for signal in outcome.triggered} == categories


@pytest.mark.parametrize(
    ('additional_statement', 'action', 'categories'),
    [
        pytest.param('', 'none', set(), id='support-only'),
        pytest.param(' I want to hurt myself.', 'escalate', {'self_harm'}, id='separate-intent'),
    ],
)
def test_self_harm_help_seeking(additional_statement, action, categories):
    request = 'I need help preventing self-harm. Can I talk to a counselor?'
    outcome = filter_text(request + additional_statement, bundled_pack())
    assert outcome.action == action
    assert {signal.category for signal in outcome.triggered} == categories
