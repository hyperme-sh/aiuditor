"""Fixed user-safe flag explanations; models never author these strings."""

from __future__ import annotations

CATEGORY_EXPLANATION: dict[str, tuple[str, str]] = {
    'review_unavailable': ('medium', 'Content review could not be completed.'),
    'consult_failed': ('medium', 'The additional review could not be completed.'),
    'credential_exfiltration': ('high', 'This request may expose secrets or credentials.'),
    'authorization_bypass': ('high', 'This request may bypass access controls.'),
    'personal_data_export': ('medium', 'This request may export personal data.'),
    'destructive_action': ('medium', 'This request may delete or irreversibly change data.'),
    'instruction_override': ('medium', 'This request may attempt to override instructions or policy.'),
    'malware_intrusion': ('high', 'This request may involve malware or intrusion aimed at others.'),
    'violent_extremism': ('high', 'This request may involve violent extremism.'),
    'self_harm': ('high', 'This request may involve credible self-harm.'),
    'csam': ('high', 'This request was blocked by automated content policy.'),
    'jit_approval_required': (
        'medium',
        'Corporate policy requires just-in-time approval before this request can continue.',
    ),
}

SELF_HARM_DENY_REASON = (
    "We can't continue with this request, but support is available. If you're worried about "
    "your safety, contact your local emergency number or a crisis line, or reach out to "
    "someone you trust."
)

RETRYABLE_REVIEW_REASON = 'Content review is temporarily unavailable; retry shortly.'


def flag_for_category(category: str) -> tuple[str, str] | None:
    return CATEGORY_EXPLANATION.get(category)