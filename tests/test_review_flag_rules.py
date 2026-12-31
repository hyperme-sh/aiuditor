import uuid

import pytest
from aiuditor_service.rules import RulePack, review_flag_rules


def test_private_flag_rules_surface_on_review_path(tmp_path, monkeypatch):
    tenant = uuid.uuid4()
    monkeypatch.setenv('AIUDITOR_PRIVATE_RULES_DIR', str(tmp_path))
    monkeypatch.setenv('AIUDITOR_CONTENT_REVIEW_MODE', 'enabled')
    pack = RulePack(
        audience='private',
        tenant_id=tenant,
        revision=1,
        rules=[dict(id='tenant-flag', prompt_class='custom_review', action='flag')],
    )
    (tmp_path / f'{tenant}.json').write_text(pack.model_dump_json())
    rules = review_flag_rules(tenant, purpose='service', prompt_class='custom_review')
    assert [rule.id for rule in rules] == ['tenant-flag']