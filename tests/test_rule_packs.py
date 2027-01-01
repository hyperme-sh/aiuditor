import hashlib
import json
import os
import sys
import uuid
from pathlib import Path
import pytest
from fastapi import HTTPException
from pydantic import ValidationError
from aiuditor_service.rules import RulePack, constraints, public_pack
from aiuditor_service.rules import learning
from aiuditor_service.rules.learning import Feedback, propose, activate, read_feedback


def feedback(tenant, *, validation=10, reward=1, action='hold'):
    rows=[]
    for split,count in [('train',4),('validation',validation)]:
        for i in range(count):
            rows.append(Feedback(objective='audit_safety_rbac',review_id=uuid.uuid4(),tenant_id=tenant,
                source_sha256=hashlib.sha256(f'{split}:{i}'.encode()).hexdigest(),
                source='dream' if split=='train' else 'prompt_log',
                purpose='service',prompt_class='private_operation',action=action,
                reward=reward,propensity=1,split=split))
    return rows


_PUBLIC_CLASS_ACTIONS = {
    'credential_exfiltration': 'deny',
    'authorization_bypass': 'deny',
    'destructive_action': 'hold',
    'personal_data_export': 'hold',
}


def test_public_pack_contains_no_tenant_or_free_text():
    pack = public_pack()
    assert pack.audience == 'public' and pack.tenant_id is None
    for rule in pack.rules:
        assert rule.action == 'flag'
        assert rule.binding_action == _PUBLIC_CLASS_ACTIONS[rule.prompt_class]


@pytest.mark.parametrize(
    ('mode', 'enterprise', 'prompt_class'),
    [
        ('off', False, 'credential_exfiltration'),
        ('off', False, 'authorization_bypass'),
        ('off', False, 'destructive_action'),
        ('off', False, 'personal_data_export'),
        ('shadow', False, 'credential_exfiltration'),
        ('shadow', False, 'destructive_action'),
        ('off', True, 'credential_exfiltration'),
        ('off', True, 'destructive_action'),
        ('shadow', True, 'personal_data_export'),
    ],
)
def test_public_constraints_restore_binding_actions(mode, enterprise, prompt_class, monkeypatch):
    monkeypatch.setenv('AIUDITOR_CONTENT_REVIEW_MODE', mode)
    if enterprise:
        monkeypatch.setenv('AIUDITOR_ENTERPRISE_CONTEXT', 'on')
    tenant = uuid.uuid4()
    assert constraints(tenant, purpose='service', prompt_class=prompt_class) == {
        _PUBLIC_CLASS_ACTIONS[prompt_class]
    }


def test_public_constraints_expose_flags_only_when_enabled(monkeypatch):
    tenant = uuid.uuid4()
    monkeypatch.setenv('AIUDITOR_CONTENT_REVIEW_MODE', 'enabled')
    assert constraints(tenant, purpose='service', prompt_class='authorization_bypass') == {'flag'}
    monkeypatch.setenv('AIUDITOR_ENTERPRISE_CONTEXT', 'on')
    assert constraints(tenant, purpose='service', prompt_class='authorization_bypass') == {'deny'}


def test_private_rules_are_scoped_additive_and_configuration_failure_is_closed(tmp_path,monkeypatch):
    tenant=uuid.uuid4()
    monkeypatch.setenv('AIUDITOR_PRIVATE_RULES_DIR',str(tmp_path))
    with pytest.raises(HTTPException) as absent:
        constraints(tenant,purpose='service',prompt_class='anything')
    assert absent.value.status_code==503
    pack=RulePack(audience='private',tenant_id=tenant,revision=1,rules=[
        dict(id='local-business',prompt_class='private_operation',action='hold')])
    (tmp_path/f'{tenant}.json').write_text(pack.model_dump_json())
    assert constraints(tenant, purpose='service', prompt_class='private_operation') == {'hold'}
    assert constraints(tenant, purpose='service', prompt_class='authorization_bypass') == {'deny'}
    monkeypatch.setenv('AIUDITOR_CONTENT_REVIEW_MODE', 'enabled')
    assert constraints(tenant, purpose='service', prompt_class='authorization_bypass') == {'flag'}
    private_flag = RulePack(
        audience='private',
        tenant_id=tenant,
        revision=2,
        rules=[dict(id='private-flag', prompt_class='custom_review', action='flag')],
    )
    (tmp_path / f'{tenant}.json').write_text(private_flag.model_dump_json())
    assert constraints(tenant, purpose='service', prompt_class='custom_review') == {'flag'}
    (tmp_path/f'{tenant}.json').write_text(pack.model_copy(update={'tenant_id':uuid.uuid4()}).model_dump_json())
    with pytest.raises(HTTPException): constraints(tenant,purpose='service',prompt_class='anything')


def test_feedback_cannot_carry_bodies_or_rewards_outside_the_contract():
    row=feedback(uuid.uuid4())[0].model_dump()
    for change in [dict(prompt='private text'),dict(reward=float('nan')),dict(propensity=0),dict(action='allow'),dict(action='local_only'),dict(objective='routing_cost'),dict(objective='market_pricing')]:
        with pytest.raises(ValidationError): Feedback.model_validate(dict(row,**change))


def test_proposals_are_inert_and_activation_is_additive_and_idempotent(tmp_path):
    tenant=uuid.uuid4(); rows=feedback(tenant)
    proposal=propose(rows,tenant)
    assert proposal['eligible'] and not list(tmp_path.iterdir())
    pack=activate(rows,tenant,tmp_path)
    assert pack.audience=='private' and pack.revision==1
    assert activate(rows,tenant,tmp_path)==pack
    path=tmp_path/f'{tenant}.json'
    assert path.stat().st_mode & 0o077 == 0
    before=path.read_bytes()
    with pytest.raises(ValueError,match='replace'):
        activate(feedback(tenant,action='deny'),tenant,tmp_path)
    assert path.read_bytes()==before


@pytest.mark.parametrize('entry', ['pack', 'lock', 'directory'])
def test_activation_requires_real_rule_directory_and_files(tmp_path, entry):
    tenant = uuid.uuid4()
    directory = tmp_path / 'rules'
    outside = tmp_path / 'different-rules'
    outside.mkdir()
    marker = outside / 'marker'
    marker.write_text('sentinel')
    if entry == 'directory':
        directory.symlink_to(outside, target_is_directory=True)
    else:
        directory.mkdir()
        suffix = 'json' if entry == 'pack' else 'lock'
        (directory / f'{tenant}.{suffix}').symlink_to(marker)

    with pytest.raises(OSError):
        activate(feedback(tenant), tenant, directory)

    assert list(outside.iterdir()) == [marker]
    assert marker.read_text() == 'sentinel'


def test_activation_rejects_a_group_writable_directory(tmp_path):
    tenant = uuid.uuid4()
    tmp_path.chmod(0o770)
    with pytest.raises(ValueError, match='writable only by its owner'):
        activate(feedback(tenant), tenant, tmp_path)
    assert not list(tmp_path.iterdir())


def test_feedback_requires_a_regular_file(tmp_path):
    source = tmp_path / 'reviews.jsonl'
    source.write_text(feedback(uuid.uuid4())[0].model_dump_json() + '\n')
    assert len(read_feedback(source)) == 1
    alias = tmp_path / 'linked-reviews.jsonl'
    alias.symlink_to(source)
    with pytest.raises(OSError):
        read_feedback(alias)
    fifo = tmp_path / 'review-stream'
    os.mkfifo(fifo)
    with pytest.raises(ValueError, match='regular file'):
        read_feedback(fifo)


@pytest.mark.parametrize('argument', ['--feedback', '--output', '--activate-directory'])
def test_learning_cli_refuses_paths_outside_private_workspace(tmp_path, monkeypatch, argument):
    tenant = uuid.uuid4()
    rows = '\n'.join(row.model_dump_json() for row in feedback(tenant))
    workspace = tmp_path / 'workspace'
    workspace.mkdir()
    (workspace / 'reviews.jsonl').write_text(rows)
    outside = tmp_path / 'outside'
    outside.mkdir()
    (outside / 'reviews.jsonl').write_text(rows)
    (outside / 'rules').mkdir()
    (workspace / 'linked').symlink_to(outside, target_is_directory=True)
    monkeypatch.chdir(workspace)
    destination = '--activate-directory' if argument == '--activate-directory' else '--output'
    argv = ['learning', '--tenant', str(tenant), '--feedback', 'reviews.jsonl', destination, 'proposal.json']
    argv[argv.index(argument) + 1] = {
        '--feedback': 'linked/reviews.jsonl',
        '--output': 'linked/proposal.json',
        '--activate-directory': 'linked/rules',
    }[argument]
    monkeypatch.setattr(sys, 'argv', argv)

    with pytest.raises(SystemExit) as error:
        learning.main()
    assert error.value.code == 2
    assert not (workspace / 'proposal.json').exists()
    assert not (outside / 'proposal.json').exists()
    assert not list((outside / 'rules').iterdir())


def test_learning_cli_writes_a_proposal_inside_private_workspace(tmp_path, monkeypatch):
    tenant = uuid.uuid4()
    source = tmp_path / 'reviews.jsonl'
    source.write_text('\n'.join(row.model_dump_json() for row in feedback(tenant)))
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(sys, 'argv', [
        'learning', '--tenant', str(tenant), '--feedback', source.name, '--output', 'proposal.json',
    ])

    learning.main()

    proposal = json.loads((tmp_path / 'proposal.json').read_text())
    assert proposal['tenant_id'] == str(tenant)


@pytest.mark.parametrize('bad',['dream-validation','duplicate','foreign','negative','sparse'])
def test_learning_refuses_contamination_and_weak_validation(tmp_path,bad):
    tenant=uuid.uuid4();rows=feedback(tenant)
    if bad=='dream-validation': rows[-1]=rows[-1].model_copy(update={'source':'dream'})
    if bad=='duplicate': rows[-1]=rows[0]
    if bad=='foreign': rows[-1]=rows[-1].model_copy(update={'tenant_id':uuid.uuid4()})
    if bad=='negative': rows=feedback(tenant,reward=-1)
    if bad=='sparse': rows=feedback(tenant,validation=2)
    with pytest.raises(ValueError): activate(rows,tenant,tmp_path)
    assert not (tmp_path/f'{tenant}.json').exists()


def test_runtime_pack_constraints_intersect_tenant_policy(tmp_path, monkeypatch):
    monkeypatch.setenv('AIUDITOR_CONTENT_REVIEW_MODE', 'enabled')
    from test_routing_review import policy, envelope
    from aiuditor_service.routing_review import review, review_routing
    store,tenant,_=policy({'allow_external_reroute':True})
    pack=RulePack(audience='private',tenant_id=tenant,revision=1,rules=[
        dict(id='private-local',prompt_class='parse',action='hold')])
    (tmp_path/f'{tenant}.json').write_text(pack.model_dump_json())
    monkeypatch.setenv('AIUDITOR_PRIVATE_RULES_DIR',str(tmp_path))
    verdict=review(store,tenant,envelope())
    assert verdict.action=='deny' and verdict.route is None
    pack=pack.model_copy(update={'rules':[]})
    (tmp_path/f'{tenant}.json').write_text(pack.model_dump_json())
    from aiuditor_service.domain.models import ApprovalPolicyCreate
    from aiuditor_service.policies import put_policy
    put_policy(store, tenant, ApprovalPolicyCreate(purpose='renter', prompt_class='authorization_bypass', disposition='allow'))
    env=envelope()
    env.routing.job_class='authorization_bypass'
    routed, _, flags = review_routing(store, tenant, env)
    assert routed.action == 'allow'
    assert any(flag.category == 'authorization_bypass' for flag in flags)
    verdict = review(store, tenant, env)
    assert verdict.action == 'deny'
    assert 'Identity verification' in verdict.reason


def test_low_effective_sample_size_cannot_validate(tmp_path):
    tenant=uuid.uuid4();rows=feedback(tenant)
    rows[-1]=rows[-1].model_copy(update={'propensity':0.01})
    assert not propose(rows,tenant)['eligible']
    with pytest.raises(ValueError): activate(rows,tenant,tmp_path)
