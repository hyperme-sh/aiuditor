"""Shared runtime channels and admission wire and stored hash shapes."""
import hashlib
import json
from pathlib import Path
import uuid

import pytest
from pydantic import ValidationError
from aiuditor_service import service_channels
from aiuditor_service.private_models.contracts import AdmissionTarget, SandboxEvidence, canonical_hash

VECTORS = json.loads(Path(__file__).with_name('service-reference-vectors.json').read_text())
REPOSITORY = VECTORS['repository']


@pytest.fixture(autouse=True)
def repository_policy(monkeypatch):
    monkeypatch.setenv('AIUDITOR_RUNTIME_IMAGE_REPOSITORIES', json.dumps([REPOSITORY]))


def target(**images):
    config = {'context_tokens': 4096, 'jinja': False, 'timeout_seconds': 120}
    return dict(revision_id=uuid.uuid4(), format='gguf', owner_sub='owner', class_id='agx-large',
                backend='cuda-jetson', runtime='nvidia', configuration=config,
                configuration_sha256=canonical_hash(config), manifest_sha256='a'*64,
                inspection_sha256='b'*64, file_sha256='c'*64, size_bytes=10, license='MIT', **images)


@pytest.mark.parametrize('image', VECTORS['accepted'])
def test_plane_wire_shape_preserves_channel_and_canonical_key(image):
    value = AdmissionTarget.model_validate(target(runtime_image_ref=image))
    assert value.runtime_image_ref == image
    assert value.model_dump()["runtime_image_ref"] == image
    stored = value.model_dump(mode="json", by_alias=True)
    assert stored["runtime_image_digest"] == image
    assert "runtime_image_ref" not in stored


@pytest.mark.parametrize('image', VECTORS['rejected'])
def test_new_reference_reuses_shared_refusals(image):
    with pytest.raises(ValueError):
        service_channels.reference(image, REPOSITORY)
    with pytest.raises(ValidationError):
        AdmissionTarget.model_validate(target(runtime_image_ref=image))


def test_unapproved_channel_is_refused():
    with pytest.raises(ValidationError):
        AdmissionTarget.model_validate(target(runtime_image_ref='evil.test/runtime:test'))


def test_stored_immutable_target_is_readable_without_accepting_it_for_new_admissions(monkeypatch):
    from aiuditor_service.private_models.routes import admission_image_to_wire

    monkeypatch.delenv("AIUDITOR_RUNTIME_IMAGE_REPOSITORIES", raising=False)
    image = "registry.example.com/runtime/model@sha256:" + "d" * 64
    stored = target(runtime_image_digest=image)
    wire = admission_image_to_wire(stored)
    assert wire["runtime_image_ref"] == stored["runtime_image_digest"] == image
    assert "runtime_image_digest" not in wire
    with pytest.raises(ValidationError):
        AdmissionTarget.model_validate(wire)
    with pytest.raises(ValidationError):
        AdmissionTarget.model_validate(target(runtime_image_ref=REPOSITORY + ":test"))


def test_ambiguous_or_missing_image_is_refused():
    for images in ({}, {"runtime_image": REPOSITORY + ":test"}, {"runtime_image_digest": REPOSITORY + ":test"},
                   {"runtime_image_ref": REPOSITORY + ":test", "runtime_image_digest": REPOSITORY + ":test"}):
        with pytest.raises(ValidationError):
            AdmissionTarget.model_validate(target(**images))


def test_sandbox_report_uses_the_new_wire_field():
    report = dict(target_sha256='a'*64, lab_job_id=uuid.uuid4(), lab_device_id=uuid.uuid4(),
                  observed_class_id='agx-large', file_sha256='b'*64, backend='cuda-jetson',
                  configuration_sha256='c'*64, soak_passed=True, egress_ok=True, egress_reason='isolated')
    wire = SandboxEvidence.model_validate(dict(report, runtime_image_ref=REPOSITORY + ":test"))
    assert wire.model_dump()["runtime_image_ref"] == REPOSITORY + ":test"
    assert wire.model_dump(by_alias=True)["runtime_image_digest"] == REPOSITORY + ":test"
    with pytest.raises(ValidationError):
        SandboxEvidence.model_validate(dict(report, runtime_image_digest=REPOSITORY + ":test"))


def test_shared_source_binding():
    source = json.loads(Path(__file__).with_name('service-channels-source.json').read_text())
    for path in (Path(service_channels.__file__), Path(__file__).with_name('service-reference-vectors.json')):
        assert hashlib.sha256(path.read_bytes()).hexdigest() == source['sha256'][path.name]


@pytest.mark.parametrize('policy', ['[]', '{}', '[null]', '["bad"]',
    '["'+REPOSITORY+'", "bad"]', '["'+REPOSITORY+'", "'+REPOSITORY+'"]'])
def test_invalid_repository_policy_fails_closed(monkeypatch, policy):
    monkeypatch.setenv('AIUDITOR_RUNTIME_IMAGE_REPOSITORIES', policy)
    with pytest.raises(ValidationError):
        AdmissionTarget.model_validate(target(runtime_image_ref=REPOSITORY+':test'))
