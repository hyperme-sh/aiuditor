"""Validation for deployment-approved channels and observed image references."""
import os
import re

from aiuditor_service.service_channels import document, reference

LEGACY = re.compile(r'[a-z0-9][a-z0-9._:/-]*@sha256:[0-9a-f]{64}')


def runtime_image(value, *, legacy=False):
    # Reviewed historical targets may still identify immutable images.
    if legacy and isinstance(value, str) and LEGACY.fullmatch(value):
        return value
    raw = os.environ.get('AIUDITOR_RUNTIME_IMAGE_REPOSITORIES', '[]')
    if len(raw) > 65536:
        raise ValueError('Runtime repository policy is unavailable')
    repositories = document(raw)
    if (not isinstance(repositories, list) or not 1 <= len(repositories) <= 32
            or any(not isinstance(item, str) for item in repositories)
            or len(set(repositories)) != len(repositories)):
        raise ValueError('Runtime repository policy is unavailable')
    for repository in repositories:
        reference(repository + ":test", repository)
    for repository in repositories:
        try:
            return reference(value, repository)
        except ValueError:
            continue
    raise ValueError('Runtime image must use an approved repository and explicit tag')


def observed_image_ref(value, *, allow_bare_digest=False):
    """Validate an observation recorded by the authenticated measurement owner."""
    if LEGACY.fullmatch(value) or (allow_bare_digest and re.fullmatch(r"sha256:[a-f0-9]{64}", value)):
        return value
    return reference(value, value.rpartition(":")[0])



def measurement_for_storage(value):
    """Retain the canonical key used by stored reports and versioned events."""
    return {("image_digest" if key == "image_ref" else key): item for key, item in value.items()}
