import hashlib
import importlib.util
import io
import json
from pathlib import Path
import urllib.error
from unittest.mock import patch

import pytest

spec = importlib.util.spec_from_file_location(
    'public_container', Path(__file__).parents[1] / 'scripts/check-public-container.py')
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


def digest(raw):
    return 'sha256:' + hashlib.sha256(raw).hexdigest()


@pytest.fixture
def registry():
    image_type = module.IMAGE_TYPES[0]
    children = {
        arch: json.dumps({'schemaVersion': 2, 'mediaType': image_type, 'fixture': arch}).encode()
        for arch in ('amd64', 'arm64')
    }
    platforms = {arch: digest(raw) for arch, raw in children.items()}
    index = {
        'schemaVersion': 2,
        'mediaType': module.INDEX_TYPES[0],
        'manifests': [
            {'platform': {'architecture': arch, 'os': 'linux'}, 'digest': sha, 'mediaType': image_type}
            for arch, sha in platforms.items()
        ],
    }
    return platforms, index, {platforms[arch]: raw for arch, raw in children.items()}


VERSION_TAG = 'v0.1.0'


def test_uses_anonymous_token_and_reads_both_qualified_manifests(monkeypatch, registry):
    monkeypatch.setenv('GH_TOKEN', 'fixture-publisher')
    platforms, index, children = registry
    raw_index = json.dumps(index).encode()
    requests = []

    def open_url(request, timeout):
        assert timeout == 30
        requests.append(request)
        if isinstance(request, str):
            assert 'scope=repository%3Aexample%2Fservice%2Fruntime%3Apull' in request
            return io.BytesIO(b'{"token":"anonymous-only"}')
        assert request.headers['Authorization'] == 'Bearer anonymous-only'
        reference = request.full_url.rsplit('/', 1)[-1]
        if reference == VERSION_TAG:
            assert request.headers['Accept'] == ', '.join(module.INDEX_TYPES)
            return io.BytesIO(raw_index)
        assert request.headers['Accept'] == ', '.join(module.IMAGE_TYPES)
        return io.BytesIO(children[reference])

    with patch.object(module.urllib.request, 'urlopen', side_effect=open_url):
        module.check('Example/Service', digest(raw_index), platforms, tag=VERSION_TAG)
    assert len(requests) == 4


@pytest.mark.parametrize('change', ['missing-arm64', 'duplicate', 'wrong-os', 'wrong-digest'])
def test_refuses_unqualified_index(change, registry):
    platforms, index, _ = registry
    entries = index['manifests']
    if change == 'missing-arm64':
        entries.pop()
    elif change == 'duplicate':
        entries.append(entries[0])
    elif change == 'wrong-os':
        entries[1]['platform']['os'] = 'windows'
    else:
        entries[1]['digest'] = entries[0]['digest']

    raw_index = json.dumps(index).encode()
    responses = [io.BytesIO(b'{"token":"anonymous-only"}'), io.BytesIO(raw_index)]
    with patch.object(module.urllib.request, 'urlopen', side_effect=responses):
        with pytest.raises(ValueError, match='exactly the qualified'):
            module.check('example/service', digest(raw_index), platforms, tag=VERSION_TAG)


@pytest.mark.parametrize('denied', ['token', VERSION_TAG, 'arm64'])
def test_refuses_private_registry_response(denied, registry):
    platforms, index, children = registry
    raw_index = json.dumps(index).encode()
    responses = {
        'token': b'{"token":"anonymous-only"}',
        VERSION_TAG: raw_index,
        **children,
    }
    refused = platforms[denied] if denied in platforms else denied

    def open_url(request, timeout):
        reference = 'token' if isinstance(request, str) else request.full_url.rsplit('/', 1)[-1]
        if reference == refused:
            raise urllib.error.HTTPError('https://ghcr.io', 401, 'denied', {}, None)
        return io.BytesIO(responses[reference])

    with patch.object(module.urllib.request, 'urlopen', side_effect=open_url):
        with pytest.raises(urllib.error.HTTPError):
            module.check('example/service', digest(raw_index), platforms, tag=VERSION_TAG)


def test_refuses_changed_platform_manifest_bytes(registry):
    platforms, index, children = registry
    raw_index = json.dumps(index).encode()
    responses = [io.BytesIO(data) for data in (
        b'{"token":"anonymous-only"}', raw_index, children[platforms['amd64']], b'{}')]
    with patch.object(module.urllib.request, 'urlopen', side_effect=responses):
        with pytest.raises(ValueError, match='Unexpected digest'):
            module.check('example/service', digest(raw_index), platforms, tag=VERSION_TAG)
