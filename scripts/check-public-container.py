"""Verify the public TEST index and both manifests without publisher credentials."""
import hashlib
import json
import os
import urllib.parse
import urllib.request


INDEX_TYPES = (
    'application/vnd.oci.image.index.v1+json',
    'application/vnd.docker.distribution.manifest.list.v2+json',
)
IMAGE_TYPES = (
    'application/vnd.oci.image.manifest.v1+json',
    'application/vnd.docker.distribution.manifest.v2+json',
)


def read_manifest(image, reference, token, types, expected_digest):
    request = urllib.request.Request(f'https://ghcr.io/v2/{image}/manifests/{reference}', headers={
        'Authorization': 'Bearer ' + token,
        'Accept': ', '.join(types),
    })
    with urllib.request.urlopen(request, timeout=30) as response:
        raw = response.read()
    if 'sha256:' + hashlib.sha256(raw).hexdigest() != expected_digest:
        raise ValueError(f'Unexpected digest for {image}:{reference}')
    manifest = json.loads(raw)
    if manifest.get('mediaType') not in types:
        raise ValueError(f'Unexpected manifest type for {image}:{reference}')
    return manifest


def check(repository, digest, platforms, *, tag):
    if set(platforms) != {'amd64', 'arm64'}:
        raise ValueError('Expected qualified AMD64 and ARM64 manifests')
    image = repository.lower() + '/runtime'
    query = urllib.parse.urlencode({'service': 'ghcr.io', 'scope': f'repository:{image}:pull'})
    with urllib.request.urlopen('https://ghcr.io/token?' + query, timeout=30) as response:
        token = json.load(response)['token']

    manifests = read_manifest(image, tag, token, INDEX_TYPES, digest)['manifests']
    actual = {entry['platform']['architecture']: entry['digest'] for entry in manifests}
    if (len(manifests) != len(platforms) or actual != platforms
            or any(entry['platform']['os'] != 'linux' or entry['mediaType'] not in IMAGE_TYPES
                   for entry in manifests)):
        raise ValueError('Published index does not contain exactly the qualified Linux AMD64 and ARM64 manifests')

    for arch, manifest_digest in platforms.items():
        read_manifest(image, manifest_digest, token, IMAGE_TYPES, manifest_digest)
        print(f'Anonymous access verified: ghcr.io/{image}:{tag} linux/{arch} {manifest_digest}')


if __name__ == '__main__':
    check(os.environ['GITHUB_REPOSITORY'], os.environ['PUBLISHED_DIGEST'],
          json.loads(os.environ['QUALIFIED_PLATFORMS']), tag=os.environ['PUBLISHED_TAG'])
