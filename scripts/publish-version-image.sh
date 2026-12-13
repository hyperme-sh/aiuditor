#!/usr/bin/env bash
set -euo pipefail
test "$(docker image inspect "$QUALIFIED_REF" --format '{{.Id}}')" = "$QUALIFIED_ID"
test "$(docker image inspect "$QUALIFIED_REF" --format '{{ index .Config.Labels "org.opencontainers.image.revision" }}')" = "$GITHUB_SHA"
export DOCKER_CONFIG=$(mktemp -d "$RUNNER_TEMP/version-publish.XXXXXX")
channel="ghcr.io/${GITHUB_REPOSITORY,,}/runtime:${VERSION_TAG}"
trap 'docker image rm "$channel" >/dev/null 2>&1 || true; rm -rf -- "$DOCKER_CONFIG"' EXIT
printf '%s' "$GH_TOKEN" | docker login ghcr.io -u "$GITHUB_ACTOR" --password-stdin
docker tag "$QUALIFIED_REF" "$channel"
pushed=$(docker push "$channel")
printf '%s\n' "$pushed"
digest=$(awk '/digest: sha256:/ {print $3}' <<< "$pushed")
[[ "$digest" == "$QUALIFIED_ID" ]]
[[ "$(docker buildx imagetools inspect "$channel" --format '{{printf "%s" .Manifest.Digest}}')" == "$digest" ]]
printf 'digest=%s\n' "$digest" >> "$GITHUB_OUTPUT"
echo "$channel publishes TEST tag $VERSION_TAG at $GITHUB_SHA" >> "$GITHUB_STEP_SUMMARY"
