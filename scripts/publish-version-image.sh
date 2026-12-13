#!/usr/bin/env bash
set -euo pipefail
test "$(docker image inspect "$QUALIFIED_REF" --format '{{.Id}}')" = "$QUALIFIED_ID"
test "$(docker image inspect "$QUALIFIED_REF" --format '{{ index .Config.Labels "org.opencontainers.image.revision" }}')" = "$GITHUB_SHA"
export DOCKER_CONFIG=$(mktemp -d "$RUNNER_TEMP/version-publish.XXXXXX")
channel="ghcr.io/${GITHUB_REPOSITORY,,}/runtime:${VERSION_TAG}"
trap 'docker image rm "$channel" >/dev/null 2>&1 || true; rm -rf -- "$DOCKER_CONFIG"' EXIT
printf '%s' "$GH_TOKEN" | docker login ghcr.io -u "$GITHUB_ACTOR" --password-stdin
if digest=$(docker buildx imagetools inspect "$channel" --format '{{printf "%s" .Manifest.Digest}}' 2>"$DOCKER_CONFIG/lookup.err"); then
  [[ "$digest" == "$QUALIFIED_ID" ]]
else
  case "$(<"$DOCKER_CONFIG/lookup.err")" in
    "ERROR: $channel: not found"|"$channel: not found"|"no such manifest: $channel"|"manifest unknown") ;;
    *) cat "$DOCKER_CONFIG/lookup.err" >&2; exit 1 ;;
  esac
  docker tag "$QUALIFIED_REF" "$channel"
  pushed=$(docker push "$channel")
  printf '%s\n' "$pushed"
  digest=$(awk '/digest: sha256:/ {print $3}' <<< "$pushed")
  [[ "$digest" == "$QUALIFIED_ID" ]]
fi
[[ "$(docker buildx imagetools inspect "$channel" --format '{{printf "%s" .Manifest.Digest}}')" == "$digest" ]]
printf 'digest=%s\n' "$digest" >> "$GITHUB_OUTPUT"
echo "$channel publishes TEST tag $VERSION_TAG at $GITHUB_SHA" >> "$GITHUB_STEP_SUMMARY"
