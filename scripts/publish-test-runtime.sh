#!/usr/bin/env bash
set -euo pipefail

repository="ghcr.io/${GITHUB_REPOSITORY,,}/runtime"
version="$repository:$VERSION_TAG"
export DOCKER_CONFIG
DOCKER_CONFIG=$(mktemp -d "$RUNNER_TEMP/ghcr-publish.XXXXXX")
trap 'rm -rf -- "$DOCKER_CONFIG"' EXIT
printf '%s\n' "$GH_TOKEN" | docker login ghcr.io --username "$GITHUB_ACTOR" --password-stdin

if [[ -z "${EXISTING_VERSION:-}" ]]; then
  docker tag "$BUILT_REF" "$version"
  docker push "$version"
fi
current=$(gh api "repos/$GITHUB_REPOSITORY/commits/main" --jq .sha)
if [[ "$current" == "$GITHUB_SHA" ]]; then
  docker buildx imagetools create --prefer-index=false --tag "$repository:latest" "$version"
fi
echo "Published $version" >> "$GITHUB_STEP_SUMMARY"
