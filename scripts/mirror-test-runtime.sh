#!/usr/bin/env bash
set -euo pipefail

[[ "$VERSION_TAG" =~ ^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]]
registry=${ACR_NAME:?Configure the designated release registry}
[[ "$registry" =~ ^[a-z0-9]{5,50}$ ]]
server="$registry.azurecr.io"
source="ghcr.io/hyperme-sh/aiuditor/runtime"
target="$server/aiuditor"
az acr show --name "$registry" | jq -e --arg server "$server" '
  .loginServer == $server and .roleAssignmentMode == "AbacRepositoryPermissions" and .adminUserEnabled == false
' >/dev/null
az acr login --name "$registry" --expose-token --query accessToken -o tsv |
  docker login "$server" --username 00000000-0000-0000-0000-000000000000 --password-stdin

copy_tag() {
  docker buildx imagetools create --prefer-index=false --tag "$1" "$source:$VERSION_TAG"
  docker buildx imagetools inspect "$1" --raw >/dev/null
}

ref="$target:$VERSION_TAG"
if ! docker buildx imagetools inspect "$ref" --raw >/dev/null 2>"$PUBLISH_TMP/lookup.err"; then
  case "$(<"$PUBLISH_TMP/lookup.err")" in
    "ERROR: $ref: not found"|"ERROR: manifest unknown"|"no such manifest: $ref"|"manifest unknown")
      copy_tag "$ref" ;;
    *) cat "$PUBLISH_TMP/lookup.err" >&2; exit 1 ;;
  esac
fi

current=$(gh api "repos/$GITHUB_REPOSITORY/commits/main" --jq .sha)
if [[ "$current" == "$GITHUB_SHA" ]]; then
  copy_tag "$target:latest"
fi
echo "Mirrored $ref" >> "$GITHUB_STEP_SUMMARY"
