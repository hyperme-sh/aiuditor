#!/usr/bin/env bash
set -euo pipefail

[[ "$VERSION_TAG" =~ ^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]]
[[ "$DIGEST" =~ ^sha256:[a-f0-9]{64}$ ]]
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

manifest_digest() {
  docker buildx imagetools inspect "$1" --format '{{.Manifest.Digest}}'
}

copy_tag() {
  docker buildx imagetools create --prefer-index=false --tag "$1" "$source@$DIGEST"
  [[ "$(manifest_digest "$1")" == "$DIGEST" ]]
}

ensure_version() {
  local ref=$1 observed error
  if observed=$(manifest_digest "$ref" 2>"$PUBLISH_TMP/lookup.err"); then
    [[ "$observed" == "$DIGEST" ]]
  else
    error=$(cat "$PUBLISH_TMP/lookup.err")
    case "$error" in
      "ERROR: $ref: not found"|"ERROR: manifest unknown"|"no such manifest: $ref"|"manifest unknown")
        copy_tag "$ref"
        ;;
      *)
        printf '%s\n' "$error" >&2
        return 1
        ;;
    esac
  fi
}

[[ "$(manifest_digest "$source:$VERSION_TAG")" == "$DIGEST" ]]
ensure_version "$target:$VERSION_TAG"

# A retry for an older version can finish after GHCR latest has advanced.
# In that case mirror only the immutable version and leave the ACR alias alone.
latest=$(manifest_digest "$source:latest")
if [[ "$latest" == "$DIGEST" ]]; then
  copy_tag "$target:latest"
fi
printf 'Mirrored %s:%s to %s:%s (%s)\n' "$source" "$VERSION_TAG" "$target" "$VERSION_TAG" "$DIGEST" >> "$GITHUB_STEP_SUMMARY"
