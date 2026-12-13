#!/usr/bin/env bash
set -euo pipefail

# The runner is disposable. Enable ARM64 emulation and Docker's multi-platform store.
[[ "${GITHUB_ACTIONS:-}" == true ]]
sudo apt-get update
sudo apt-get install -y --no-install-recommends qemu-user-static
sudo systemctl restart systemd-binfmt
grep -q '^flags:.*F' /proc/sys/fs/binfmt_misc/qemu-aarch64

config="$RUNNER_TEMP/aiuditor-docker.json"
if sudo test -f /etc/docker/daemon.json; then
  sudo cat /etc/docker/daemon.json
else
  printf '{}\n'
fi | jq '.features."containerd-snapshotter" = true' > "$config"
sudo install -m 0644 "$config" /etc/docker/daemon.json
sudo systemctl restart docker

image="aiuditor:ci-$GITHUB_RUN_ID-$GITHUB_RUN_ATTEMPT"
docker buildx build --builder default --output type=image --platform linux/amd64,linux/arm64 \
  --provenance=false --build-arg SOURCE_SHA="$GITHUB_SHA" \
  --build-arg BUILT_AT="$(date -u -d "@$(git show -s --format=%ct HEAD)" +%Y-%m-%dT%H:%M:%SZ)" --tag "$image" .
image_id=$(docker image inspect "$image" --format '{{.Id}}')
[[ "$image_id" =~ ^sha256:[a-f0-9]{64}$ ]]

container=
trap 'if [[ -n "$container" ]]; then docker rm -f "$container" >/dev/null || true; fi' EXIT
platforms='{}'
for arch in amd64 arm64; do
  machine=x86_64
  if [[ "$arch" == arm64 ]]; then machine=aarch64; fi
  container=$(docker create --pull=never --platform "linux/$arch" --network none \
    --entrypoint /app/.venv/bin/python "$image" \
    -c 'import platform, sys; from aiuditor_service.app import app; assert platform.machine() == sys.argv[1]; assert app.openapi()["paths"]' \
    "$machine")
  revision=$(docker container inspect "$container" --format '{{index .Config.Labels "org.opencontainers.image.revision"}}')
  [[ "$revision" = "$GITHUB_SHA" ]]
  manifest=$(docker container inspect "$container" --format '{{.ImageManifestDescriptor.Digest}}')
  [[ "$manifest" =~ ^sha256:[a-f0-9]{64}$ ]]
  docker start --attach "$container"
  [[ "$(docker container inspect "$container" --format '{{.State.ExitCode}}')" = 0 ]]
  docker rm "$container" >/dev/null
  container=
  platforms=$(jq -c --arg arch "$arch" --arg digest "$manifest" '.[$arch] = $digest' <<< "$platforms")
  printf 'Qualified linux/%s %s from %s\n' "$arch" "$manifest" "$revision"
done

{
  printf 'QUALIFIED_REF=%s\n' "$image"
  printf 'QUALIFIED_ID=%s\n' "$image_id"
  printf 'QUALIFIED_PLATFORMS=%s\n' "$platforms"
} >> "$GITHUB_ENV"
