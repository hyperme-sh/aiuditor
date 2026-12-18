#!/usr/bin/env bash
set -euo pipefail

[[ "${GITHUB_ACTIONS:-}" == true && "${GITHUB_REF:-}" == refs/heads/main ]]
[[ "$VERSION_TAG" =~ ^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]]
image="ghcr.io/hyperme-sh/aiuditor/runtime:$VERSION_TAG"
network=aiuditor-witness-test
database=aiuditor-witness-db
witness=aiuditor-witness
admin_password=$(openssl rand -hex 24)
reader_password=$(openssl rand -hex 24)
cleanup() {
  local status=$?
  if (( status != 0 )); then
    docker logs "$witness" >&2 || true
    docker logs "$database" >&2 || true
  fi
  docker rm -f "$witness" "$database" >/dev/null 2>&1 || true
  docker network rm "$network" >/dev/null 2>&1 || true
}
trap cleanup EXIT

docker pull "$image"
[[ "$(docker image inspect "$image" --format '{{index .Config.Labels "org.opencontainers.image.revision"}}')" == "$GITHUB_SHA" ]]
docker network create --internal "$network" >/dev/null
docker run -d --name "$database" --network "$network" \
  -e "POSTGRES_PASSWORD=$admin_password" -e POSTGRES_DB=aiuditor \
  postgres:17.12-alpine@sha256:af0fdbc877fc571fd90e131fc083cd84b6ab35e2123a34192592c016cffb8428 >/dev/null
for ((attempt = 0; attempt < 30; attempt++)); do
  if docker exec "$database" pg_isready -h 127.0.0.1 -U postgres -d aiuditor >/dev/null; then
    break
  fi
  sleep 2
done
docker exec "$database" pg_isready -h 127.0.0.1 -U postgres -d aiuditor >/dev/null

docker run --rm --network "$network" \
  -e "DATABASE_URL=postgresql+psycopg://postgres:$admin_password@$database/aiuditor" \
  "$image" true

database_sql() {
  docker exec -i "$database" psql -X -v ON_ERROR_STOP=1 -U postgres -d aiuditor "$@"
}

database_sql -v "witness_password=$reader_password" <<'SQL'
CREATE TABLE public.ci_additive_successor (id integer PRIMARY KEY);
UPDATE public.alembic_version_aiuditor
SET version_num = 'aiuditor_' ||
  lpad((substring(version_num FROM '^aiuditor_([0-9]{4})_')::integer + 1)::text, 4, '0') ||
  '_ci_additive';
CREATE ROLE witness LOGIN PASSWORD :'witness_password';
ALTER ROLE witness SET default_transaction_read_only TO on;
GRANT USAGE ON SCHEMA public TO witness;
GRANT SELECT ON ALL TABLES IN SCHEMA public TO witness;
SQL
successor=$(database_sql -Atc 'SELECT version_num FROM public.alembic_version_aiuditor')
[[ "$successor" =~ ^aiuditor_[0-9]{4}_ci_additive$ ]]

docker run -d --name "$witness" --network "$network" -e AIUDITOR_ROLE=witness \
  -e "DATABASE_URL=postgresql+psycopg://witness:$reader_password@$database/aiuditor" "$image" >/dev/null
for ((attempt = 0; attempt < 30; attempt++)); do
  if docker exec "$witness" /app/.venv/bin/python -I -c \
    'from urllib.request import urlopen; urlopen("http://127.0.0.1:8000/ready", timeout=2).close()'; then
    [[ "$(database_sql -Atc 'SELECT version_num FROM public.alembic_version_aiuditor')" == "$successor" ]]
    printf 'SQL witness %s from %s reached /ready on additive owner revision %s.\n' \
      "$VERSION_TAG" "$GITHUB_SHA" "$successor" >> "$GITHUB_STEP_SUMMARY"
    exit 0
  fi
  [[ "$(docker inspect "$witness" --format '{{.State.Running}}')" == true ]]
  sleep 2
done
echo 'The SQL witness did not reach /ready' >&2
exit 1
