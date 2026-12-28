#!/bin/sh
set -eu
if [ "${AIUDITOR_DATABASE_AUTH:-}" = managed-identity ]; then
    exec /app/.venv/bin/python -m aiuditor_service.container_runtime
fi
if [ "${AIUDITOR_DATABASE_AUTH:-}" = compose ]; then
    /app/.venv/bin/python -m aiuditor_service.compose_config
fi
/app/.venv/bin/python -m aiuditor_service.schema_startup
exec "$@"
