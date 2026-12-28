#!/bin/sh
set -eu
if [ "${AIUDITOR_MACHINE_ONLY:-}" = 1 ]; then
    exec /app/.venv/bin/python -m aiuditor_service.machine_runtime
fi
if [ "${AIUDITOR_DATABASE_AUTH:-}" = managed-identity ]; then
    exec /app/.venv/bin/python -m aiuditor_service.container_runtime
fi
/app/.venv/bin/python -m aiuditor_service.schema_startup
exec "$@"
