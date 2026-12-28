"""Validate the release Compose environment before importing tenant settings."""
import json
import os
import sys
from uuid import UUID

from sqlalchemy.engine import make_url
from sqlalchemy.exc import ArgumentError


def database_valid(raw):
    try:
        url = make_url(raw)
        port = url.port
        return (url.drivername == "postgresql+psycopg" and bool(url.host)
                and (port is None or 0 < port <= 65535)
                and bool(url.username and url.password)
                and url.database == "aiuditor"
                and not url.query.keys() & {"dbname", "service", "options"})
    except (ArgumentError, ValueError, TypeError):
        return False


def valid_token(value):
    return isinstance(value, str) and bool(value) and value.isascii() and not any(c.isspace() for c in value)


def errors(env):
    if not database_valid(env.get("DATABASE_URL", "")):
        yield "DATABASE_URL"
    tenant = env.get("MARKETPLACE_TENANT_ID", "")
    try:
        if not UUID(tenant).int or str(UUID(tenant)) != tenant:
            raise ValueError
    except ValueError:
        yield "MARKETPLACE_TENANT_ID"
    if env.get("AIUDITOR_ROLE") not in ("global", "operator"):
        yield "AIUDITOR_ROLE"
    if env.get("AIUDITOR_SCHEMA_STARTUP", "upgrade") not in ("upgrade", "verify"):
        yield "AIUDITOR_SCHEMA_STARTUP"
    if env.get("AIUDITOR_CONTROL_PLANE_TOKENS"):
        try:
            registry = json.loads(env["AIUDITOR_CONTROL_PLANE_TOKENS"])
            if not isinstance(registry, dict) or not registry or not all(
                    key and valid_token(value) for key, value in registry.items()):
                raise ValueError
        except ValueError:
            yield "AIUDITOR_CONTROL_PLANE_TOKENS"
    elif not valid_token(env.get("AIUDITOR_INTERNAL_TOKEN")):
        yield "AIUDITOR_INTERNAL_TOKEN"


def validate(env):
    invalid = list(errors(env))
    if invalid:
        sys.exit("Missing or invalid AIuditor Compose settings: " + ", ".join(invalid))


if __name__ == "__main__":
    validate(os.environ)
