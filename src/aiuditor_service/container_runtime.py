"""Launch the installed AIuditor image with a renewable, owner-scoped PostgreSQL login."""
import os
from pathlib import Path
import sys
import tempfile
from threading import Event, Thread
import time

SCOPE = "https://ossrdbms-aad.database.windows.net/.default"


def refresh(credential, directory):
    token = credential.get_token(SCOPE)
    if token.expires_on < time.time() + 60 or any(char in token.token for char in "\r\n:\\"):
        raise ValueError("Invalid PostgreSQL access token")
    with tempfile.NamedTemporaryFile(mode="w", dir=directory, delete=False) as handle:
        path = Path(handle.name)
        try:
            handle.write(f"{os.environ['PGHOST']}:{os.environ['PGPORT']}:aiuditor:{os.environ['PGUSER']}:{token.token}\n")
            handle.close()
            path.replace(Path(directory, "pgpass"))
        finally:
            path.unlink(missing_ok=True)
    return token.expires_on


def renew(credential, directory, expiry, stop):
    while not stop.wait(max(1, expiry - time.time() - 300)):
        try:
            expiry = refresh(credential, directory)
        except Exception:
            print("AIuditor PostgreSQL credential refresh is unavailable", file=sys.stderr, flush=True)
            if stop.wait(10):
                return


def grant_runtime_table(connection, table):
    append_only = {
        "aiuditor_access_policy_events", "aiuditor_access_dispatches",
        "aiuditor_access_dreams", "aiuditor_workspace_decisions",
    }
    if table in append_only:
        privileges = "SELECT, INSERT"
    elif table in {"aiuditor_workspace_connections", "aiuditor_workspace_grants"}:
        privileges = "SELECT, INSERT, UPDATE"
    else:
        privileges = "SELECT, INSERT, UPDATE, DELETE"
    relation = "public." + connection.dialect.identifier_preparer.quote_identifier(table)
    connection.exec_driver_sql(f"REVOKE ALL PRIVILEGES ON {relation} FROM aiuditor_runtime")
    connection.exec_driver_sql(f"GRANT {privileges} ON {relation} TO aiuditor_runtime")


def migrate():
    from alembic import command
    from sqlalchemy import inspect, text
    from sqlalchemy.schema import CreateTable
    from controlplane_db.models import Tenant
    from controlplane_tenancy.marketplace import ensure_marketplace_tenant
    from aiuditor_service import schema_startup
    import json

    engine = schema_startup._engine(os.environ["DATABASE_URL"])
    try:
        with engine.begin() as connection:
            if tuple(connection.execute(text("SELECT current_database(), current_user")).one()) != ("aiuditor", "aiuditor_migration"):
                raise ValueError("Expected the AIuditor migration identity and database")
            connection.execute(text("SELECT pg_advisory_xact_lock(hashtextextended('aiuditor-owner-migrations', 0))"))
            tables = set(inspect(connection).get_table_names(schema="public"))
            if not tables:
                connection.execute(CreateTable(Tenant.__table__, include_foreign_key_constraints=[]))
            elif not {"tenants", "alembic_version_aiuditor"} <= tables:
                raise ValueError("Unrecognized AIuditor schema")
            elif len(connection.execute(text("SELECT version_num FROM public.alembic_version_aiuditor")).all()) != 1:
                raise ValueError("Expected one previously installed AIuditor revision")
            command.upgrade(schema_startup.owner_config(connection), "head")
            ensure_marketplace_tenant(connection)
            owner = json.loads((schema_startup.ROOT / "owner.json").read_text())
            for table in owner["tables"]:
                grant_runtime_table(connection, table)
            connection.exec_driver_sql("GRANT SELECT ON public.tenants, public.alembic_version_aiuditor TO aiuditor_runtime")
            connection.exec_driver_sql("GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO aiuditor_runtime")
    finally:
        engine.dispose()


def marketplace_tenant(origin):
    from uuid import UUID
    import httpx

    url = httpx.URL(origin)
    if url.scheme != "https" or not url.host or url.userinfo or url.path != "/" or url.query or url.fragment:
        raise ValueError("Expected the HTTPS origin of the enrollment authority")
    with httpx.Client(timeout=8, trust_env=False, follow_redirects=False) as client:
        response = client.get(url.join("/auth/enrollment/marketplace"))
        response.raise_for_status()
        tenant_id = UUID(response.json()["tenant_id"])
        if not tenant_id.int:
            raise ValueError("Invalid marketplace tenant")
        return str(tenant_id)


def run():
    from azure.identity import ManagedIdentityCredential

    mode = os.environ["AIUDITOR_OPERATION"]
    if (mode, os.environ["PGUSER"], os.environ["PGPORT"]) not in {
        ("serve", "aiuditor_runtime", "6432"), ("migrate", "aiuditor_migration", "5432"),
    }:
        raise ValueError("Unexpected database role or port")
    # Shared tenancy packages read their setting at import time.
    os.environ["MARKETPLACE_TENANT_ID"] = marketplace_tenant(os.environ["AIUDITOR_AUTH_URL"])
    with tempfile.TemporaryDirectory() as directory, ManagedIdentityCredential(client_id=os.environ["AZURE_CLIENT_ID"]) as identity:
        os.environ["PGPASSFILE"] = str(Path(directory, "pgpass"))
        stop = Event()
        expiry = refresh(identity, directory)
        worker = Thread(target=renew, args=(identity, directory, expiry, stop), daemon=True)
        worker.start()
        try:
            if mode == "migrate":
                migrate()
            else:
                from aiuditor_service import main, schema_startup
                schema_startup.main()
                main.main()
        finally:
            stop.set()
            worker.join(timeout=3)


if __name__ == "__main__":
    run()
