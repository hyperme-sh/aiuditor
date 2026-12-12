import unittest
from unittest.mock import MagicMock, Mock, call

from aiuditor_service.container_runtime import grant_runtime_table


class RuntimeGrants(unittest.TestCase):
    def test_existing_runtime_privileges_are_replaced_with_owner_permissions(self):
        for table, privileges in {
            "aiuditor_access_policy_events": "SELECT, INSERT",
            "aiuditor_access_dispatches": "SELECT, INSERT",
            "aiuditor_access_dreams": "SELECT, INSERT",
            "aiuditor_workspace_decisions": "SELECT, INSERT",
            "aiuditor_workspace_connections": "SELECT, INSERT, UPDATE",
            "aiuditor_workspace_grants": "SELECT, INSERT, UPDATE",
            "aiuditor_envelopes": "SELECT, INSERT, UPDATE, DELETE",
        }.items():
            with self.subTest(table=table):
                connection = Mock()
                connection.dialect.identifier_preparer.quote_identifier.return_value = f'"{table}"'
                grant_runtime_table(connection, table)
                self.assertEqual(connection.exec_driver_sql.call_args_list, [
                    call(f'REVOKE ALL PRIVILEGES ON public."{table}" FROM aiuditor_runtime'),
                    call(f'GRANT {privileges} ON public."{table}" TO aiuditor_runtime'),
                ])


def test_marketplace_resolution(monkeypatch):
    import httpx
    from uuid import uuid4
    from aiuditor_service.container_runtime import marketplace_tenant

    tenant = str(uuid4())
    def authority(request):
        assert str(request.url) == "https://auth.example/auth/enrollment/marketplace"
        return httpx.Response(200, json={"tenant_id": tenant})
    client = httpx.Client(transport=httpx.MockTransport(authority))
    monkeypatch.setattr(httpx, "Client", lambda **kwargs: client)
    assert marketplace_tenant("https://auth.example") == tenant


def test_marketplace_requires_tls():
    import pytest
    from aiuditor_service.container_runtime import marketplace_tenant

    with pytest.raises(ValueError):
        marketplace_tenant("http://auth.example")


def test_managed_migration_locks_only_the_aiuditor_database(monkeypatch):
    from aiuditor_service import container_runtime, schema_startup
    from alembic import command

    connection = Mock()
    identity = Mock()
    identity.one.return_value = ("aiuditor", "aiuditor_migration")
    revision = Mock()
    revision.all.return_value = [("aiuditor_0071_enforcement_claim",)]
    connection.execute.side_effect = [identity, Mock(), revision]
    engine = MagicMock()
    engine.begin.return_value.__enter__.return_value = connection
    monkeypatch.setenv("DATABASE_URL", "postgresql://example/aiuditor")
    monkeypatch.setattr(schema_startup, "_engine", Mock(return_value=engine))
    monkeypatch.setattr(command, "upgrade", upgrade := Mock())
    inspector = Mock()
    inspector.get_table_names.return_value = ["tenants", "alembic_version_aiuditor"]
    monkeypatch.setattr("sqlalchemy.inspect", Mock(return_value=inspector))
    monkeypatch.setattr("controlplane_tenancy.marketplace.ensure_marketplace_tenant", Mock())
    monkeypatch.setattr(container_runtime, "grant_runtime_table", Mock())

    container_runtime.migrate()

    queries = [str(entry.args[0]) for entry in connection.execute.call_args_list]
    assert queries == [
        "SELECT current_database(), current_user",
        "SELECT pg_advisory_xact_lock(hashtextextended('aiuditor-owner-migrations', 0))",
        "SELECT version_num FROM public.alembic_version_aiuditor",
    ]
    upgrade.assert_called_once()
    assert upgrade.call_args.args[0].attributes["connection"] is connection
    assert upgrade.call_args.args[1] == "head"
    engine.dispose.assert_called_once()
