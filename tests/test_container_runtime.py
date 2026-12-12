import json
import unittest
from unittest.mock import MagicMock, Mock, call

import pytest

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
    from aiuditor_service.container_runtime import marketplace_tenant

    with pytest.raises(ValueError):
        marketplace_tenant("http://auth.example")


@pytest.mark.parametrize("mode", ["managed", "startup"])
def test_migration_entrypoints_lock_the_aiuditor_schema_before_upgrading(monkeypatch, mode):
    from aiuditor_service import container_runtime, schema_startup
    from alembic import command

    url = "postgresql://example/aiuditor"
    head = schema_startup.owner_head()
    owner = json.loads((schema_startup.ROOT / "owner.json").read_text())
    connection = Mock()
    identity = Mock()
    identity.one.return_value = ("aiuditor", "aiuditor_migration")
    revision = Mock()
    revision.all.return_value = [(head,)]
    revision.scalars.return_value.all.return_value = [head]

    identity_query = "SELECT current_database(), current_user"
    lock_query = "SELECT pg_advisory_xact_lock(hashtextextended('aiuditor-owner-migrations', 0))"
    revision_query = "SELECT version_num FROM public.alembic_version_aiuditor"
    expected = [identity_query, lock_query, revision_query] if mode == "managed" else [lock_query, revision_query]
    results = {identity_query: identity, lock_query: Mock(), revision_query: revision}
    connection.execute.side_effect = lambda statement: results[str(statement)]

    def assert_locked():
        queries = [str(entry.args[0]) for entry in connection.execute.call_args_list]
        assert lock_query in queries
        return [owner["version_table"], "tenants", *owner["tables"]]

    def upgrade(config, target):
        queries = [str(entry.args[0]) for entry in connection.execute.call_args_list]
        assert queries == expected
        assert config.attributes["connection"] is connection
        assert target == "head"

    engine = MagicMock()
    engine.begin.return_value.__enter__.return_value = connection
    monkeypatch.setenv("DATABASE_URL", url)
    monkeypatch.setattr(schema_startup, "_engine", Mock(return_value=engine))
    upgrade_mock = Mock(side_effect=upgrade)
    monkeypatch.setattr(command, "upgrade", upgrade_mock)
    inspector = Mock()
    inspector.get_table_names.side_effect = lambda **kwargs: assert_locked()
    monkeypatch.setattr(schema_startup, "inspect", Mock(return_value=inspector))
    monkeypatch.setattr("sqlalchemy.inspect", Mock(return_value=inspector))
    monkeypatch.setattr(schema_startup, "ensure_marketplace_tenant", Mock())
    monkeypatch.setattr("controlplane_tenancy.marketplace.ensure_marketplace_tenant", Mock())
    monkeypatch.setattr(container_runtime, "grant_runtime_table", Mock())

    if mode == "managed":
        container_runtime.migrate()
    else:
        schema_startup.upgrade_schema(url)

    upgrade_mock.assert_called_once()
    engine.begin.assert_called_once()
    engine.dispose.assert_called_once()
