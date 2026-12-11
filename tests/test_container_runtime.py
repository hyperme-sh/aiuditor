import unittest
from unittest.mock import Mock, call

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
