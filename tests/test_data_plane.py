"""Service-local store contracts, without a PostgreSQL connection."""
import json
import uuid
from unittest.mock import MagicMock

from aiuditor_service import schema_startup
from aiuditor_service.data_plane import AiuditorStore
from aiuditor_service.persist import (
    MemoryPersistSession, SqlPersistSession, _sql_hydrate_tenant_gucs, _sql_models,
)


def test_store_contract_and_owner_metadata():
    assert isinstance(MemoryPersistSession(), AiuditorStore)
    assert isinstance(SqlPersistSession(MagicMock()), AiuditorStore)
    migration = schema_startup.ScriptDirectory.from_config(
        schema_startup.owner_config()
    ).get_revision('aiuditor_0073_local_store').module
    owner = json.loads((schema_startup.ROOT / 'owner.json').read_text())
    assert set(migration._OWNED) == set(owner['tables'])
    assert set(migration._HYDRATED) == {model.__tablename__ for model in _sql_models().values()}
    for model in _sql_models().values():
        assert all(key.target_fullname != 'tenants.id' for key in model.__table__.foreign_keys)


def test_hydration_enumerates_only_local_partitions():
    session = MagicMock()
    tenant = uuid.uuid4()
    session.execute.return_value.scalars.return_value.all.return_value = [tenant]
    assert _sql_hydrate_tenant_gucs(session) == [str(tenant)]
    session.execute.assert_called_once()
    assert str(session.execute.call_args.args[0]) == 'SELECT tenant_id FROM public.service_tenants ORDER BY tenant_id'


def test_fresh_bootstrap_target_is_never_dropped_on_adoption(monkeypatch):
    upgrade = MagicMock()
    monkeypatch.setattr(schema_startup.command, 'upgrade', upgrade)
    connection = MagicMock()
    schema_startup.install_owner(connection, fresh=False)
    connection.execute.assert_not_called()
    schema_startup.install_owner(connection, fresh=True)
    statements = [str(call.args[0]) for call in connection.execute.call_args_list]
    assert statements == ['CREATE TABLE public.tenants (id uuid PRIMARY KEY)', 'DROP TABLE public.tenants']
    assert upgrade.call_count == 2
