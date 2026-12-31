import json
from unittest.mock import MagicMock

import pytest
from aiuditor_service import schema_startup


@pytest.mark.parametrize('role', ['global', 'operator'])
def test_startup_requires_explicit_database_url(monkeypatch, role):
    monkeypatch.setenv('AIUDITOR_ROLE', role)
    monkeypatch.delenv('DATABASE_URL', raising=False)
    with pytest.raises(ValueError, match='DATABASE_URL is required'):
        schema_startup.main()


@pytest.mark.parametrize('url', ['', 'postgresql://unused@localhost:1/unused'])
def test_memory_witness_entrypoint_never_opens_database(monkeypatch, url):
    monkeypatch.setenv('AIUDITOR_ROLE', 'witness')
    monkeypatch.setenv('DATABASE_URL', url)
    monkeypatch.setattr(schema_startup, '_engine', lambda *_: pytest.fail('memory witness opened a database'))
    assert schema_startup.main() == 0


@pytest.mark.parametrize(
    ('revisions', 'missing_table', 'error'),
    [
        (['aiuditor_0072_content_cache'], False, None),
        (['aiuditor_0073_additive'], False, None),
        (['aiuditor_0070_crawl_lease'], False, 'provision the candidate owner revision'),
        (['aiuditor_0073_additive'], True, 'missing tables'),
        ([], False, 'exactly one owner revision'),
        (['aiuditor_0072_content_cache', 'aiuditor_0073_additive'], False, 'exactly one owner revision'),
    ],
)
def test_sql_witness_checks_schema_compatibility(monkeypatch, revisions, missing_table, error):
    engine = MagicMock()
    connection = engine.begin.return_value.__enter__.return_value

    def execute(statement):
        sql = str(statement)
        if sql == 'SET TRANSACTION READ ONLY':
            return None
        assert sql == 'SELECT version_num FROM public.alembic_version_aiuditor'
        result = MagicMock()
        result.scalars.return_value.all.return_value = revisions
        return result

    connection.execute.side_effect = execute
    entry = json.loads((schema_startup.ROOT / 'owner.json').read_text())
    tables = set(entry['tables']) | {entry['version_table']}
    if missing_table:
        tables.remove('aiuditor_parent_snapshots')
    inspector = MagicMock()
    inspector.get_table_names.return_value = sorted(tables)
    monkeypatch.setattr(schema_startup, 'inspect', lambda _: inspector)
    monkeypatch.setattr(schema_startup, '_engine', lambda _: engine)
    monkeypatch.setenv('AIUDITOR_ROLE', 'witness')
    monkeypatch.setenv('DATABASE_URL', 'postgresql://witness@localhost/owner')

    if error:
        with pytest.raises(ValueError, match=error):
            schema_startup.main()
    else:
        assert schema_startup.main() == 0

    statements = [str(call.args[0]) for call in connection.execute.call_args_list]
    assert statements == [
        'SET TRANSACTION READ ONLY',
        'SELECT version_num FROM public.alembic_version_aiuditor',
    ]
    engine.dispose.assert_called_once()


def test_invalid_role_is_refused_before_opening_database(monkeypatch):
    from aiuditor_service.role import RoleUnavailable
    monkeypatch.setenv('AIUDITOR_ROLE', 'unrecognized')
    monkeypatch.setattr(schema_startup, '_engine', lambda *_: pytest.fail('invalid role opened a database'))
    with pytest.raises(RoleUnavailable):
        schema_startup.main()


@pytest.mark.parametrize('role', ['global', 'operator'])
def test_explicit_verify_mode_never_runs_migrations_or_tenant_seed(monkeypatch, role):
    checked = []
    monkeypatch.setenv('AIUDITOR_ROLE', role)
    monkeypatch.setenv('AIUDITOR_SCHEMA_STARTUP', 'verify')
    monkeypatch.setenv('DATABASE_URL', 'postgresql://runtime@localhost/owner')
    monkeypatch.setattr(schema_startup, 'check_runtime_schema', checked.append)
    monkeypatch.setattr(schema_startup, 'upgrade_schema', lambda *_: pytest.fail('runtime ran migration'))
    monkeypatch.setattr(schema_startup, 'ensure_marketplace_tenant', lambda *_: pytest.fail('runtime seeded tenant'))
    assert schema_startup.main() == 0
    assert checked == ['postgresql://runtime@localhost/owner']


def test_unknown_schema_mode_cannot_fall_back_to_upgrade(monkeypatch):
    monkeypatch.setenv('AIUDITOR_ROLE', 'operator')
    monkeypatch.setenv('DATABASE_URL', 'postgresql://unused@localhost/owner')
    monkeypatch.setenv('AIUDITOR_SCHEMA_STARTUP', 'repair')
    monkeypatch.setattr(schema_startup, '_engine', lambda *_: pytest.fail('invalid mode opened database'))
    with pytest.raises(ValueError, match='AIUDITOR_SCHEMA_STARTUP'):
        schema_startup.main()


def test_container_startup_module_accepts_database_free_witness(monkeypatch):
    import os
    import subprocess
    import sys
    monkeypatch.setenv('AIUDITOR_ROLE', 'witness')
    monkeypatch.delenv('DATABASE_URL', raising=False)
    result = subprocess.run([sys.executable, '-m', 'aiuditor_service.schema_startup'],
                            env=dict(os.environ), capture_output=True, text=True, timeout=15)
    assert result.returncode == 0, result.stderr


def test_packaged_bundle_retains_frozen_baseline_and_only_owner_chain():
    import hashlib
    from alembic.script import ScriptDirectory
    config = schema_startup.owner_config()
    script = ScriptDirectory.from_config(config)
    assert script.get_base() == 'aiuditor_0053_baseline'
    assert script.get_current_head() == 'aiuditor_0072_content_cache'
    entry = json.loads((schema_startup.ROOT / 'owner.json').read_text())
    assert hashlib.sha256((schema_startup.ROOT / 'versions/baseline.sql').read_bytes()).hexdigest() == entry['baseline_sha256']
    assert 'aiuditor_parent_snapshots' in entry['tables']
    assert {'aiuditor_access_policies','aiuditor_access_policy_events','aiuditor_access_dispatches'} <= set(entry['tables'])
    assert {'aiuditor_workspace_connections', 'aiuditor_workspace_grants', 'aiuditor_workspace_decisions'} <= set(entry['tables'])
    assert all(table.startswith('aiuditor_') or table in {'service_tenants', 'service_outbox'} for table in entry['tables'])
    assert not list(schema_startup.ROOT.glob('**/hypermesh*'))


def test_installed_event_factory_uses_owned_outbox_without_a_legacy_database():
    from api.infrastructure.messaging.tenant_event_publisher import resolve_event_publisher
    from controlplane_events.publisher import OwnedOutboxPublisher
    publisher = resolve_event_publisher(service_name='aiuditor', service_bus_connection_string=None,
                                        database_url='postgresql://unused@localhost/owner')
    assert isinstance(publisher, OwnedOutboxPublisher)


@pytest.mark.parametrize(
    ('revision', 'tables', 'error'),
    [
        ('aiuditor_0073_additive', {'aiuditor_policies'}, None),
        ('aiuditor_0073_additive', set(), 'missing tables'),
        ('aiuditor_0072_fixture', {'aiuditor_policies'}, 'not newer'),
        ('aiuditor_0071_different', {'aiuditor_policies'}, 'not newer'),
        ('aiuditor_0053_unknown', {'aiuditor_policies'}, 'not newer'),
        ('payment_9999_foreign', {'aiuditor_policies'}, 'not this owner chain'),
    ],
)
def test_owner_ahead_requires_newer_owner_revision_and_complete_tables(revision, tables, error):
    from aiuditor_service.migration_state import require_owner_ahead

    args = (revision, schema_startup.owner_head(), {'aiuditor_policies'}, tables)
    if error:
        with pytest.raises(ValueError, match=error):
            require_owner_ahead(*args)
    else:
        require_owner_ahead(*args)


def test_owner_revisions_fit_alembic_version_column():
    script = schema_startup.ScriptDirectory.from_config(schema_startup.owner_config())
    for migration in script.walk_revisions():
        assert len(migration.revision) <= 32, migration.revision
