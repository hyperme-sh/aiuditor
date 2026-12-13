"""Bootstrap or upgrade only AIuditor's schema from its packaged owner bundle."""
import json
import logging
import os
from pathlib import Path
from alembic import command
from alembic.config import Config
from alembic.script import ScriptDirectory
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.schema import CreateTable
from controlplane_db.models import Tenant
from controlplane_events.store import normalize_sync_url
from aiuditor_service.migration_state import revision_missing, require_owner_ahead
from controlplane_tenancy.marketplace import MARKETPLACE_TENANT_ID, ensure_marketplace_tenant
from aiuditor_service.package import witness_uses_memory_persist
from aiuditor_service.role import AiuditorRole, resolve_role

OWNER = 'aiuditor'
ROOT = Path(__file__).with_name('migration_bundle')
_SERVER_AUTHORITY_ROLES = frozenset({
    'pg_execute_server_program', 'pg_read_server_files', 'pg_write_server_files',
})


def _engine(url):
    return create_engine(normalize_sync_url(url), pool_pre_ping=True)


def owner_config(connection=None):
    config = Config()
    config.set_main_option('script_location', str(ROOT))
    config.set_main_option('path_separator', 'os')
    config.set_main_option('version_locations', str(ROOT / 'versions'))
    config.attributes['version_table'] = 'alembic_version_aiuditor'
    if connection is not None:
        config.attributes['connection'] = connection
    return config


def owner_head():
    return ScriptDirectory.from_config(owner_config()).get_current_head()


def lock_owner_migrations(connection):
    connection.execute(text("SELECT pg_advisory_xact_lock(hashtextextended('aiuditor-owner-migrations', 0))"))


def upgrade_schema(url):
    entry = json.loads((ROOT / 'owner.json').read_text())
    engine = _engine(url)
    try:
        with engine.begin() as connection:
            lock_owner_migrations(connection)
            tables = set(inspect(connection).get_table_names(schema='public'))
            revision = None
            if not tables:
                connection.execute(text('SET LOCAL search_path TO public'))
                connection.execute(CreateTable(Tenant.__table__, include_foreign_key_constraints=[]))
            else:
                if entry['version_table'] not in tables:
                    raise ValueError(f'{OWNER}: cannot bootstrap a nonempty unversioned schema')
                revisions = connection.execute(text('SELECT version_num FROM public.alembic_version_aiuditor')).scalars().all()
                if len(revisions) != 1:
                    raise ValueError(f'{OWNER}: exactly one adopted owner revision is required')
                revision = revisions[0]
            script = ScriptDirectory.from_config(owner_config())
            if revision is not None and revision_missing(script, revision):
                require_owner_ahead(revision, script.get_current_head(), entry['tables'], tables)
                logging.getLogger(__name__).warning('Skipping unknown newer AIuditor revision %s', revision)
            else:
                command.upgrade(owner_config(connection), 'head')
            missing = sorted(set(entry['tables']) - set(inspect(connection).get_table_names(schema='public')))
            if missing:
                raise ValueError(f'{OWNER}: schema is missing required owner tables: {missing}')
            ensure_marketplace_tenant(connection)
    finally:
        engine.dispose()


def check_witness_schema(url):
    """A SQL witness validates an adopted schema without acquiring write authority."""
    entry = json.loads((ROOT / 'owner.json').read_text())
    engine = _engine(url)
    try:
        with engine.begin() as connection:
            connection.execute(text('SET TRANSACTION READ ONLY'))
            tables = set(inspect(connection).get_table_names(schema='public'))
            if entry['version_table'] not in tables:
                raise ValueError('witness: provision the owner schema before startup')
            revisions = connection.execute(text('SELECT version_num FROM public.alembic_version_aiuditor')).scalars().all()
            if len(revisions) != 1:
                raise ValueError('witness: provision exactly one owner revision before startup')
            script = ScriptDirectory.from_config(owner_config())
            head = script.get_current_head()
            revision = revisions[0]
            if revision != head:
                if not revision_missing(script, revision):
                    raise ValueError('witness: provision the candidate owner revision before startup')
                require_owner_ahead(revision, head, entry['tables'], tables)
            missing = sorted(set(entry['tables']) - tables)
            if missing:
                raise ValueError(f'witness: schema is missing required owner tables: {missing}')
    finally:
        engine.dispose()


def check_runtime_schema(url):
    """Check an explicitly provisioned owner without migration or tenant writes."""
    entry = json.loads((ROOT / 'owner.json').read_text())
    engine = _engine(url)
    try:
        with engine.begin() as connection:
            connection.execute(text('SET TRANSACTION READ ONLY'))
            if connection.scalar(text('SELECT current_schema()')) != 'public':
                raise ValueError('runtime: public owner schema must be explicitly provisioned')
            tables = set(inspect(connection).get_table_names(schema='public'))
            required = set(entry['tables']) | {entry['version_table'], 'tenants'}
            if required - tables:
                raise ValueError('runtime: provision all required owner tables before startup')
            revisions = connection.execute(text('SELECT version_num FROM public.alembic_version_aiuditor')).scalars().all()
            if len(revisions) != 1:
                raise ValueError('runtime: exactly one owner revision is required')
            script = ScriptDirectory.from_config(owner_config())
            head = script.get_current_head()
            revision = revisions[0]
            if revision != head:
                if not revision_missing(script, revision):
                    raise ValueError('runtime: upgrade the owner schema to the image revision before startup')
                require_owner_ahead(revision, head, entry['tables'], tables)
            # Follow effective and acquirable authority: an actor may SET one
            # role, inherit another owner, or use ADMIN to enable a repair role.
            roles = connection.execute(text(
                "WITH RECURSIVE reachable(oid) AS ("
                "SELECT oid FROM pg_roles WHERE rolname IN (current_user,session_user) "
                "UNION SELECT m.roleid FROM pg_auth_members m JOIN reachable r ON m.member=r.oid "
                "WHERE m.inherit_option OR m.set_option OR m.admin_option) "
                "SELECT rolname,(rolsuper OR rolbypassrls OR rolcreatedb OR rolcreaterole OR rolreplication) "
                "FROM pg_roles WHERE oid IN (SELECT oid FROM reachable) LIMIT 1001"
            )).all()
            if not roles or len(roles) > 1000:
                raise ValueError('runtime: database role authority is unavailable')
            for role, privileged in roles:
                if role in _SERVER_AUTHORITY_ROLES:
                    raise ValueError('runtime: server file and execution authority is forbidden')
                if privileged or connection.scalar(text(
                    "SELECT has_schema_privilege(:role,'public','CREATE') "
                    "OR EXISTS(SELECT 1 FROM pg_namespace WHERE nspname='public' "
                    "AND nspowner=(SELECT oid FROM pg_roles WHERE rolname=:role)) "
                    "OR EXISTS(SELECT 1 FROM pg_database WHERE datname=current_database() "
                    "AND datdba=(SELECT oid FROM pg_roles WHERE rolname=:role))"
                ), {'role': role}):
                    raise ValueError('runtime: migration authority is forbidden')
                for table in ('tenants', entry['version_table']):
                    if connection.scalar(text(
                        "SELECT has_table_privilege(:role,:table,'INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER') "
                        "OR has_any_column_privilege(:role,:table,'INSERT,UPDATE,REFERENCES')"
                    ), {'role': role, 'table': 'public.' + table}):
                        raise ValueError('runtime: tenant and migration metadata must be read only')
                if connection.scalar(text(
                    "SELECT EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace "
                    "WHERE n.nspname='public' AND c.relowner=(SELECT oid FROM pg_roles WHERE rolname=:role) "
                    "AND c.relname = ANY(:tables))"
                ), {'role': role, 'tables': sorted(required)}):
                    raise ValueError('runtime: owner table authority is forbidden')
                if connection.scalar(text(
                    "SELECT EXISTS(SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace "
                    "WHERE n.nspname='public' AND p.prosecdef AND has_function_privilege(:role,p.oid,'EXECUTE'))"
                ), {'role': role}):
                    raise ValueError('runtime: security definer authority is forbidden')
            active = connection.scalar(text('SELECT is_active FROM public.tenants WHERE id=:id'), {'id': MARKETPLACE_TENANT_ID})
            if active is not True:
                raise ValueError('runtime: configured marketplace tenant must already be active')
    finally:
        engine.dispose()


def main() -> int:
    role = resolve_role()
    url = os.environ.get('DATABASE_URL', '').strip()
    if role is AiuditorRole.WITNESS:
        if not witness_uses_memory_persist(role, url):
            check_witness_schema(url)
        return 0
    if not url:
        raise ValueError('DATABASE_URL is required for owner schema startup')
    mode = os.environ.get('AIUDITOR_SCHEMA_STARTUP', 'upgrade')
    if mode == 'verify':
        check_runtime_schema(url)
    elif mode == 'upgrade':
        upgrade_schema(url)
    else:
        raise ValueError('AIUDITOR_SCHEMA_STARTUP must be upgrade or verify')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
