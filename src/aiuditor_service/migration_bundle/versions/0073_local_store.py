"""Keep tenant partitions local without directory foreign keys."""
import sqlalchemy as sa
from alembic import op

revision = 'aiuditor_0073_local_store'
down_revision = 'aiuditor_0072_content_cache'
branch_labels = None
depends_on = None

# Fixed at this revision. Never alter unrelated tables in an adopted schema.
_HYDRATED = (
    'aiuditor_admissions', 'aiuditor_approvals', 'aiuditor_candidates',
    'aiuditor_catalog', 'aiuditor_connections', 'aiuditor_contracts',
    'aiuditor_envelopes', 'aiuditor_policies', 'aiuditor_suite_members',
    'aiuditor_sustained_envelopes', 'aiuditor_violations',
)
_OWNED = _HYDRATED + (
    'aiuditor_content_reviews', 'aiuditor_crawl_state', 'aiuditor_machine_identities',
    'aiuditor_private_model_admissions', 'aiuditor_envelope_reports',
    'aiuditor_parent_snapshots', 'service_tenants', 'service_outbox',
    'aiuditor_access_policies', 'aiuditor_access_policy_events',
    'aiuditor_access_dispatches', 'aiuditor_access_dreams',
    'aiuditor_workspace_connections', 'aiuditor_workspace_grants',
    'aiuditor_workspace_decisions',
)


def upgrade():
    db = op.get_bind()
    keys = db.execute(sa.text("""
        SELECT t.relname, c.conname FROM pg_constraint c
        JOIN pg_class t ON t.oid = c.conrelid
        WHERE t.relnamespace = 'public'::regnamespace AND c.contype = 'f'
        AND c.confrelid = 'public.tenants'::regclass
    """)).all()
    for table, name in keys:
        if table in _OWNED:
            op.drop_constraint(name, table, schema='public', type_='foreignkey')

    for table in _HYDRATED:
        # The transactional DDL lock spans backfill and trigger installation.
        # Only the table owner can enumerate pre-existing partitions here.
        relation = 'public.' + db.dialect.identifier_preparer.quote_identifier(table)
        forced = db.scalar(sa.text(
            'SELECT relforcerowsecurity FROM pg_class WHERE oid = to_regclass(:name)'
        ), {'name': relation})
        if forced:
            op.execute(f'ALTER TABLE {relation} NO FORCE ROW LEVEL SECURITY')
        op.execute(f'''INSERT INTO public.service_tenants(tenant_id)
            SELECT DISTINCT tenant_id FROM {relation} ON CONFLICT DO NOTHING''')
        if forced:
            op.execute(f'ALTER TABLE {relation} FORCE ROW LEVEL SECURITY')
        op.execute(f'''CREATE TRIGGER remember_store_tenant AFTER INSERT OR UPDATE OF tenant_id
            ON {relation} FOR EACH ROW EXECUTE FUNCTION public.aiuditor_remember_event_tenant()''')


def downgrade():
    raise RuntimeError('Tenant ownership cannot be reconstructed from opaque IDs')
