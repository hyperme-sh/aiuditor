"""Store renewable crawl claims on the owner row for transaction-pooled replicas."""
import sqlalchemy as sa
from alembic import op

revision = "aiuditor_0070_crawl_lease"
down_revision = "aiuditor_0069_workspace_tools"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("aiuditor_crawl_state", sa.Column("lease_until", sa.DateTime(timezone=True)))
    # Older replicas do not inspect lease_until before replacing the run ID.
    op.execute("""
        CREATE FUNCTION public.aiuditor_guard_crawl_claim() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            IF OLD.lease_until > clock_timestamp() AND NEW.run_id <> OLD.run_id THEN
                RAISE EXCEPTION 'Crawl claim is active' USING ERRCODE = '55P03';
            END IF;
            RETURN NEW;
        END;
        $$
    """)
    op.execute("""
        CREATE TRIGGER protect_crawl_claim BEFORE UPDATE OF run_id ON public.aiuditor_crawl_state
        FOR EACH ROW EXECUTE FUNCTION public.aiuditor_guard_crawl_claim()
    """)


def downgrade():
    op.execute("DROP TRIGGER protect_crawl_claim ON public.aiuditor_crawl_state")
    op.execute("DROP FUNCTION public.aiuditor_guard_crawl_claim()")
    op.drop_column("aiuditor_crawl_state", "lease_until")
