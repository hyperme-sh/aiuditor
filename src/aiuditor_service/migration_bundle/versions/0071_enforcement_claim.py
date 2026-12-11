"""Lease tenant-scoped violation delivery without reserving a PostgreSQL session."""
import sqlalchemy as sa
from alembic import op

revision = "aiuditor_0071_enforcement_claim"
down_revision = "aiuditor_0070_crawl_lease"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("aiuditor_violations", sa.Column("claim_token", sa.Uuid()))
    op.add_column("aiuditor_violations", sa.Column("claim_until", sa.DateTime(timezone=True)))


def downgrade():
    op.drop_column("aiuditor_violations", "claim_until")
    op.drop_column("aiuditor_violations", "claim_token")
