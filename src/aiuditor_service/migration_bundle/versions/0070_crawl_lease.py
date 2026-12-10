"""Store renewable crawl claims on the owner row for transaction-pooled replicas."""
import sqlalchemy as sa
from alembic import op

revision = "aiuditor_0070_crawl_lease"
down_revision = "aiuditor_0069_workspace_tools"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("aiuditor_crawl_state", sa.Column("lease_until", sa.DateTime(timezone=True)))


def downgrade():
    op.drop_column("aiuditor_crawl_state", "lease_until")
