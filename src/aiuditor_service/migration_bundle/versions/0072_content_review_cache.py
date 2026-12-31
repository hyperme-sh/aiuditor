"""Short-lived content review replay rows; no prompt text."""
import sqlalchemy as sa
from alembic import op

revision = "aiuditor_0072_content_review_cache"
down_revision = "aiuditor_0071_enforcement_claim"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "aiuditor_content_reviews",
        sa.Column("tenant_id", sa.Uuid(), nullable=False),
        sa.Column("cache_key", sa.String(64), nullable=False),
        sa.Column("request_id", sa.Uuid(), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("record", sa.JSON(), nullable=False),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("tenant_id", "cache_key"),
    )
    op.execute("ALTER TABLE aiuditor_content_reviews ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE aiuditor_content_reviews FORCE ROW LEVEL SECURITY")
    op.execute(
        """CREATE POLICY tenant_isolation ON aiuditor_content_reviews
            USING (tenant_id::text = nullif(current_setting('app.current_tenant_id', true), ''))
            WITH CHECK (tenant_id::text = nullif(current_setting('app.current_tenant_id', true), ''))"""
    )


def downgrade():
    op.drop_table("aiuditor_content_reviews")