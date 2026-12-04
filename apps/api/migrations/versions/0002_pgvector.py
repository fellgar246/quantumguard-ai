"""Activate the packaged vector extension."""

from alembic import op

revision = "0002_pgvector"
down_revision = "0001_application_schema"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("CREATE EXTENSION vector WITH SCHEMA public")


def downgrade() -> None:
    op.execute("DROP EXTENSION vector RESTRICT")
