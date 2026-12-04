"""Create the application namespace."""

from alembic import op

revision = "0001_application_schema"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("CREATE SCHEMA quantumguard")


def downgrade() -> None:
    op.execute("DROP SCHEMA quantumguard RESTRICT")
