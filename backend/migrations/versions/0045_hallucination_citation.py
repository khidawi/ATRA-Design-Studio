"""The seeded hallucination rule cited AI Act Art. 50, which is about transparency. Accuracy of outputs is Art. 15.

Revision ID: 0045
Revises: 0044
Seeding never rewrites an existing row, so a database already seeded needs this. Only the seeded text is changed: a rule an organisation has edited is left alone.
"""
from alembic import op

revision = "0045"
down_revision = "0044"
branch_labels = None
depends_on = None

OLD = ("Art. 50", "Transparency obligations / disclosure of generated content")
NEW = ("Art. 15", "Accuracy and robustness of outputs (high-risk systems)")


def _set(to, was) -> None:
    op.execute("UPDATE rules SET citation = '%s', title = '%s' WHERE rule_key = 'EUAI-ART50-HALLU' AND origin = 'SEED' AND citation = '%s' AND title = '%s'" % (*to, *was))


def upgrade() -> None:
    _set(NEW, OLD)


def downgrade() -> None:
    _set(OLD, NEW)
