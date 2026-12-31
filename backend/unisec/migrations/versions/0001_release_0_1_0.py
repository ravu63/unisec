"""The tables of release 0.1.0. Never change this file: databases of that release are taken to be in this state."""
import sqlalchemy as sa
from alembic import op

revision, down_revision = "0001", None


def upgrade():
    op.create_table("users", sa.Column("id", sa.Integer, primary_key=True), sa.Column("username", sa.String(64), nullable=False),
                    sa.Column("password_hash", sa.String(255), nullable=False), sa.Column("role", sa.String(16), nullable=False),
                    sa.Column("created_at", sa.DateTime, nullable=False), sa.UniqueConstraint("username"))
    op.create_table("logins", sa.Column("token_hash", sa.String(64), primary_key=True),
                    sa.Column("user_id", sa.Integer, sa.ForeignKey("users.id"), nullable=False),
                    sa.Column("expires_at", sa.DateTime, nullable=False))
    op.create_table("assets", sa.Column("id", sa.Integer, primary_key=True), sa.Column("name", sa.String(200), nullable=False),
                    sa.Column("kind", sa.String(16), nullable=False), sa.Column("target", sa.String(2000), nullable=False),
                    sa.Column("ports", sa.String(500)), sa.Column("authorized", sa.Boolean, nullable=False),
                    sa.Column("authorized_by", sa.String(200), nullable=False), sa.Column("authorization_note", sa.Text, nullable=False),
                    sa.Column("authorized_at", sa.DateTime, nullable=False), sa.Column("created_at", sa.DateTime, nullable=False))
    op.create_table("scans", sa.Column("id", sa.Integer, primary_key=True),
                    sa.Column("asset_id", sa.Integer, sa.ForeignKey("assets.id"), nullable=False),
                    sa.Column("status", sa.String(16), nullable=False), sa.Column("requested_by", sa.String(200), nullable=False),
                    sa.Column("created_at", sa.DateTime, nullable=False), sa.Column("started_at", sa.DateTime),
                    sa.Column("finished_at", sa.DateTime), sa.Column("error", sa.Text), sa.Column("checks", sa.JSON, nullable=False),
                    sa.Column("finding_count", sa.Integer, nullable=False))
    op.create_index("ix_scans_asset_id", "scans", ["asset_id"])
    op.create_table("findings", sa.Column("id", sa.Integer, primary_key=True),
                    sa.Column("asset_id", sa.Integer, sa.ForeignKey("assets.id"), nullable=False),
                    sa.Column("fingerprint", sa.String(64), nullable=False), sa.Column("rule_id", sa.String(300), nullable=False),
                    *(sa.Column(c, sa.Text, nullable=False) for c in ("title", "description", "remediation", "location", "evidence")),
                    sa.Column("severity", sa.String(16), nullable=False), sa.Column("cwe", sa.String(32)), sa.Column("cve", sa.String(64)),
                    sa.Column("cvss", sa.Double), sa.Column("refs", sa.JSON, nullable=False), sa.Column("source", sa.String(64), nullable=False),
                    sa.Column("status", sa.String(16), nullable=False), sa.Column("first_seen", sa.DateTime, nullable=False),
                    sa.Column("last_seen", sa.DateTime, nullable=False), sa.UniqueConstraint("asset_id", "fingerprint"))
    op.create_index("ix_finding_filter", "findings", ["status", "severity"])
    op.create_table("scan_findings", sa.Column("scan_id", sa.Integer, sa.ForeignKey("scans.id"), primary_key=True),
                    sa.Column("finding_id", sa.Integer, sa.ForeignKey("findings.id"), primary_key=True))
    op.create_index("ix_scan_findings_finding_id", "scan_findings", ["finding_id"])
    op.create_table("audit", sa.Column("id", sa.Integer, primary_key=True), sa.Column("at", sa.DateTime, nullable=False),
                    sa.Column("actor", sa.String(200), nullable=False), sa.Column("action", sa.String(64), nullable=False),
                    sa.Column("subject", sa.String(300), nullable=False), sa.Column("detail", sa.JSON, nullable=False))
    op.create_index("ix_audit_at", "audit", ["at"])
