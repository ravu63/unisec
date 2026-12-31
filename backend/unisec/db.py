from datetime import UTC, datetime
from functools import lru_cache

from sqlalchemy import JSON, ForeignKey, Index, String, Text, UniqueConstraint, create_engine
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, relationship

from . import config


def utcnow() -> datetime:
    """Naive UTC everywhere: SQLite drops time zones, PostgreSQL would keep them."""
    return datetime.now(UTC).replace(tzinfo=None)


class Base(DeclarativeBase):
    pass


class User(Base):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(String(64), unique=True)
    password_hash: Mapped[str] = mapped_column(String(255))
    role: Mapped[str] = mapped_column(String(16))
    created_at: Mapped[datetime] = mapped_column(default=utcnow)


class Login(Base):
    __tablename__ = "logins"
    token_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"))
    expires_at: Mapped[datetime]
    user: Mapped[User] = relationship()


class Asset(Base):
    __tablename__ = "assets"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(200))
    kind: Mapped[str] = mapped_column(String(16))
    target: Mapped[str] = mapped_column(String(2000))
    ports: Mapped[str | None] = mapped_column(String(500))
    authorized: Mapped[bool] = mapped_column(default=True)
    authorized_by: Mapped[str] = mapped_column(String(200))
    authorization_note: Mapped[str] = mapped_column(Text)
    authorized_at: Mapped[datetime] = mapped_column(default=utcnow)
    created_at: Mapped[datetime] = mapped_column(default=utcnow)


class Scan(Base):
    __tablename__ = "scans"
    id: Mapped[int] = mapped_column(primary_key=True)
    asset_id: Mapped[int] = mapped_column(ForeignKey("assets.id"), index=True)
    status: Mapped[str] = mapped_column(String(16), default="queued")
    requested_by: Mapped[str] = mapped_column(String(200))
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    started_at: Mapped[datetime | None]
    finished_at: Mapped[datetime | None]
    error: Mapped[str | None] = mapped_column(Text)
    checks: Mapped[dict] = mapped_column(JSON, default=dict)  # check name -> "ok" / "skipped: ..." / "error: ..."
    finding_count: Mapped[int] = mapped_column(default=0)
    asset: Mapped[Asset] = relationship()


class FindingRow(Base):
    __tablename__ = "findings"
    __table_args__ = (UniqueConstraint("asset_id", "fingerprint"), Index("ix_finding_filter", "status", "severity"))
    id: Mapped[int] = mapped_column(primary_key=True)
    asset_id: Mapped[int] = mapped_column(ForeignKey("assets.id"))
    fingerprint: Mapped[str] = mapped_column(String(64))
    rule_id: Mapped[str] = mapped_column(String(300))
    title: Mapped[str] = mapped_column(Text)
    severity: Mapped[str] = mapped_column(String(16))
    description: Mapped[str] = mapped_column(Text)
    remediation: Mapped[str] = mapped_column(Text)
    location: Mapped[str] = mapped_column(Text)
    evidence: Mapped[str] = mapped_column(Text)
    cwe: Mapped[str | None] = mapped_column(String(32))
    cve: Mapped[str | None] = mapped_column(String(64))
    cvss: Mapped[float | None]
    references: Mapped[list] = mapped_column("refs", JSON)
    source: Mapped[str] = mapped_column(String(64))
    status: Mapped[str] = mapped_column(String(16), default="open")
    first_seen: Mapped[datetime] = mapped_column(default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(default=utcnow)
    asset: Mapped[Asset] = relationship()


class ScanFinding(Base):
    """Which findings each scan saw, so that history survives status changes."""
    __tablename__ = "scan_findings"
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id"), primary_key=True)
    finding_id: Mapped[int] = mapped_column(ForeignKey("findings.id"), primary_key=True, index=True)


class Audit(Base):
    __tablename__ = "audit"
    id: Mapped[int] = mapped_column(primary_key=True)
    at: Mapped[datetime] = mapped_column(default=utcnow, index=True)
    actor: Mapped[str] = mapped_column(String(200))
    action: Mapped[str] = mapped_column(String(64))
    subject: Mapped[str] = mapped_column(String(300))
    detail: Mapped[dict] = mapped_column(JSON, default=dict)


@lru_cache
def _engine(url: str):
    return create_engine(url, pool_pre_ping=True)


def init_db() -> None:
    # shortcut: create_all never alters existing tables, add Alembic before the first schema change after release
    Base.metadata.create_all(_engine(config.database_url()))


def session() -> Session:
    return Session(_engine(config.database_url()), expire_on_commit=False)
