from datetime import UTC, datetime
from functools import lru_cache
from pathlib import Path

from sqlalchemy import JSON, ForeignKey, Index, String, Text, UniqueConstraint, create_engine, inspect, text
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, relationship, validates

from . import config

MIGRATIONS = Path(__file__).parent / "migrations"
HEAD = "0008"  # the newest file in migrations/versions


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
    schedule: Mapped[str | None] = mapped_column(String(16))  # a key of service.EVERY; unset: no automatic scans
    next_scan_at: Mapped[datetime | None]
    components: Mapped[list | None] = mapped_column(JSON(none_as_null=True), deferred=True)  # schema.Component; can be long
    components_at: Mapped[datetime | None]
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
    checks: Mapped[dict] = mapped_column(JSON, default=dict)  # check name -> "ok" / "partial: ..." / "skipped: ..." / "error: ..."
    finding_count: Mapped[int] = mapped_column(default=0)
    told: Mapped[bool | None]  # the failure of an automatic scan was dealt with: a message, or silence on purpose
    asset: Mapped[Asset] = relationship()


class Threat(Base):
    """What public sources say about attacks on a CVE. Refreshed by scans."""
    __tablename__ = "threats"
    cve: Mapped[str] = mapped_column(String(64), primary_key=True)
    exploited_since: Mapped[str | None] = mapped_column(String(10))  # date it was added to CISA's list of exploited CVEs
    epss: Mapped[float | None]  # probability of an attack in the next 30 days, 0 to 1
    checked_at: Mapped[datetime] = mapped_column(default=utcnow)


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
    closed_at: Mapped[datetime | None]  # follows status
    asset: Mapped[Asset] = relationship()
    threat: Mapped[Threat | None] = relationship(primaryjoin="foreign(FindingRow.cve) == Threat.cve", viewonly=True, lazy="joined")

    @validates("status")
    def _close(self, _key: str, status: str) -> str:
        self.closed_at = None if status in ("open", "acknowledged") else self.closed_at or utcnow()
        return status

    @property
    def exploited(self) -> bool:
        return bool(self.threat and self.threat.exploited_since)

    @property
    def epss(self) -> float | None:
        return self.threat.epss if self.threat else None


class ScanFinding(Base):
    """Which findings each scan saw, so that history survives status changes."""
    __tablename__ = "scan_findings"
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id"), primary_key=True)
    finding_id: Mapped[int] = mapped_column(ForeignKey("findings.id"), primary_key=True, index=True)


class TrustCheck(Base):
    """A first look at a repository or package of somebody else. It is no asset, and its findings are not tracked."""
    __tablename__ = "trust_checks"
    id: Mapped[int] = mapped_column(primary_key=True)
    target: Mapped[str] = mapped_column(String(2000))
    status: Mapped[str] = mapped_column(String(16), default="queued")
    requested_by: Mapped[str] = mapped_column(String(200))
    authorization_note: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    finished_at: Mapped[datetime | None]
    error: Mapped[str | None] = mapped_column(Text)
    result: Mapped[str | None] = mapped_column(String(200))
    details: Mapped[dict | None] = mapped_column(JSON(none_as_null=True), deferred=True)  # checks, overviews and findings


class Watched(Base):
    """A package whose updates are looked at every day, see watch.py"""
    __tablename__ = "watched"
    id: Mapped[int] = mapped_column(primary_key=True)
    package: Mapped[str] = mapped_column(String(300), unique=True)  # npm:name
    version: Mapped[str | None] = mapped_column(String(300))  # the last one that was fine, or accepted. Unset: not looked at yet
    seen: Mapped[str | None] = mapped_column(String(300))  # the latest one that was compared with it
    result: Mapped[str | None] = mapped_column(String(500))  # why the latest one waits for somebody to look at it
    malware: Mapped[str | None] = mapped_column(String(300))  # which of the two is recorded as malware
    check_id: Mapped[int | None]  # of the trust check; it may be gone
    error: Mapped[str | None] = mapped_column(Text)
    failures: Mapped[int] = mapped_column(default=0)  # in a row
    told: Mapped[str | None] = mapped_column(Text)  # what the last message said
    requested_by: Mapped[str] = mapped_column(String(200))
    authorization_note: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    checked_at: Mapped[datetime | None]
    next_check_at: Mapped[datetime] = mapped_column(default=utcnow)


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


class NewerDatabase(RuntimeError):
    pass


def _version(con) -> str | None:
    return con.scalar(text("SELECT version_num FROM alembic_version")) if inspect(con).has_table("alembic_version") else None


def init_db() -> None:
    """Create the tables, or bring those of an older release up to date. All or nothing; existing data stays."""
    engine = _engine(config.database_url())
    with engine.connect() as con:
        if _version(con) == HEAD:
            return
    from alembic import command
    from alembic.config import Config
    from alembic.script import ScriptDirectory

    with engine.begin() as con:
        # One process at a time. SQLite would otherwise commit after every statement and could stop halfway.
        con.execute(text("SELECT pg_advisory_xact_lock(7203150)" if engine.dialect.name == "postgresql" else "BEGIN IMMEDIATE"))
        settings = Config()
        settings.set_main_option("script_location", str(MIGRATIONS).replace("%", "%%"))
        settings.attributes["connection"] = con
        version = _version(con)
        if version and version not in {s.revision for s in ScriptDirectory.from_config(settings).walk_revisions()}:
            raise NewerDatabase("This database was used by a newer version of unisec. Install that version again, or a later one.")
        if not version and inspect(con).has_table("findings"):
            command.stamp(settings, "0001")  # made by release 0.1.0, which kept no version
        command.upgrade(settings, "head")


def session() -> Session:
    return Session(_engine(config.database_url()), expire_on_commit=False)
