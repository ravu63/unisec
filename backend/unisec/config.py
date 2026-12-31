"""Settings, read from the environment at call time so tests and containers can change them."""
import os

ENV = os.environ.get


def flag(name: str, default: str = "0") -> bool:
    return ENV(name, default).strip().lower() in ("1", "true", "yes", "on")


def database_url() -> str:
    return ENV("DATABASE_URL", "sqlite:///unisec.db")


def broker_url() -> str | None:
    """Set: scans run on Celery workers. Unset: scans run in a thread of the API process."""
    return ENV("CELERY_BROKER_URL") or None


def allow_private() -> bool:
    """Permit loopback/private targets. Off by default: a server could otherwise be used to probe its own LAN."""
    return flag("UNISEC_ALLOW_PRIVATE")


def offline() -> bool:
    """Never send package names or service versions to OSV/NVD."""
    return flag("UNISEC_OFFLINE")


def scan_root() -> str | None:
    """Only directory from which API users may scan files. Unset: API users can scan git URLs only."""
    return ENV("UNISEC_SCAN_ROOT") or None
