import hashlib
import hmac
import os
import re
import secrets
from datetime import timedelta

from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from .db import Audit, Login, User, utcnow
from .service import Problem, audit

ROLES = ("viewer", "analyst", "admin")
LIFETIME = timedelta(hours=12)
MAX_FAILURES, WINDOW = 10, timedelta(minutes=15)


def hash_password(password: str, salt: bytes | None = None) -> str:
    salt = salt or os.urandom(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, n=2**15, r=8, p=1, maxmem=64 * 1024 * 1024)
    return f"{salt.hex()}${digest.hex()}"


_DUMMY = hash_password(secrets.token_hex())


def _matches(password: str, stored: str) -> bool:
    return hmac.compare_digest(hash_password(password, bytes.fromhex(stored.split("$")[0])), stored)


def create_user(db: Session, actor: str, username: str, password: str, role: str) -> User:
    if role not in ROLES:
        raise Problem(f"Role must be one of {', '.join(ROLES)}")
    if not re.fullmatch(r"[A-Za-z0-9._@-]{2,64}", username):
        raise Problem("User names have 2-64 letters, digits or . _ @ -")
    if len(password) < 12:
        raise Problem("Passwords need at least 12 characters")
    if db.scalar(select(User.id).where(User.username == username)):
        raise Problem("That user already exists", 409)
    user = User(username=username, password_hash=hash_password(password), role=role)
    db.add(user)
    audit(db, actor, "user.create", username, role=role)
    db.commit()
    return user


def remove_user(db: Session, actor: str, username: str) -> None:
    user = db.scalar(select(User).where(User.username == username))
    if not user:
        raise Problem("No such user", 404)
    db.execute(delete(Login).where(Login.user_id == user.id))
    db.delete(user)
    audit(db, actor, "user.remove", username)
    db.commit()


def login(db: Session, username: str, password: str) -> tuple[str, User]:
    # shortcut: the limit is per user name, so an attacker can lock a user out for 15 minutes; add a per-address
    # limit in the reverse proxy when the dashboard is reachable from the internet
    name = username[:64]
    failures = db.scalar(select(func.count(Audit.id)).where(
        Audit.action == "login.failed", Audit.subject == name, Audit.at > utcnow() - WINDOW))
    if failures >= MAX_FAILURES:
        raise Problem("Too many failed logins. Try again in 15 minutes", 429)
    user = db.scalar(select(User).where(User.username == name))
    if not _matches(password, user.password_hash if user else _DUMMY) or not user:
        audit(db, name, "login.failed", name)
        db.commit()
        raise Problem("Wrong user name or password", 401)
    token = secrets.token_urlsafe(32)
    db.execute(delete(Login).where(Login.expires_at < utcnow()))
    db.add(Login(token_hash=_digest(token), user_id=user.id, expires_at=utcnow() + LIFETIME))
    audit(db, name, "login", name)
    db.commit()
    return token, user


def logout(db: Session, token: str) -> None:
    db.execute(delete(Login).where(Login.token_hash == _digest(token)))
    db.commit()


def user_for(db: Session, token: str | None) -> User | None:
    entry = db.get(Login, _digest(token)) if token else None
    return entry.user if entry and entry.expires_at > utcnow() else None


def _digest(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()
