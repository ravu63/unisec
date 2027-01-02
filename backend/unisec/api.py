import threading
from contextlib import asynccontextmanager
from typing import Annotated, Literal

from fastapi import BackgroundTasks, Cookie, Depends, FastAPI, Query, Request, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session, joinedload

from . import advice, ai, auth, config, engine, jobs, notify, reports, service, watch
from .db import Asset, Audit, FindingRow, Scan, TrustCheck, User, Watched, init_db, session
from .schema import Kind, Severity, Status
from .service import Problem

COOKIE = "unisec_session"


@asynccontextmanager
async def lifespan(_app):
    init_db()
    stop = threading.Event()
    threading.Thread(target=jobs.run_schedule, args=(stop,), daemon=True, name="schedule").start()
    yield
    stop.set()


app = FastAPI(title="unisec", version="0.3.0", lifespan=lifespan)


@app.exception_handler(Problem)
def problem(_r: Request, e: Problem):
    return JSONResponse({"detail": str(e)}, e.code)


def database():
    with session() as s:
        yield s


Db = Annotated[Session, Depends(database)]


def current(db: Db, unisec_session: Annotated[str | None, Cookie()] = None) -> User:
    user = auth.user_for(db, unisec_session)
    if not user:
        raise Problem("Please log in", 401)
    return user


def needs(role: str):
    def check(user: Annotated[User, Depends(current)]) -> User:
        if auth.ROLES.index(user.role) < auth.ROLES.index(role):
            raise Problem(f"This needs the {role} role", 403)
        return user
    return Depends(check)


Viewer = Annotated[User, needs("viewer")]
Analyst = Annotated[User, needs("analyst")]
Admin = Annotated[User, needs("admin")]


class Credentials(BaseModel):
    username: str = Field(max_length=64)
    password: str = Field(max_length=256)


class NewUser(Credentials):
    role: Literal["viewer", "analyst", "admin"]


class NewAsset(BaseModel):
    name: str = Field("", max_length=200)
    kind: Kind
    target: str = Field(min_length=1, max_length=2000)
    ports: str | None = Field(None, max_length=500)
    authorization: str = Field(max_length=2000)


class Authorization(BaseModel):
    authorized: bool
    note: str = Field("", max_length=2000)


class Schedule(BaseModel):
    every: Literal["daily", "weekly", "monthly"] | None


class NewScan(BaseModel):
    asset_id: int


NO_NUL = r"^[^\x00]*$"  # PostgreSQL cannot store it


class NewTrustCheck(BaseModel):
    target: str = Field(min_length=1, max_length=2000, pattern=NO_NUL)
    authorization: str = Field(max_length=2000, pattern=NO_NUL)


class NewWatched(BaseModel):
    packages: str = Field(min_length=1, max_length=20_000, pattern=NO_NUL)
    authorization: str = Field(max_length=2000, pattern=NO_NUL)


class Accepted(BaseModel):
    version: str = Field(max_length=300, pattern=NO_NUL)


class NewStatus(BaseModel):
    status: Status
    note: str = Field("", max_length=2000)


class Filters(BaseModel):
    asset_id: int | None = None
    scan_id: int | None = None
    kind: Kind | None = None
    severity: list[Severity] = []
    status: list[Status] = []
    q: str | None = Field(None, max_length=200)


class Page(Filters):
    limit: int = Field(50, ge=1, le=500)
    offset: int = Field(0, ge=0)


@app.get("/api/health")
def health(db: Db):
    db.execute(select(1))
    return {"status": "ok"}


# The session cookie is SameSite=Strict and every change needs a JSON body or a non-GET method, which stops
# cross-site requests from acting for a logged-in user.
@app.post("/api/login")
def login(body: Credentials, response: Response, db: Db):
    token, user = auth.login(db, body.username, body.password)
    response.set_cookie(COOKIE, token, max_age=int(auth.LIFETIME.total_seconds()), httponly=True, samesite="strict",
                        secure=config.flag("UNISEC_COOKIE_SECURE", "1"))
    return {"username": user.username, "role": user.role}


@app.post("/api/logout")
def logout(response: Response, db: Db, unisec_session: Annotated[str | None, Cookie()] = None):
    if unisec_session:
        auth.logout(db, unisec_session)
    response.delete_cookie(COOKIE)
    return {}


@app.get("/api/me")
def me(user: Viewer):
    return {"username": user.username, "role": user.role, "ai": ai.configured()}


@app.get("/api/summary")
def summary(_u: Viewer, db: Db):
    return service.summary(db)


@app.get("/api/trend")
def trend(_u: Viewer, db: Db):
    return service.trend(db)


@app.get("/api/assets")
def assets(_u: Viewer, db: Db):
    return [service.asset_dict(a) for a in db.scalars(select(Asset).order_by(Asset.id.desc()))]


@app.post("/api/assets", status_code=201)
def add_asset(body: NewAsset, user: Analyst, db: Db):
    return service.asset_dict(service.create_asset(db, user.username, **body.model_dump()))


@app.patch("/api/assets/{asset_id}")
def authorize(asset_id: int, body: Authorization, user: Analyst, db: Db):
    return service.asset_dict(service.set_authorized(db, user.username, asset_id, body.authorized, body.note))


@app.put("/api/assets/{asset_id}/schedule")
def schedule(asset_id: int, body: Schedule, user: Analyst, db: Db):
    return service.asset_dict(service.set_schedule(db, user.username, asset_id, body.every))


@app.get("/api/scans")
def scans(_u: Viewer, db: Db, asset_id: int | None = None, limit: Annotated[int, Query(ge=1, le=500)] = 50):
    service.reap(db)
    db.commit()
    s = select(Scan).options(joinedload(Scan.asset)).order_by(Scan.id.desc()).limit(limit)
    return [service.scan_dict(x) for x in db.scalars(s.where(Scan.asset_id == asset_id) if asset_id else s)]


@app.get("/api/scans/{scan_id}")
def scan(scan_id: int, _u: Viewer, db: Db):
    return service.scan_dict(service.get(db, Scan, scan_id))


@app.post("/api/scans", status_code=202)
def start_scan(body: NewScan, user: Analyst, db: Db, background: BackgroundTasks):
    row = service.create_scan(db, user.username, body.asset_id)
    if not jobs.enqueue(db, row):
        background.add_task(engine.execute, row.id)
    return service.scan_dict(row)


@app.get("/api/trust")
def trust_checks(_u: Viewer, db: Db):
    service.reap(db)
    db.commit()
    return [service.trust_dict(x) for x in db.scalars(select(TrustCheck).order_by(TrustCheck.id.desc()))]


@app.get("/api/trust/{check_id}")
def trust_check(check_id: int, _u: Viewer, db: Db):
    return service.trust_dict(service.get(db, TrustCheck, check_id), details=True)


@app.post("/api/trust", status_code=202)
def start_trust_check(body: NewTrustCheck, user: Analyst, db: Db, background: BackgroundTasks):
    row = service.create_trust_check(db, user.username, **body.model_dump())
    if not jobs.enqueue(db, row):
        background.add_task(engine.check_trust, row.id)
    return service.trust_dict(row)


@app.delete("/api/trust/{check_id}")
def delete_trust_check(check_id: int, user: Analyst, db: Db):
    service.delete_trust_check(db, user.username, check_id)
    return {}


@app.get("/api/watch")
def watched(_u: Viewer, db: Db):
    return {"packages": [watch.as_dict(x) for x in db.scalars(select(Watched).order_by(Watched.package))], "messages": notify.configured()}


@app.post("/api/watch", status_code=201)
def add_watched(body: NewWatched, user: Analyst, db: Db):
    return [watch.as_dict(x) for x in watch.add(db, user.username, **body.model_dump())]


@app.post("/api/watch/{watch_id}/accept")
def accept_update(watch_id: int, body: Accepted, user: Analyst, db: Db):
    return watch.as_dict(watch.accept(db, user.username, watch_id, body.version))


@app.delete("/api/watch/{watch_id}")
def remove_watched(watch_id: int, user: Analyst, db: Db):
    watch.remove(db, user.username, watch_id)
    return {}


@app.get("/api/findings")
def findings(_u: Viewer, db: Db, page: Annotated[Page, Query()]):
    rows, total = service.list_findings(db, **page.model_dump())
    return {"total": total, "items": [service.finding_dict(f) for f in rows]}


@app.get("/api/suggestions")
def suggestions(_u: Viewer, db: Db, filters: Annotated[Filters, Query()]):
    rows, _ = service.list_findings(db, limit=service.MAX_ROWS, **filters.model_dump())
    return advice.suggest(rows)


@app.patch("/api/findings/{finding_id}")
def set_status(finding_id: int, body: NewStatus, user: Analyst, db: Db):
    return service.finding_dict(service.set_status(db, user.username, finding_id, body.status, body.note))


@app.post("/api/findings/{finding_id}/explain")
def explain(finding_id: int, user: Analyst, db: Db):
    f = service.get(db, FindingRow, finding_id)
    text = ai.explain(f)
    service.audit(db, user.username, "ai.explain", f"finding {f.id}")
    db.commit()
    return {"text": text}


@app.post("/api/ai/summary")
def ai_summary(body: Filters, user: Analyst, db: Db):
    rows, total = service.list_findings(db, limit=500, **body.model_dump())
    if not rows:
        raise Problem("There are no findings to summarise")
    text = ai.summarise(rows, total)
    service.audit(db, user.username, "ai.summary", "findings", **body.model_dump(exclude_defaults=True))
    db.commit()
    return {"text": text}


@app.get("/api/report")
def report(user: Viewer, db: Db, filters: Annotated[Filters, Query()], fmt: Literal["json", "csv", "pdf"] = "pdf"):
    chosen = filters.model_dump(exclude_defaults=True, exclude={"fmt"})
    rows, total = service.list_findings(db, limit=service.MAX_ROWS, **filters.model_dump())
    body = reports.render(fmt, rows, total, ", ".join(f"{k}={v}" for k, v in chosen.items()) or "all findings")
    service.audit(db, user.username, "report.export", fmt, **chosen)
    db.commit()
    return Response(body, media_type=reports.TYPES[fmt],
                    headers={"Content-Disposition": f'attachment; filename="unisec-report.{fmt}"'})


@app.get("/api/assets/{asset_id}/components")
def component_list(asset_id: int, user: Viewer, db: Db):
    return Response(service.component_list(db, user.username, asset_id), media_type="application/vnd.cyclonedx+json",
                    headers={"Content-Disposition": f'attachment; filename="asset-{asset_id}.cdx.json"'})


@app.get("/api/audit")
def audit_log(_u: Admin, db: Db, limit: Annotated[int, Query(ge=1, le=1000)] = 200):
    return [{"at": service.stamp(a.at), "actor": a.actor, "action": a.action, "subject": a.subject, "detail": a.detail}
            for a in db.scalars(select(Audit).order_by(Audit.id.desc()).limit(limit))]


@app.get("/api/users")
def users(_u: Admin, db: Db):
    return [{"username": u.username, "role": u.role} for u in db.scalars(select(User).order_by(User.username))]


@app.post("/api/users", status_code=201)
def add_user(body: NewUser, user: Admin, db: Db):
    u = auth.create_user(db, user.username, body.username, body.password, body.role)
    return {"username": u.username, "role": u.role}


@app.delete("/api/users/{username}")
def delete_user(username: str, user: Admin, db: Db):
    if username == user.username:
        raise Problem("You cannot remove your own account")
    auth.remove_user(db, user.username, username)
    return {}
