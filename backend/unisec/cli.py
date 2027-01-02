"""Command line. Uses the same database and engine as the API, so results are the same in both."""
import getpass
import json
import re
import sys
from pathlib import Path
from typing import Annotated

import typer
from sqlalchemy import select

from . import advice, ai, auth, engine, jobs, notify, reports, review, service, targets, watch
from .db import Asset, FindingRow, NewerDatabase, Scan, Watched, init_db, session
from .scanners import mine, tokens
from .scanners.trust import UNFINISHED, clean, verdict
from .scanners.trust import answer as trust_answer
from .schema import SEVERITIES, CheckSkipped

app = typer.Typer(no_args_is_help=True, help="Unified vulnerability scanner. Scan only what you are authorised to scan.")
COLOR = {"critical": "bright_red", "high": "red", "medium": "yellow", "low": "blue", "info": "white",
         "completed": "green", "failed": "red"}
Json = Annotated[bool, typer.Option("--json", help="Machine-readable output")]


@app.callback()
def setup(ctx: typer.Context):
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(encoding="utf-8", errors="replace")
    if ctx.invoked_subcommand not in ("trust", "check", "ai-tools"):  # these store nothing, and may run in a stranger's folder
        init_db()


def actor() -> str:
    try:
        return f"cli:{getpass.getuser()}"
    except OSError:  # containers may run as a user without a name
        return "cli"


def show(rows: list[dict], columns: list[str], as_json: bool) -> None:
    if as_json:
        typer.echo(json.dumps(rows, indent=2, ensure_ascii=False))
        return
    for r in rows:
        typer.echo("  ".join(typer.style(str(r[c] if r[c] is not None else "-"), fg=COLOR.get(r[c]) if isinstance(r[c], str)
                                         else None) for c in columns))
    if not rows:
        typer.echo("Nothing found.")


@app.command("asset-add")
def asset_add(kind: Annotated[str, typer.Argument(help="web, network, code or cloud")],
              target: Annotated[str, typer.Argument(help="URL, host or range, directory, https git URL, aws:<account id>, image:<name:version> or image:<file>.tar")],
              authorization: Annotated[str, typer.Option(help="Who authorised the scan, and on what basis")],
              name: str = "", ports: Annotated[str | None, typer.Option(help="Network only, for example 22,80,8000-8100")] = None):
    """Register an asset and record the authorisation to scan it."""
    if kind not in ("web", "network", "code", "cloud"):
        raise typer.BadParameter("kind must be web, network, code or cloud")
    with session() as db:
        a = service.create_asset(db, actor(), name=name, kind=kind, target=target, authorization=authorization, ports=ports,
                                 local=True)
        typer.echo(f"Asset {a.id} registered: {a.target}")


@app.command()
def assets(as_json: Json = False):
    """List assets."""
    with session() as db:
        show([service.asset_dict(a) for a in db.scalars(select(Asset).order_by(Asset.id))],
             ["id", "kind", "name", "target", "authorized"], as_json)


@app.command()
def revoke(asset_id: int):
    """Withdraw the authorisation to scan an asset."""
    with session() as db:
        service.set_authorized(db, actor(), asset_id, False)
        typer.echo(f"Asset {asset_id} can no longer be scanned.")


@app.command()
def schedule(asset_id: int, every: Annotated[str, typer.Argument(help="daily, weekly, monthly or off")]):
    """Scan an asset automatically. The dashboard has to be running, or call run-due regularly."""
    with session() as db:
        a = service.set_schedule(db, actor(), asset_id, None if every == "off" else every)
        typer.echo(f"Next automatic scan: {service.stamp(a.next_scan_at)}" if a.schedule else "No automatic scans.")


@app.command("run-due")
def run_due():
    """Run the automatic scans that are due. Only needed without the dashboard, for example from cron."""
    typer.echo(f"{jobs.start_due()} started.")


@app.command("notify-test")
def notify_test():
    """Send a test message with the current settings."""
    if not notify.configured():
        raise service.Problem("Set UNISEC_WEBHOOK_URL or UNISEC_SMTP_URL first")
    if (result := notify.send("unisec: test message", "Messages about new problems will look like this.")) != "ok":
        raise service.Problem(result)
    typer.echo("Sent.")


@app.command()
def scan(asset_id: int, as_json: Json = False,
         fail_on: Annotated[str | None, typer.Option(help="Exit with code 2 if an open finding has this severity or worse")] = None):
    """Scan an asset now and print the findings."""
    if fail_on and fail_on not in SEVERITIES:
        raise typer.BadParameter(f"--fail-on must be one of {', '.join(SEVERITIES)}")
    with session() as db:
        scan_id = service.create_scan(db, actor(), asset_id).id
    typer.echo(f"Scan {scan_id} started", err=True)
    engine.execute(scan_id)
    with session() as db:
        s = db.get(Scan, scan_id)
        for name, result in s.checks.items():
            typer.echo(f"  {name}: {result}", err=True)
        if s.status != "completed":
            raise service.Problem(f"Scan failed: {s.error}")
        rows, _ = service.list_findings(db, limit=service.MAX_ROWS, scan_id=scan_id)
        show([service.finding_dict(f) for f in rows], ["id", "severity", "status", "title", "location"], as_json)
        if any(advice.is_leak(f) and f.status in ("open", "acknowledged") for f in rows):
            typer.secho(f"Leaked credentials found. What to do now: unisec suggest {asset_id}", fg="yellow", err=True)
        elif advice.suggest(rows):
            typer.echo(f"What to do first: unisec suggest {asset_id}", err=True)
        bad = SEVERITIES[:SEVERITIES.index(fail_on) + 1] if fail_on else []
        if any(f.severity in bad and f.status in ("open", "acknowledged") for f in rows):
            raise typer.Exit(2)


@app.command()
def check(path: str, authorization: Annotated[str, typer.Option(help="Who authorised the scan, and on what basis")],
          base: Annotated[str | None, typer.Option(help="Report only what is new since this branch or commit")] = None,
          fail_on: Annotated[str | None, typer.Option(help="Exit with code 2 if a reported problem has this severity or worse")] = None,
          exclude: Annotated[list[str] | None, typer.Option(help="Ignore files that match, for example 'tests/*'. May be repeated")] = None,
          sarif: Annotated[Path | None, typer.Option(help="Write all problems for GitHub's Security tab")] = None,
          summary: Annotated[Path | None, typer.Option(help="Write the reported problems as Markdown")] = None,
          annotations: Annotated[Path | None, typer.Option(help="Write notes for GitHub Actions")] = None):
    """Check a repository in a build pipeline. Stores nothing; for the history of findings, use scan."""
    if fail_on and fail_on not in SEVERITIES:
        raise typer.BadParameter(f"--fail-on must be one of {', '.join(SEVERITIES)}")
    if len(authorization.strip()) < 10:
        raise typer.BadParameter("--authorization must say who allowed the scan, and why")
    typer.echo(f"Authorised by: {authorization.strip()}", err=True)
    try:
        r = review.review(path, base, tuple(exclude or ()))
    except (targets.TargetError, CheckSkipped) as e:
        raise service.Problem(str(e)) from e
    for file, text in ((sarif, lambda: review.sarif(r.everything)), (summary, lambda: review.summary(r, bool(base))),
                       (annotations, lambda: review.annotations(r.new))):
        if file:
            file.write_text(text(), "utf-8")
    for f in r.new:
        typer.echo("  ".join([typer.style(f.severity, fg=COLOR[f.severity]), f.title, f.location]))
    typer.echo(f"{len(r.new)} new, {len(r.everything) - len(r.new)} already there" if base else f"{len(r.new)} found", err=True)
    for p in r.problems:
        typer.secho(f"Check failed: {p}", fg="red", err=True)
    if fail_on and any(f.severity in SEVERITIES[:SEVERITIES.index(fail_on) + 1] for f in r.new):
        raise typer.Exit(2)
    if r.problems:
        raise typer.Exit(1)


@app.command()
def trust(target: Annotated[str, typer.Argument(help="https git address, a directory, or a package such as npm:name@1.0.0 or pypi:name. An update: npm:name@1.0.0..1.1.0")],
          authorization: Annotated[str, typer.Option(help="Who allowed reading it, for example: public repository that I want to use")], as_json: Json = False):
    """Look for signs of malicious code in a repository or package before you use it, and estimate what AI tools load from it. Runs and stores nothing."""
    if len(authorization.strip()) < 10:
        raise typer.BadParameter("--authorization must say who allowed the scan, and why")
    typer.echo(f"Authorised by: {authorization.strip()}", err=True)
    try:
        found, outcome = engine.collect("trust", target if target.startswith(("npm:", "pypi:")) else targets.validate("code", target, local=True))
    except (targets.TargetError, CheckSkipped) as e:
        raise service.Problem(str(e)) from e
    result, done = trust_answer(found, outcome)
    if as_json:
        typer.echo(json.dumps({"result": result, "checks": outcome, "findings": [f.model_dump() for f in found]}, indent=2, ensure_ascii=False))
    else:
        overviews = [f for f in found if f.rule_id.endswith(".overview")]
        for f in found:
            if f not in overviews:
                typer.echo("  ".join([typer.style(f.severity, fg=COLOR[f.severity]), clean(f.title, 500), clean(f.location, 1000)]))
                typer.echo(f"   {clean(f.description, 2000)}" + (f"\n   > {clean(f.evidence, 1000)}" if f.evidence else ""))
        for f in sorted(overviews, key=lambda f: f.rule_id, reverse=True):
            typer.echo(f"\n{f.title}\n{f.evidence}\n{f.description}")
        typer.secho(f"\nResult: {result}", bold=True)
        if (why := outcome.get("malicious-packages", "")).startswith("skipped"):
            typer.echo(f"Packages were not compared with the list of recorded malware: {clean(why.removeprefix('skipped: '), 300)}")
    for name, text in outcome.items():
        if text != "ok":
            typer.echo(f"{name}: {text}", err=True)
    if any(text.startswith("error") for text in outcome.values()) or not done and target.startswith(("npm:", "pypi:")):
        raise typer.Exit(1)


@app.command("watch")
def watch_packages(packages: Annotated[list[str] | None, typer.Argument(help="npm:name@1.0.0 or pypi:name, with the version that you use. Without any: show the list")] = None,
                   authorization: Annotated[str, typer.Option(help="Who allowed reading them, for example: public packages that we use")] = "", as_json: Json = False):
    """Look at every update of these packages by itself, and send a message if one looks bad. The dashboard has to be running, or call run-due regularly."""
    with session() as db:
        if packages:
            watch.add(db, actor(), " ".join(packages), authorization)
        show([watch.as_dict(x) for x in db.scalars(select(Watched).order_by(Watched.package))], ["id", "package", "version", "alert", "error"], as_json)
        if not notify.configured():
            typer.echo("No messages are sent: neither UNISEC_WEBHOOK_URL nor UNISEC_SMTP_URL is set.", err=True)


@app.command("watch-accept")
def watch_accept(watch_id: int, version: Annotated[str, typer.Argument(help="The new version that you looked at")]):
    """Say that you looked at an update. Later ones are compared with it."""
    with session() as db:
        row = watch.accept(db, actor(), watch_id, version)
        typer.echo(f"{row.package}: later versions are compared with {row.version}.")


@app.command()
def unwatch(watch_id: int):
    """Stop looking at the updates of a package."""
    with session() as db:
        watch.remove(db, actor(), watch_id)
        typer.echo("No longer watched.")


@app.command("ai-tools")
def ai_tools(authorization: Annotated[str, typer.Option(help="Who allowed reading the settings, for example: my own computer")],
             packages: Annotated[bool, typer.Option("--packages", help="Also download and check the packages that tool servers start. Sends their names to npm, PyPI, OSV and the code host")] = False, as_json: Json = False):
    """Check the plugins, skills, hooks and tool servers of the AI assistants on this computer. Changes, runs and stores nothing."""
    if len(authorization.strip()) < 10:
        raise typer.BadParameter("--authorization must say who allowed the scan, and why")
    typer.echo(f"Authorised by: {authorization.strip()}", err=True)
    found, notes = mine.collect()
    checked, why = {}, {}
    for name in sorted({p for t in found if t.on for p in t.packages}) if packages else []:
        try:
            signs, outcome = engine.collect("trust", re.sub(r"@(?:latest|[\^~*].*)$", "", name))
            # files of the package itself that were not read count like those of a plugin
            left = [f"{k}: {v}" for k, v in outcome.items() if v.startswith("error") or UNFINISHED in v or k == "trust" and v != "ok"]
            checked[name] = "unknown" if left and "strong" not in verdict(signs) else verdict(signs)
            why[name] = [*left, *(f"{k}: {v}" for k, v in outcome.items() if k in ("malicious-packages", "source") and v.startswith("skipped"))]
        except (targets.TargetError, CheckSkipped) as e:
            checked[name], why[name] = "unknown", [str(e)]
    answer = mine.result(found)
    if "strong warning signs" in checked.values():
        answer = "strong warning signs"
    elif "strong" not in answer and "unknown" in checked.values():
        answer = "unknown, because some packages could not be checked"
    elif answer.startswith("no known") and "points to check" in checked.values():
        answer = "points to check"
    checked = {n: x + (f" ({clean('; '.join(why[n]), 200)})" if why[n] else "") for n, x in checked.items()}
    unclear = [x for t in found if t.on for x in t.unclear] if packages else []
    if unclear:
        notes.append(f"What these tool servers load was not recognised, and not checked: {', '.join(unclear[:10])}{' and others' if len(unclear) > 10 else ''}.")
        if answer.startswith("no known"):
            answer = "unknown, because some packages could not be checked"
    if as_json:
        typer.echo(json.dumps({"result": answer, "tools": [t.shown() for t in found], "packages": checked, "notes": notes}, indent=2, ensure_ascii=False))
        return
    for t in sorted(found, key=lambda t: (t.assistant, not t.on, t.kind, t.name.lower())):
        size = f"about {tokens.about(t.at_start)} tokens at every start" if t.at_start[0] else "no instructions at the start"
        typer.echo(typer.style(f"\n{clean(t.assistant)}, {f'{t.kind} {clean(t.name)}' if t.kind != 'settings' else 'your settings'} {clean(t.version, 20)}".rstrip(), bold=True) + ("  (switched off)" if not t.on else "  (only in single projects)" if t.single else ""))
        typer.echo(f"   {clean(t.place, 300)}\n   {size}{f', {tokens.about(t.when_used)} when used' if t.when_used[0] else ''}")
        for x in t.starts[:12]:
            typer.echo(f"   starts  {x}")
        if len(t.starts) > 12:
            typer.echo(f"   and {len(t.starts) - 12} more")
        for f in sorted((f for f in t.findings if f.severity != "info"), key=lambda f: SEVERITIES.index(f.severity)):
            typer.echo(f"   {typer.style(f.severity, fg=COLOR[f.severity])}  {clean(f.title, 300)}  {clean(f.location, 300)}" + (f"\n      > {clean(f.evidence, 300)}" if f.evidence else ""))
        if t.problem:
            typer.secho(f"   not read completely: {clean(t.problem, 200)}", fg="yellow")
    for name, text in checked.items():
        typer.echo(f"\nPackage {clean(name)}: {text}")
    on = [t.at_start for t in found if t.on and not t.single]
    typer.echo(f"\n{len(found)} found. Their instructions cost about {tokens.about((sum(x for x, _ in on), sum(x for _, x in on)))} tokens at every start, if one assistant loaded all of them.")
    typer.echo("Not counted: what hooks and tool servers say when they run. Nobody can know that without running them.")
    for x in notes:
        typer.echo(x)
    if not packages and any(t.packages or t.unclear for t in found):
        typer.echo("The packages that tool servers start were not checked. Add --packages for that.")
    typer.secho(f"\nResult: {answer}", bold=True)


@app.command()
def scans(as_json: Json = False):
    """Show the scan history."""
    with session() as db:
        show([service.scan_dict(s) for s in db.scalars(select(Scan).order_by(Scan.id.desc()).limit(100))],
             ["id", "status", "kind", "asset", "finding_count", "created_at"], as_json)


Many = Annotated[list[str] | None, typer.Option(help="May be repeated")]


@app.command()
def findings(asset_id: int | None = None, scan_id: int | None = None, kind: str | None = None, severity: Many = None,
             status: Many = None, q: str | None = None, limit: int = 200, as_json: Json = False):
    """Search findings."""
    with session() as db:
        rows, total = service.list_findings(db, limit=limit, asset_id=asset_id, scan_id=scan_id, kind=kind,
                                            severity=severity, status=status, q=q)
        show([service.finding_dict(f) for f in rows], ["id", "severity", "status", "title", "location"], as_json)
        typer.echo(f"{len(rows)} of {total}", err=True)


@app.command("status")
def set_status(finding_id: int, value: Annotated[str, typer.Argument(help="open, acknowledged, accepted_risk, false_positive, fixed")],
               note: str = ""):
    """Change the status of a finding."""
    if value not in ("open", "acknowledged", "accepted_risk", "false_positive", "fixed"):
        raise typer.BadParameter("unknown status")
    with session() as db:
        service.set_status(db, actor(), finding_id, value, note)
        typer.echo(f"Finding {finding_id} is now {value}.")


@app.command()
def report(output: Annotated[Path, typer.Argument(help="File ending in .pdf, .json or .csv")], asset_id: int | None = None,
           scan_id: int | None = None, severity: Many = None, status: Many = None):
    """Export findings."""
    fmt = output.suffix.lower().lstrip(".")
    if fmt not in reports.TYPES:
        raise typer.BadParameter("the file name must end in .pdf, .json or .csv")
    chosen = {k: v for k, v in
              {"asset_id": asset_id, "scan_id": scan_id, "severity": severity, "status": status}.items() if v}
    with session() as db:
        rows, total = service.list_findings(db, limit=service.MAX_ROWS, **chosen)
        output.write_bytes(reports.render(fmt, rows, total, ", ".join(f"{k}={v}" for k, v in chosen.items()) or "all findings"))
        service.audit(db, actor(), "report.export", fmt, **chosen)
        db.commit()
    typer.echo(f"Wrote {len(rows)} findings to {output}")


@app.command("components")
def component_list(asset_id: int, output: Annotated[Path, typer.Argument(help="File to write, usually ending in .cdx.json")]):
    """Export the packages of an asset and their licences as a CycloneDX list (SBOM), as the last scan saw them."""
    with session() as db:
        output.write_bytes(service.component_list(db, actor(), asset_id))
    typer.echo(f"Wrote {output}")


@app.command()
def suggest(asset_id: int, as_json: Json = False):
    """Show what to do about the findings, step by step."""
    with session() as db:
        service.get(db, Asset, asset_id)
        plans = advice.suggest(service.list_findings(db, limit=service.MAX_ROWS, asset_id=asset_id)[0])
    if as_json:
        typer.echo(json.dumps(plans, indent=2, ensure_ascii=False))
        return
    if not plans:
        typer.echo("Nothing to do.")
    for plan in plans:
        for n, s in enumerate(plan["steps"], 1):
            typer.secho(f"\n{n}. {s['title']}" + (f" ({s['severity']}{', used in attacks' if s['exploited'] else ''})" if s["severity"] else ""), bold=True)
            typer.echo("   " + "\n   ".join(filter(None, [s["text"], s["link"], *(f"- {p}" for p in s["places"])])))
            for c in s["code"]:
                typer.echo(f"\n--- {c['name']} ---\n{c['content']}")


@app.command()
def explain(finding_id: int):
    """Ask the AI assistant to explain a finding."""
    with session() as db:
        f = service.get(db, FindingRow, finding_id)
        typer.echo(ai.explain(f))
        service.audit(db, actor(), "ai.explain", f"finding {f.id}")
        db.commit()


@app.command("user-add")
def user_add(username: str, role: Annotated[str, typer.Option(help="viewer, analyst or admin")] = "viewer",
             password: Annotated[str, typer.Option(prompt=True, confirmation_prompt=True, hide_input=True, envvar="UNISEC_NEW_PASSWORD")] = ""):
    """Create a dashboard user."""
    with session() as db:
        auth.create_user(db, actor(), username, password, role)
        typer.echo(f"User {username} created with role {role}.")


@app.command("init-db")
def init_database():
    """Create the database tables, or update those of an older version. Every other command does this too."""
    typer.echo("Database is ready.")


def main():
    try:
        app(windows_expand_args=False)  # --exclude "tests/*" is a pattern for us, also on Windows
    except (service.Problem, NewerDatabase) as e:
        typer.secho(str(e), fg="red", err=True)
        sys.exit(1)


if __name__ == "__main__":
    main()
