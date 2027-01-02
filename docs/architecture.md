# Architecture

```
browser ──> Next.js dashboard ──/api──> FastAPI ──> Redis ──> Celery worker ─┐
                                           │                                  ├─> engine ──> scanners ──> targets
terminal ──> unisec (Typer) ───────────────┼──────────────────────────────────┘      │
                                           └────────────> PostgreSQL <───────────────┘
```

| File in `backend/unisec` | Job |
|---|---|
| `targets.py` | Decides what may be scanned |
| `components.py` | Packages, licences, CycloneDX export |
| `jobs.py`, `notify.py` | Queue, automatic scans, messages |
| `watch.py` | Packages whose updates are looked at every day |
| `service.py` | Everything a user can do; used by both interfaces; writes the audit log |
| `engine.py` | Runs the checks of one scan and stores the result |
| `scanners/` | One module per domain |
| `tools.py` | Runs external programs, clones repositories, lists files |
| `intel.py` | CVE and CVSS data from OSV and NVD, attack data from CISA and FIRST |
| `schema.py`, `db.py` | The finding format and the tables |
| `review.py` | What is new between two commits, and the files for GitHub |
| `advice.py` | The action plan for the findings |
| `auth.py`, `reports.py`, `ai.py` | Logins and roles, exports, the AI assistant |
| `api.py`, `cli.py`, `worker.py` | Thin entry points |

## How a scan runs

1. `service.create_scan` checks the authorisation, refuses a second scan of the same asset, and writes an audit entry.
2. The command line runs `engine.execute` directly. The API gives it to Celery, or to a thread of its own process when
   `CELERY_BROKER_URL` is not set, which saves small installations from running Redis.
3. The engine checks the authorisation again and runs each check on its own. A check ends as `ok`, `skipped: reason` or
   `error: reason`. The dashboard and the command line show this, so a missing tool never looks like a clean result. If no
   check ends as `ok`, the scan fails.
4. Findings are stored. A finding seen before keeps its status.

A queued or running scan counts as failed two hours after it was created, so a crashed worker does not block its asset.

## Automatic scans

Every API process looks once a minute for assets that are due and claims each one with a conditional update, so that several
processes never start the same scan twice. The next time is planned from the last plan, not from the moment of the scan: the
time of day stays, and after a pause one scan follows, not one for every time missed.

An automatic scan sends a message if it finds a problem that is new or has come back, if it fails when the last one did not,
and if a check fails that worked before. Any scan sends one if CISA has listed a known, unresolved vulnerability as used in
attacks. The result is recorded as `message` among the checks of the scan. If the worker died or the queue was down, the API
process writes instead. After a queue failure it tries again every ten minutes. Checks of watched packages are counted and told in the same way.

## Progress

`findings.closed_at` follows the status: it is set when a finding is fixed or accepted, and cleared when it is open again. The
overview counts from it how many findings were open on each of the last 90 days (UTC), and how long repairs took.

- A finding that came back counts as open without a gap, from the day it was first seen.
- The time is as exact as the scans are frequent. Findings closed before this was recorded count as closed when they were last seen.
- Findings of severity `info` and false positives are left out. Accepted risks count as open until somebody accepted them, and
  do not count as repairs.

## Findings

Every scanner returns `schema.Finding`: rule, title, severity, description, fix, location, evidence, CWE, CVE, CVSS and
references. Severity follows CVSS where a score exists.

**Duplicates.** The fingerprint is a hash of `dedup_key`, or of rule and location if there is none. Two tools that report
the same dependency CVE or the same secret use the same key, so one finding remains, with the higher severity. Code
findings use the text of the line, not its number, so they survive edits elsewhere in the file.

**Status.** `open`, `acknowledged`, `accepted_risk`, `false_positive`, `fixed`. A finding becomes `fixed` by itself only
when the check that found it ran correctly and no longer reports it. It is reopened if it comes back.

**History.** `scan_findings` records which findings each scan saw.

## Adding a check

A scanner module has one context manager that returns named functions:

```python
@contextmanager
def checks(target, ports=None):
    with tools.checkout(target) as root:
        yield {"secrets": lambda: secrets(root), "my-check": lambda: my_check(root)}
```

1. Write a function that returns `Finding` objects. Raise `CheckSkipped("reason")` if it cannot run here.
2. Redact secrets before they go into `evidence`.
3. Connect only through `targets.py`, and start programs only through `tools.run`.
4. Add a test with a vulnerable and a clean example to the module's test file.

A new domain also needs an entry in `scanners/__init__.py` and in `schema.Kind`.

## Changing the database

Every start checks the version of the database and brings older ones up to date, in one transaction: either all of an update
happens or none of it. A database that a newer version has used is refused.

To change a table: edit `db.py`, add the next file in `migrations/versions`, and set `HEAD` in `db.py` to its number. Never
edit a file that was part of a release. `tests/test_migrations.py` fails if the files and `db.py` do not agree.

## Dashboard

`frontend/app` has one file per page. The components come from [Astryx](https://astryx.atmeta.com/), Meta's open-source
React library, with its neutral theme. `ui.tsx` holds the few pieces that pages share; `shell.tsx` holds the theme, the
login check and the navigation. All styles and fonts are served by the dashboard itself, so the browser contacts no other
host.

Astryx is in beta and may change between releases, so its versions are pinned exactly. Raise `@astryxdesign/core` and
`@astryxdesign/theme-neutral` together, read the release notes, and open every page afterwards.

## Known limits

- Redis keeps no data on disk. Scans still queued when it restarts are marked as failed after two hours.
- Reports contain at most 10,000 findings.
- The PDF font covers Latin text. JSON and CSV have no such limit.
