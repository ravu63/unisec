# Reference

## Settings

All settings are environment variables. With Docker, put them in `.env`.

| Name | Default | Meaning |
|---|---|---|
| `DATABASE_URL` | `sqlite:///unisec.db` | PostgreSQL: `postgresql+psycopg://user:password@host/database` |
| `CELERY_BROKER_URL` | not set | Redis URL. Not set: the API process runs the scans itself |
| `UNISEC_ALLOW_PRIVATE` | `0` | `1` allows loopback and private addresses |
| `UNISEC_SCAN_ROOT` | not set | The only directory whose content may be scanned by path |
| `UNISEC_OFFLINE` | `0` | `1` contacts neither OSV and NVD nor the lists of attacks, PyPI and deps.dev |
| `UNISEC_SEMGREP_CONFIG` | bundled rules | A rule file or registry pack |
| `UNISEC_AWS_REGIONS` | default region | Comma-separated list |
| `UNISEC_COOKIE_SECURE` | `1` | `0` sends the session cookie over plain HTTP. For local tests only |
| `NVD_API_KEY` | not set | Raises the NVD request limit |
| `UNISEC_WEBHOOK_URL` | not set | Incoming webhook of Slack, Mattermost, Rocket.Chat or Discord. Others get JSON with a `text` |
| `UNISEC_SMTP_URL` | not set | `smtp://user:password@host:587` (with STARTTLS) or `smtps://…:465`. `?tls=off` for a relay in your own network |
| `UNISEC_MAIL_TO`, `UNISEC_MAIL_FROM` | not set | Receivers, separated by commas, and sender |
| `UNISEC_URL` | not set | Address of the dashboard, for links in messages |
| `OPENAI_API_KEY`, `OPENAI_MODEL` | not set | Both turn the AI assistant on |
| `OPENAI_BASE_URL` | `https://api.openai.com/v1` | Any service with the same chat API |
| `UNISEC_NEW_PASSWORD` | not set | Password for `user-add` without a prompt |
| `API_URL` | `http://127.0.0.1:8000` | Where the dashboard finds the API. Read when the dashboard is **built** |

To scan directories on the server from the dashboard under Docker, mount them read-only into both `api` and `worker` and
set `UNISEC_SCAN_ROOT` to the mount point.

The worker is started with `celery -A unisec.worker worker`. On Windows, add `--pool solo`.

## Command line

`unisec COMMAND --help` shows all options.

| Command | Does |
|---|---|
| `asset-add KIND TARGET --authorization TEXT` | Register an asset. `--name`, `--ports` |
| `assets` | List assets |
| `revoke ASSET` | Withdraw the authorisation |
| `scan ASSET` | Scan now. `--fail-on SEVERITY` |
| `trust ADDRESS` | Look for signs of malicious code in a repository or package (`npm:name`, `pypi:name==1.0`) before you use it, or what an update of a package newly does (`npm:name@1.0.0..1.1.0`), and estimate its tokens. Stores nothing. Needs `--authorization`; exit code 1 if a check broke off, whatever was found. `--json` gives the result, the state of each check and the findings |
| `ai-tools` | Check the plugins, skills, hooks and tool servers of the AI assistants on this computer, and estimate their tokens. Stores and sends nothing. `--packages` also checks the packages that tool servers start. Needs `--authorization`; also `--json` |
| `components ASSET FILE` | Write the list of packages and licences (CycloneDX) |
| `schedule ASSET EVERY` | Scan automatically: `daily`, `weekly`, `monthly` or `off` |
| `watch [PACKAGE...]` | Look at the updates of these packages every day: `npm:name@1.0.0` or `pypi:name`, with the version in use. Needs `--authorization`. Without a package: show the list. `--json` |
| `watch-accept ID VERSION` | You looked at this update: compare later ones with it |
| `unwatch ID` | Stop watching |
| `run-due` | Run the automatic scans and the checks of watched packages that are due. Only needed without the dashboard, for example from cron |
| `notify-test` | Send a test message |
| `check PATH --authorization TEXT` | Check a repository in a pipeline without storing anything. `--base`, `--fail-on`, `--exclude`, `--sarif`, `--summary`, `--annotations` |
| `scans` | Scan history |
| `findings` | Search: `--asset-id`, `--scan-id`, `--kind`, `--severity`, `--status`, `--q`, `--limit` |
| `status FINDING STATUS` | Change a status. `--note` |
| `report FILE` | Export to `.pdf` (with the plan of `suggest`), `.json` or `.csv` |
| `suggest ASSET` | What to do about the findings, step by step |
| `explain FINDING` | AI explanation |
| `user-add NAME` | Create a dashboard user. `--role viewer\|analyst\|admin` |
| `init-db` | Create the tables, or update those of an older version. Every command and the API do this too |

`scan`, `assets`, `scans`, `findings` and `suggest` accept `--json`. Exit codes: 0 success, 1 error or failed scan, 2 wrong usage or
`--fail-on` reached.

## API

The API process shows an interactive description at `/docs`. The dashboard does not pass that page on.

| Request | Role |
|---|---|
| `GET /api/health`, `POST /api/login`, `POST /api/logout` | none |
| `GET /api/me`, `/api/summary`, `/api/assets`, `/api/scans`, `/api/scans/{id}`, `/api/findings` | viewer |
| `GET /api/suggestions` | viewer |
| `GET /api/report?fmt=pdf\|json\|csv` | viewer |
| `POST /api/assets`, `PATCH /api/assets/{id}` | analyst |
| `GET /api/trend` | viewer |
| `GET /api/assets/{id}/components` | viewer |
| `PUT /api/assets/{id}/schedule` | analyst |
| `POST /api/scans` (answers 202, then poll `/api/scans/{id}`) | analyst |
| `GET /api/trust`, `GET /api/trust/{id}` | viewer |
| `POST /api/trust` with `target` and `authorization` (answers 202, then poll `/api/trust/{id}`), `DELETE /api/trust/{id}` | analyst |
| `GET /api/watch` | viewer |
| `POST /api/watch` with `packages` and `authorization`, `POST /api/watch/{id}/accept` with `version`, `DELETE /api/watch/{id}` | analyst |
| `PATCH /api/findings/{id}` | analyst |
| `POST /api/findings/{id}/explain`, `POST /api/ai/summary` | analyst |
| `GET /api/audit`, `GET`, `POST /api/users`, `DELETE /api/users/{name}` | admin |

`/api/findings`, `/api/suggestions` and `/api/report` accept `asset_id`, `scan_id`, `kind`, `severity`, `status` and `q`. `severity` and
`status` may be repeated. Errors have the form `{"detail": "message"}`.
