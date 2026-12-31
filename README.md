# unisec

One vulnerability scanner for web applications, networks, source code and cloud configuration. A web dashboard and a
command line share the same engine and database, so both give the same results.

**Scan only what you own or have written permission to scan.** Every asset records who authorised it and why, and
nothing can be scanned without that record.

| Domain | Built-in checks (nothing to install) | Used as well when installed |
|---|---|---|
| Web | security headers, cookies, HTTPS and TLS, versions, exposed files, CORS, reflected input, SQL errors, redirects | Nuclei |
| Network | open ports, exposed services, clear-text protocols, weak configuration, CVEs by version | Nmap |
| Code | Python, JavaScript/TypeScript, Java and Go patterns, secrets, vulnerable dependencies | Semgrep, Gitleaks, OSV-Scanner |
| Cloud | Terraform, Docker, Kubernetes, a live AWS account | Checkov |

## Start with Docker

The images contain all external scanners.

```sh
cp .env.example .env            # then set POSTGRES_PASSWORD
docker compose up -d --build
docker compose run --rm api unisec user-add yourname --role admin
```

Open <http://localhost:3000>. The dashboard is published on this machine only. For access from elsewhere, put a reverse
proxy with HTTPS in front of port 3000: the session cookie is not sent over plain HTTP except to localhost.

The command line works in the same stack: `docker compose exec worker unisec findings`. Use `api` instead of `worker` for
`unisec explain`: only that container gets the AI key.

## Start without Docker

Needs Python 3.12+, [uv](https://docs.astral.sh/uv/) and Node 24+. Without further settings, unisec uses a SQLite file
and runs scans inside the API process.

```sh
cd backend
uv sync
uv run unisec user-add yourname --role admin
uv run uvicorn unisec.api:app          # http://127.0.0.1:8000
```

```sh
cd frontend
npm ci
npm run dev                            # http://localhost:3000
```

## Command line

```sh
unisec asset-add web https://app.example.com/ --authorization "Ticket SEC-42, approved by the app owner"
unisec asset-add network 203.0.113.10 --ports 22,80,443 --authorization "Ticket SEC-42, approved by operations"
unisec asset-add code ./my-project --authorization "Our own repository"
unisec asset-add cloud ./infrastructure --authorization "Our own Terraform files"
unisec asset-add cloud aws:123456789012 --authorization "Our own AWS account, approved by the owner"

unisec scan 1 --fail-on high           # exit code 2 if a high or critical finding is open: useful in CI
unisec findings --severity critical --severity high
unisec report report.pdf --asset-id 1  # or .json, .csv
unisec suggest 1                       # what to do about leaked credentials, step by step
unisec explain 17                      # AI explanation, if configured
```

## Tests

```sh
cd backend
uv run pytest
uv run ruff check .
```

Tests use local fixtures only and contact no external host. Each scanner has its own test file. The tests that run the
real Semgrep and Checkov are skipped when those tools are not installed. CI also builds the images, starts the
stack and runs web, network, code and cloud scans in it against weak test targets (`.github/stack-test`).

## Documentation

- [Architecture](docs/architecture.md): how a scan runs, the data model, adding a check
- [Scanners](docs/scanners.md): what each module checks, what it sends, what it cannot see
- [Security](docs/security.md): authorisation, target limits, AI privacy, deployment checklist
- [Reference](docs/reference.md): settings, command line, API
- [AWS read-only policy](docs/aws-readonly-policy.json)

## Third-party software

All libraries and tools are open source and are downloaded at install or build time; none of their code is in this
repository. Points for the owner to decide:

- This project has no licence file yet. Until the owner chooses one, others have no right to use the code.
- Nmap uses the Nmap Public Source License. Using it is free. Read its terms before you give an image that contains it to
  others.
- `psycopg` is LGPL-licensed, as is the `cvss` library. Both are used unmodified.
- The dashboard uses Meta's Astryx components (MIT, in beta) and the Figtree font (SIL Open Font License).
- Semgrep's registry rule packs have their own licence, so unisec ships only rules written for it.

This product uses data from the NVD API but is not endorsed or certified by the NVD.
