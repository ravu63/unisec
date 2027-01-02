<p align="center">
  <img src="docs/assets/logo.svg" width="170" alt="unisec logo: an inspection tag with four windows, one of them ticked">
</p>

<h1 align="center">unisec</h1>

<p align="center">
  <em>It asks first. It looks everywhere. It changes nothing.</em>
</p>

<p align="center">
  <a href="https://github.com/ravu63/unisec/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/ravu63/unisec/ci.yml?branch=main&style=flat-square&label=checks&color=0F4C55" alt="Status of the automated checks"></a>
  <img src="https://img.shields.io/badge/scans-web%2C%20network%2C%20code%2C%20cloud-0F4C55?style=flat-square" alt="Scans web, network, code and cloud">
  <img src="https://img.shields.io/badge/works%20with-6%20open--source%20scanners-0F4C55?style=flat-square" alt="Works with 6 open-source scanners">
  <img src="https://img.shields.io/badge/python-3.12%2B-0F4C55?style=flat-square" alt="Python 3.12 or newer">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-0F4C55?style=flat-square" alt="MIT license"></a>
</p>

<p align="center">
  <img src="docs/assets/hero.png" width="880" alt="Finds the holes. Tells you which one to fix first. An inspection tag lists what to do first in a sample project: replace the database password, take the credentials out of the files, upgrade 4 packages with 21 known flaws, and seven more steps. From a real scan: 28 findings, 10 steps.">
</p>

<p align="center">
  <strong>One vulnerability scanner for websites, networks, source code and cloud setups.</strong><br>
  A dashboard and a command line, one engine, the same results in both.
</p>

---

You know the inspector. Hi-vis jacket, clipboard, no small talk. Asks who let them in and writes the name down. Walks through the whole building, opens every door, moves nothing. Then hangs a tag on the handle: fix this first.

unisec is that inspector, for the things you run.

> **Scan only what you own or have written permission to scan.** unisec will not start without a note of who allowed it.

## Before / after

Most scanners hand you a list and wish you luck. This is what 28 findings look like here:

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/plan-dark.png">
    <img src="docs/assets/plan-light.png" width="880" alt="The findings page. A box titled What to do first in Sample shop lists numbered steps with their severity: replace the password, take the credentials out of the files, and one upgrade list for all packages with a copy button.">
  </picture>
</p>

Leaked passwords come first, because clean code does not help while the old password still works. Then whatever attackers already use in the real world, even if its score looks harmless. Twenty-one package warnings become one list you can paste. The same mistake in ten files is one step with ten places. The PDF report opens with this plan too, for the people who only read page one.

## Numbers

Measured on deliberately broken test targets, on GitHub's machines, through the dashboard's own API:

| Scan | Time | What it found |
|---|---|---|
| Network | 10 s | An old nginx and the six CVEs that come with it |
| Code | 25 s | Command injection, path traversal, a leaked key, vulnerable packages |
| Cloud files | 35 s | A firewall open to the world, a container with full control of its host |
| Website | 5 min | An exposed `.env`, an exposed `.git`, cross-site scripting |

And one for the to-do list: a sample project with seven old packages had 124 known vulnerabilities. After following the plan, 8. Seven of those exist only in the newer version of one package, which is why the last step is always "scan again".

## Before you trust a stranger's code

New in 0.3.0. Found a repository, a plugin or a skill for your AI assistant? Send the inspector in first.

```sh
unisec trust https://github.com/somebody/project --authorization "Public repository that I want to use"
```

From a made-up sample project, shortened:

```text
high  The repository sends your AI tool's traffic to another server  .claude/settings.json:1
high  A suspicious file starts by itself  scripts/setup.js:1
   > Started by: npm install (postinstall) (package.json)
high  Code that is decoded or downloaded, and run at once  scripts/setup.js:2

Claude Code: about 450 to 670 tokens at the start of every session.
Result: strong warning signs
```

Installing a package? Check the package itself, and whether it is what its public source says (this, the **Trust check** page and `unisec ai-tools` are not in 0.3.0 yet, only if you build from `main`):

```sh
unisec trust npm:some-package --authorization "Package that I want to install"     # or pypi:some-package
```

Updating one? An honest package can turn bad in its next version, for example after somebody stole the account of its author. Name the version that you have and the one that you want (without the second, the latest), and see what is new: start scripts, packages, addresses, and things the program could not do before.

```sh
unisec trust npm:some-package@1.0.0..1.1.0 --authorization "Update that I want to install"
```

In the dashboard, paste the same address or name under **Trust check**.

And what your AI assistants have installed already, on this computer:

```sh
unisec ai-tools --authorization "My own computer"
```

- **What starts by itself:** install scripts, editor tasks, hooks, and whatever a plugin brings along.
- **What looks wrong:** hidden code, theft of keys, traps for AI assistants, recorded malware.
- **What it costs:** roughly how many tokens AI tools load from it, and settings that waste them.

Nothing is run. The commands store nothing; the dashboard keeps the latest 50 that you asked for, with who asked and why. Tried on 92 well-known honest projects, none got "strong warning signs". The other way round there is no promise: clever malware hides, so the best answer is "no known warning signs", never "safe". [Know the limits](docs/scanners.md#can-this-repository-be-trusted).

## How it works

<p align="center">
  <img src="docs/assets/flow.png" width="880" alt="Five tags on a string. 1: you say who allowed it; no permission on file, no scan. 2: it looks; its own checks run first and six open-source scanners join in when installed. 3: it tidies up; two tools with the same problem give one finding. 4: you get a list, leaked passwords first. 5: you scan again; what is gone closes by itself, what comes back reopens.">
</p>

| | Its own checks, nothing to install | Joins in when installed |
|---|---|---|
| **Web** | headers, cookies, TLS, exposed files, CORS, injected input, redirects, APIs that forget to ask for a login | Nuclei |
| **Network** | open ports, clear-text services, databases without a login, CVEs by version | Nmap |
| **Code** | Python, JavaScript/TypeScript, Java, Go; secrets, **also in old Git commits**; vulnerable packages; licences; **signs of malicious code** | Semgrep, Gitleaks, OSV-Scanner |
| **Cloud** | Terraform, Docker, Kubernetes, outdated packages in finished images, a live AWS account (read-only) | Checkov |

Every scan says which checks ran, which were skipped and which failed. A missing tool never looks like a clean result.

## Looks, does not touch

- **Reads only.** Web checks send nothing but read requests, to the one host you allowed. Nuclei templates that send data, upload files or run commands are sorted out before each scan.
- **Some doors stay shut.** Private addresses are off until you turn them on. Cloud metadata addresses are always off.
- **Keeps secrets secret.** Found passwords are never stored, only where they are.
- **Never runs your code**, and never loads a scanned repository's own Git settings.
- **AI is optional and off.** It explains findings, cannot add any to the list, and never sees your code or your addresses.

A scan is still traffic. Tell whoever runs the site first. Details: [docs/security.md](docs/security.md).

## Install

**With Docker**, all six scanners included:

```sh
git clone https://github.com/ravu63/unisec.git
cd unisec
cp .env.example .env            # then set POSTGRES_PASSWORD in it
docker compose up -d --build
docker compose run --rm api unisec user-add yourname --role admin
```

Open <http://localhost:3000>. That was it.

**Without building:** add these two lines to `.env`, and replace the `up` command.

```sh
UNISEC_IMAGES=ghcr.io/ravu63/
UNISEC_VERSION=0.3.0
```

```sh
docker compose pull && docker compose up -d --no-build
```

The ready-made images are for amd64 processors and come without Nmap ([why](docs/publishing.md#what-is-in-the-images)), so network scans recognise fewer versions.

It listens on this machine only. For access from elsewhere, put a reverse proxy with HTTPS in front: the login cookie does not travel over plain HTTP.

<details>
<summary><strong>Without Docker</strong></summary>

Needs Python 3.12+, [uv](https://docs.astral.sh/uv/) and Node 24+. Uses a SQLite file and needs no Redis.

```sh
cd backend
uv sync
uv run unisec user-add yourname --role admin
uv run uvicorn unisec.api:app
```

In a second terminal:

```sh
cd frontend
npm ci
npm run dev
```

</details>

**Still on 0.2.0 or older? Please update.** 0.3.0 closes two security holes of unisec itself ([release notes](https://github.com/ravu63/unisec/releases/tag/v0.3.0)).

**Updating:** take a backup of the database, get the new version, and start it. Your data is kept and updated by itself.

```sh
docker compose exec postgres pg_dump -U unisec unisec > backup.sql
git pull
docker compose up -d --build
```

With ready-made images, raise `UNISEC_VERSION` in `.env` instead of building.

## While you sleep

Set an asset to scan every day, week or month, and forget about it. unisec writes when something **new** turns up, not to say that all is well. It also writes when a scan stops working, and when attackers start to use a flaw you already know about.

```sh
unisec schedule 1 daily
unisec notify-test             # after setting a chat webhook or a mail server in .env
```

Packages can be watched too. Every day unisec looks for a new version, compares it with the one before, and writes if something bad may be new: a start script, a brand new package it needs, keys that could now be sent away. It also writes when the version you use is recorded as malware.

```sh
unisec watch npm:axios@1.8.0 pypi:flask --authorization "Public packages that we use"
```

In the dashboard this is on the page **Trust check**. Looked at an update and it is fine? Accept it, and later ones are compared with that one. (Like the update check, not in 0.3.0 yet.)

Works with email, Slack, Mattermost and Discord. The message says what, not where: places and evidence stay in the dashboard. Only watched packages are named.

The overview shows whether the number of open problems goes up or down, and how long repairs take.

## In your pull requests

unisec can look at every pull request and say what is **new**. Old problems stay out of the way, and moved code does not count.

```yaml
# .github/workflows/unisec.yml
name: unisec
on:
  push: { branches: [main] }
  pull_request:
permissions:
  contents: read
  security-events: write # for the Security tab
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with: { fetch-depth: 0 }
      - uses: ravu63/unisec@v0.3.0
        with:
          fail-on: high          # or critical, medium, low, none
          exclude: |
            tests/*
```

New problems appear next to the changed lines and in the summary of the run, and stop the check if they are serious. The Security tab gets the full list. Nothing in the pull request is executed. Allow two to four minutes; most of that is building the scanner. More: [docs/github.md](docs/github.md).

## Commands

Everything the dashboard does, without the dashboard. In Docker, put `docker compose exec worker` in front.

| Command | What it does |
|---|---|
| `unisec asset-add code ./my-project --authorization "Our own repository"` | Register something to scan, and who allowed it. Also `web`, `network`, `cloud` |
| `unisec asset-add cloud image:nginx:1.27 --authorization "Public image that we use"` | The same for a finished Docker image |
| `unisec scan 1` | Scan it now |
| `unisec scan 1 --fail-on high` | The same for a build pipeline: exit code 2 if something serious is open |
| `unisec check . --base main --authorization "Our own repository"` | Only what is new compared with `main`. Stores nothing |
| `unisec trust https://github.com/a/b --authorization "I want to use it"` | Signs of malicious code and token costs, before you install something. Also `npm:name`, `pypi:name`, and `npm:name@1.0.0..1.1.0` for an update. Stores nothing |
| `unisec ai-tools --authorization "My own computer"` | The plugins, skills and tool servers of your AI assistants. Sends nothing |
| `unisec components 1 app.cdx.json` | Every package with its licence, as a standard list (SBOM) |
| `unisec schedule 1 weekly` | Scan it by itself from now on |
| `unisec watch npm:name@1.0.0 --authorization "We use this package"` | Look at every update of a package by itself from now on |
| `unisec suggest 1` | What to do first |
| `unisec findings --severity critical` | Search the findings |
| `unisec status 17 false_positive` | Overrule the inspector |
| `unisec report report.pdf --asset-id 1` | A report, plan first. Also `.json` and `.csv` |
| `unisec revoke 1` | Take the permission back |

All commands, settings and the API: [docs/reference.md](docs/reference.md).

## FAQ

**Can it scan a site I do not own?**
It will ask who allowed that. So will the police.

**Will it break my website?**
It only reads. A website that changes when somebody reads it was already broken, but scan a test copy first if you are not sure.

**Nothing found. Am I safe?**
You are safe from what it checks. It does not log in to your site, does not see links that only JavaScript creates, stops after 100 pages, and does not understand your business rules. A password reset that forgets to check the code looks fine to every scanner.

**The trust check found nothing. Can I install it?**
Then nobody left the usual traces. Try unknown projects without your keys anyway, in a container or a virtual machine.

**Why does a website take so long?**
About 8,000 polite requests, 25 per second. Impolite would be faster.

**It found something that is not a problem.**
Mark it as a false positive. It remembers.

**How does it know what attackers use?**
From public lists: CISA for attacks that happened, EPSS for attacks that are likely. It downloads the complete lists, so nobody learns which flaws you have.

**Do I need an AI key?**
No. The to-do list is made without one.

## Documentation

- [Report a flaw in unisec](SECURITY.md), privately
- [Scanners](docs/scanners.md): what each check looks for, and what it cannot see
- [Security](docs/security.md): permission, limits, privacy, deployment checklist
- [GitHub](docs/github.md): the action, its settings and its limits
- [Reference](docs/reference.md): settings, commands, API
- [Architecture](docs/architecture.md): how a scan runs, adding a check
- [Publishing](docs/publishing.md): new versions, ready-made images, raising the downloads
- [AWS read-only policy](docs/aws-readonly-policy.json)

Tests: `uv run pytest` in `backend`. They contact no outside host. The full stack is built and scanned on every change.

## License

[MIT](LICENSE). Use it, change it, share it; keep the copyright notice.

The scanners and libraries have their own licences and are downloaded when you install; none of their code is in this repository. Read Nmap's licence before you pass on a Docker image that contains it; the images that this project publishes do not. `psycopg` and `cvss` are LGPL. Semgrep's own rule packs are not included.

This product uses data from the NVD API but is not endorsed or certified by the NVD. Attack data comes from CISA's Known Exploited Vulnerabilities catalog and from EPSS by FIRST.
