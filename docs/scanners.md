# Scanners

Every scan lists its checks with `ok`, `partial`, `skipped` or `error`. A clean result covers only the checks marked `ok`.
`partial` means that the check found what it could but did not get everywhere, and says why. A problem counts as fixed only
after its check ended as `ok`. When a site answers that it is down or busy, its checks end as `error` or `partial`.

## Web (`scanners/web.py`)

Target: an `http://` or `https://` URL.

| Check | Looks for |
|---|---|
| `headers` | Missing or weak HSTS, CSP and other security headers, unsafe cookies, on the start page |
| `pages` | The same on every other page the scan can reach, and a list of the pages it opened |
| `transport` | A site that also works without HTTPS |
| `tls` | Invalid or expiring certificates, old protocol versions |
| `technology` | Server and framework names and versions |
| `exposed-files` | `.git`, `.env`, backups, debug pages and similar, confirmed by their content |
| `cors` | Any origin accepted |
| `input-handling` | Input returned without encoding, database errors caused by a quote, open redirects |
| `api` | API addresses that answer without the login they should ask for, secret or personal fields open to anyone, program details in errors, database errors caused by a quote |
| `nuclei` | Known vulnerabilities and exposed files, from the Nuclei templates that only read |

**Following links.** `pages` and `input-handling` follow the links of a site, starting at the target:

- Same scheme, host and port only, and not above the directory of the target. `https://example.com/shop/` stays below
  `/shop/`. Register `https://example.com/` for the whole site. A site that sends visitors on to `www.` needs that address.
- At most 100 pages, five minutes and five pages per second. It stops when the site answers "too many requests" (429).
- Of addresses that differ only in numbers, such as `/item/1` and `/item/2`, it opens three.
- Links that look as if they change something, such as `delete`, `logout`, `clear-cache` or `cart`, are left alone. Only the
  address tells, so an action with an unusual name can still be opened. The finding "Pages
  opened" lists them.
- It submits no forms while following links. `input-handling` tests the GET forms of the start page, such as a search box,
  and the parameters in links from all pages, at most 30.

Not found: pages behind a login, links that only JavaScript creates, pages that nothing links to, and flaws in forms on other
pages. `cors`, `technology` and `nuclei` look at the start page. On a site with more than 100 pages these two checks always end
as `partial`, so close a repaired problem by hand there.

**APIs.** `api` needs the API's own description: OpenAPI 3 or Swagger 2, as JSON or YAML. It looks in the usual places, such
as `/openapi.json`, and at links to one. If yours is elsewhere, register its address as the target.

- It sends only the `GET` requests from the description, at most 60 addresses and 40 parameters, five per second. Values
  come from the examples in the description, or are simple ones such as `1`.
- It never logs in. An address that should ask for a login, by the description, and answers with content is reported.
  If the description says nothing about logins, only secret and personal fields are reported, recognised by their names.
  The finding "API addresses checked" lists every address that answered.
- Findings name fields, never their content. The answers are not stored.
- Addresses that look as if they change something, such as `/orders/1/cancel`, or that need a special header are left alone.
- An API on another host or port, or above the directory of the target, is not asked. Register it as an asset of its own.

Not tested: whether one user can read the data of another, requests that change data, and GraphQL.

**Nuclei takes time and is visible.** It sends about 8,000 requests, at most 25 per second: at least five minutes, and up to
an hour on a slow site. After an hour it is stopped and the check ends as `error`. Only about half of the matching
templates are used, because the others send data, upload files or run commands on the target. Many checks for remote code
execution are among those, so a clean result does not rule that out. Compare versions with the `cve` check of a network scan.

## Network (`scanners/network.py`)

Target: a host name, an address, or a range of up to 16 addresses. Without `--ports`, about 40 common ports.

| Check | Looks for |
|---|---|
| `ports` | Open TCP ports and the service behind them |
| `exposure` | Telnet, FTP and other clear-text protocols; databases and admin services that should be internal |
| `configuration` | Redis, Memcached, Elasticsearch, Docker and etcd without a login; SSH protocol 1 |
| `cve` | NVD entries for the detected version, at most 25 per service |

With Nmap installed, it finds the services; otherwise unisec connects and reads the greeting itself, which recognises
fewer versions. Nmap and the NVD use different names for some products. unisec translates the common ones; for the rest,
`cve` can miss entries.

Limits: TCP only. CVEs are matched by the version a service reports. Linux distributions often fix a flaw without changing
that version, so confirm these findings against the installed package.

## Code (`scanners/code.py`)

Target: a directory or an `https://` git URL (public repositories). A repository that takes more than five minutes to
download is scanned without its history.

| Check | Looks for |
|---|---|
| `trust`, `trust-overview` | Signs that the repository itself is malicious (see [below](#can-this-repository-be-trusted)) |
| `ai-tokens` | Estimated tokens that AI coding tools load from it, and settings that waste them |
| `code-patterns` | Injection, unsafe deserialisation, disabled TLS checks, weak hashes and more, in Python, JavaScript/TypeScript, Java and Go |
| `secrets` | Keys, tokens, passwords in assignments and URLs, and private keys: only with their data next to the first line, not "your key here" |
| `history` | Secrets that were removed from the files but are still in a Git commit of any branch, and committed databases |
| `dependencies` | Known vulnerabilities in exact versions |
| `components` | All packages and their licences, and licences that need a decision (see [below](#packages-and-licences)) |
| `semgrep` | Request data that reaches a command, SQL query, file path or page. Rules: `rules/semgrep.yml` |
| `gitleaks` | More kinds of secrets |

The built-in dependency check reads `requirements*.txt`, `poetry.lock`, `uv.lock`, `package-lock.json`, `go.mod` and
`pom.xml`. OSV-Scanner reads more formats. A file that could not be read is reported as "not checked".

Limits: `code-patterns` works line by line, so it misses problems spread over lines and can report safe code. Files over
1 MB, binary files, and folders such as `node_modules` and `vendor` are skipped by the built-in checks. `history` needs the
top directory of the repository, and misses secrets added only while resolving a merge conflict. For wider coverage, set
`UNISEC_SEMGREP_CONFIG=p/default` after reading the licence of those rules.

No check understands an application's logic, such as a password reset that forgets to verify a code. Review that by hand.

### Can this repository be trusted?

`scanners/trust.py`, with `starts.py` and `tokens.py`, reads a repository that you have not used yet. Every code scan includes it. For a quick first look at somebody
else's project, without storing anything:

```sh
unisec trust https://github.com/somebody/project --authorization "Public repository that I want to use"
```

The dashboard does the same under **Trust check**, for https addresses and packages. There the latest 50 results are kept until you delete them,
with who asked and why. Those of watched packages are counted apart, and stay as long as an update waits for somebody. They are no assets: their findings do not count as open problems.

**What it looks for**

| Sign | Examples |
|---|---|
| Something starts by itself and downloads code, hides it, sends keys away or opens a remote shell | npm install scripts, VS Code tasks and workspaces, hooks, tool servers and background programs of AI assistants and their plugins, development containers, direnv, Composer |
| Something starts by itself that nobody can read | One enormous line, a binary file, a "font" that is run as a program |
| Hidden code | Decoded or downloaded and run, pushed off the screen by hundreds of blanks, invisible characters, scrambled configuration files |
| Theft | One file that reads keys, browser passwords or wallets and sends data to a fixed receiver |
| Traps for people | Encoded commands to paste, a password for a downloaded archive |
| Traps for AI assistants | Orders in invisible characters or comments, traffic sent to another server, approval switched off |
| Recorded malware | Exact package versions that [OSV](https://osv.dev) lists as malicious |

**Packages.** `unisec trust npm:name`, `npm:name@1.0.0` or `pypi:name==1.0.0` checks what would really be installed (`scanners/package.py`).
It downloads the package from the registry, compares the checksum, unpacks it and applies the same signs, also to packages that are bundled in it. Of PyPI it reads the source
archive, the wheel for every system and one for your system. Then it compares the files with the public source of this version, by their
fingerprints, and changed programs line by line:

| Difference | Rated |
|---|---|
| A script runs on installation, and the source has none. Also a `binding.gyp`, which npm runs by itself | high |
| Lines were added to a program that is otherwise the same as its source | medium |
| The named source does not contain the package, and something runs on installation | medium |
| A program that starts on installation is a completely different one in the source | medium; low in folders for built files |
| Another package is needed than in the source | low |
| The script on installation is another one, or its program is not in the source | low: many projects build it |
| Files that are not in the source, or were built from it | named, not rated |

The source must be on GitHub, GitLab, Codeberg or Bitbucket, and have a tag or commit for the version. Otherwise the result says that it
was not compared. Without a tag it uses the commit that the package names, which can belong to a copy of the project by somebody else. A
program that does not start by itself and was rewritten completely is named, not rated. If an archive cannot be read to its end, or more
than 300 files of the source would be needed, the result is *unknown*. The names of the package and its source are sent to the registry, OSV and the code host.

**Updates.** `unisec trust npm:name@1.0.0..1.1.0`, or `pypi:name==1.0..1.1`, reads both versions and says what the second one newly does
(`scanners/update.py`). `npm:name@1.0.0..` compares with the latest. All checks above run for the new version, and each sign says whether the
old version had it too, or that this is not known, for example because the source has no tag for the old version. In addition:

| New in the update | Rated |
|---|---|
| Something starts on installation, or with every start of Python, that did not before | medium |
| A program that starts by itself has other content, also if something is missing, apart from the version number | medium; low if it was built anew, or is a `setup.py` |
| It needs a package that is less than 30 days older than the update, comes from outside the registry (also in `npm-shrinkwrap.json`), or does not exist | medium |
| It needs another package that has been there for longer | low |
| The program can do something for the first time: use the network, start programs, run text as code, read environment variables or places with keys | low; medium if one file newly does one of these and uses the network, except in folders for tests, examples and bundled code |
| A file that matters, such as a program or `package.json`, is too large or cannot be opened, and was not so before | medium |
| npm could prove the source of the old version, and cannot for the new one | low |
| Another publisher, addresses, files | named, not rated |

The result says how many of the points are new. It does not see: something new in a program that could do the same before, such as another
receiver in a program that always used the network (the address is named if it is written out), abilities that are hidden in scrambled text or in
compiled files, and the code of the packages that it needs. Who published it and the proof of the source are only known for npm. If more than
50 new packages are needed, or one of them cannot be looked up, the result is *unknown*. Their names are sent to the registry. Most updates of well-known packages stay quiet; those
that really change what runs on installation get *points to check*, such as sharp 0.33 and esbuild 0.25.

**Watched packages.** `unisec watch npm:name@1.0.0`, or **Watched packages** on the page Trust check (`watch.py`). Once a day the worker asks
the registry for the latest version and [OSV](https://osv.dev) whether it, or the version in use, is recorded as malware. A newer version is
compared as above. Then one of these happens:

- Nothing rated medium or worse is new: later versions are compared with this one, without a message.
- Something is new, or may be: one message, and the package waits for somebody to accept the update. Until then, every later version is compared
  with the last one that was fine.
- The version in use is not in the registry: one message, because bad versions are often withdrawn. Or it is written wrongly.
- The version in use, or the latest, is recorded as malware: one message for each, and the package waits for somebody to accept the update.
- The check fails or does not finish: the page shows why, and the next day it is tried again. A message follows if it fails twice in a row, also
  if the worker died or the queue is down; then the API process writes it.

At most 200 packages. Only the version that the registry calls the latest is looked at, once a day: updates of older lines, test versions, and
versions that came and went in between are not seen. A file that could be read in neither version is not compared. Without a version, the first one that is seen counts as fine and is only compared with the
recorded malware; check it once with `unisec trust`. The packages that a watched package needs are not watched.

**The result** is one of three: *strong warning signs*, *points to check*, or *no known warning signs in what could be read*. It is
never "safe". A sign says what a file does, not that its author means harm. The overview lists what starts by itself, and the files
that were not read: too large, binary (except pictures, fonts, sound and video), or not understood. If the check or the
lookup of recorded malware breaks off, or takes more than 20 minutes, the result is *unknown*.

**Tokens.** The estimate counts the instruction files that Claude Code, Codex, Gemini CLI, Cursor and GitHub Copilot load at the
start of every session, separately from files that are read only when used. It is a range from the length of the text. Reported as
waste: start files of more than 40,000 characters, files that are mostly repetition, and committed settings that switch off caches
or limits.

**Limits**

- It reads the latest commit. It does not see downloads on a release page, other branches, the code of the further packages that a
  project or package installs, or what a server sends later. Files over 5 MB, binary files, files kept in
  Git LFS and submodules are named, not read. Of folders with installed packages, such as a committed `node_modules`, it reads only
  files that a command starts, and it does not look for lock files there.
- Links inside the repository are followed, links out of it are not.
- Whoever knows the rules can avoid them. Malicious code without any of these signs is not found.
- Known gaps: a password for an archive written in a table, scripts started through a helper with its own options (`npx -p name file`),
  and a key that is read on one line of a shell script and sent on the next.
- If a repository has more than 400 MB of text, settings and programs are read first, and the rest is named as not read.
- Common habits of honest projects are not reported: `curl | sh` in a README, the mere existence of install scripts or hooks, minified
  bundles. AI calls in endless loops are not reported either, because most honest chat programs look the same.
- In folders for tests, examples, documentation and bundled code a sign counts one level less.
- AI tools change quickly. The list of files that they load is from January 2027.

### The AI tools on this computer

`unisec ai-tools` (`scanners/mine.py`) checks what the assistants of this user load: plugins, skills, hooks, commands and tool servers.
It uses the signs from above, lists what starts by itself, and estimates the tokens of the instructions.

| Assistant | What is read |
|---|---|
| Claude Code | installed plugins and skills, also those of your online account, `settings.json`, the tool servers that you use in all projects, commands, agents, `CLAUDE.md` with its imports, `rules/` |
| Claude Desktop, Cursor, GitHub Copilot, Windsurf, VS Code | tool servers, hooks of Cursor |
| Codex, Gemini CLI | tool servers, hooks, skills or extensions |

The instructions that Claude Code, Codex, Gemini CLI, GitHub Copilot and Windsurf always load are checked too.

| Sign | Rated |
|---|---|
| The signs of a malicious repository, in a plugin, a skill, or a script that a hook starts | as above |
| A tool server is reached without encryption | medium |
| Your settings send the traffic of an assistant to another server. Nothing to do if you or your company set it | medium |
| A tool server loads the newest version of a package at every start | low |
| A key is written in the settings. Its name is shown, not its value | low |

Nothing is changed, run, stored or sent. With `--packages`, the packages that tool servers start are downloaded and checked like
`unisec trust npm:name`; then their names go to the registries, OSV and the code hosts.

**Limits**

- Settings of single projects are counted, not opened. Use `unisec trust <folder>` for them. Tool servers that Claude Code keeps for a single
  project are not in its folder: `claude mcp list` shows them there.
- If a file that matters cannot be read or understood, or is a link to a place outside of its folder, the result is *unknown*.
- What hooks and tool servers tell the assistant costs tokens too. That is only known when they run, so it is not counted.
- Not read: editor extensions, connectors that are set up in an online account, programs that a tool server starts from elsewhere on the disk, and settings that an organisation
  prescribes.

## Cloud (`scanners/cloud.py`)

Target: a directory or git URL with configuration files, `aws:<account id>`, or a finished container image (see below).

| Check | Looks for |
|---|---|
| `terraform` | Public storage, open security groups, public or unencrypted databases, administrator policies, literal credentials |
| `docker` | Dockerfiles and Compose files: root user, unpinned images, credentials, privileged containers, mounted Docker socket |
| `kubernetes` | Privileged pods, host access, missing limits, credentials, `cluster-admin` and wildcard roles |
| `checkov` | Checkov's policies for Terraform, Dockerfiles, Kubernetes and GitHub Actions |
| `aws-s3` | Buckets that are public or could become public |
| `aws-iam` | Root user without MFA or with keys, users without MFA, old keys, administrator rights |
| `aws-network` | Security groups open to the internet |
| `aws-rds` | Public or unencrypted databases |
| `aws-cloudtrail` | No audit trail |

AWS credentials come from the usual AWS environment variables or profile. Use the
[read-only policy](aws-readonly-policy.json). Security groups and databases are read in the regions in
`UNISEC_AWS_REGIONS`, or in the default region only.

Limits: Terraform variables and modules are not evaluated, and Helm templates are not rendered. The free edition of Checkov
gives no severity, so its findings are shown as `medium`. Only AWS is supported as a live cloud account.

### Container images (`scanners/image.py`)

Target: `image:nginx:1.27`, `image:ghcr.io/you/app:1.0`, or `image:/path/app.tar` for a file made with
`docker save -o app.tar NAME`. Files on the server need `UNISEC_SCAN_ROOT`, like other paths.

| Check | Looks for |
|---|---|
| `system-age` | An image built on a system that gets no more security updates |
| `system-packages` | Known vulnerabilities in system packages for which an update exists |
| `components` | All system packages and their licences |

unisec reads the package list out of the image itself. It needs no Docker, never starts the image, and writes nothing to
disk. It reads the whole image from the registry, so a large one takes a few minutes.

- Debian, Ubuntu and Alpine only. Other systems, such as Red Hat or Amazon Linux, end as `skipped`, and the scan fails
  because nothing was checked.
- Vulnerabilities without an update are counted in one finding, not listed: a rebuild does not help against them.
- When support for a system has ended, its flaws are no longer listed completely. `system-packages` then uses the old
  announcements, which give no severity (shown as `medium`), and always ends as `partial`.
- Of an image for several processors, the amd64 version is read.

Not checked: what the program brings along, such as Python or npm packages (scan its source as `code`), programs copied in by
hand, and images that need a login or are packed with zstd. Save those to a file. The support dates are a table in the code.

## Packages and licences

The `components` check of a code asset or container image lists every package. Download the list on the Assets page ("Package
list"), or write it with `unisec components ASSET app.cdx.json`. It is a [CycloneDX 1.6](https://cyclonedx.org/) file, a
standard form of a software bill of materials (SBOM), and always shows the last scan.

Licences come from `package-lock.json`, PyPI, [deps.dev](https://deps.dev) for npm, Go and Java, and the image itself.

| Finding | Meaning | Severity |
|---|---|---|
| Licence that restricts use | AGPL, SSPL, Business Source, non-commercial and similar | medium |
| Licence with conditions for sharing | GPL: matters if you give your program to others | low |
| Packages without a clear licence | One finding with their names | info |

A choice such as `MIT OR GPL-3.0` is not reported. Nor are LGPL and MPL, or the system packages of an image: every Linux
image has GPL programs, and using them next to your own sets no conditions. **This is a hint, not legal advice.** It reads
names of licences, not their texts, and does not know whether you only use a package for building. The sources can be
wrong too: deps.dev names MIT and MPL for HashiCorp Vault 1.15, which has a Business Source licence.

The list has the packages in the files that the built-in dependency check reads, with exact versions only. With others, such
as `yarn.lock`, the check ends as `partial`. For an image it has the system packages, not what the program brings along.
`unisec check` and the GitHub action do not look at licences.

## What to do with the findings

The findings page and `unisec suggest ASSET` show an ordered plan for each asset. It is made from the unresolved findings
alone, without the AI assistant, and leaves out findings of severity `info`.

1. **Danger from the code itself**: recorded malware among the packages, and strong signs that a repository is malicious. For your
   own project, mark what is intended as an accepted risk.
2. **Leaked credentials**: which one to replace and where, then how to clean the files and the Git history. unisec does not
   store the credentials, so the plan finds them in the history by the text around them.
3. **What attackers already use**: vulnerabilities on [CISA's list](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
   of flaws seen in real attacks, whatever their severity.
4. **Everything else, by severity.** Within a severity, the more likely attack comes first, by its
   [EPSS](https://www.first.org/epss/) score: the chance of an attack somewhere in the next 30 days.

There is one step for each kind of problem, one for each outdated service, and one upgrade list for each dependency file. A
plan shows at most 15 of these after the leaks and says how much is left.

Each scan refreshes the attack data of all unresolved findings, at most once a day, and shows the result as `attack-data`.
Only findings with a CVE number have such data. A flaw that is not on the list can still be used by attackers.

The upgrade list names the lowest version that fixes every vulnerability found. A newer version can have problems of its
own, which only the next scan shows. The plan does not check that the versions work together.

The PDF report starts with the same plan. Long rules and commands are left out there, because copying them from a PDF breaks
them.

The plan prints commands but never runs them and never changes your files.
