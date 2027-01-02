# Security

Found a flaw in unisec itself? [How to report it](../SECURITY.md).

## Authorisation to scan

- Registering an asset requires a statement of who authorised the scan and on what basis. It is stored with the user name
  and time.
- Automatic scans need the same authorisation. Withdrawing it ends them, and a new authorisation does not bring them back.
- Authorisation can be withdrawn at any time (`Revoke`, or `unisec revoke`). It is checked when a scan is requested and
  again when it starts.
- unisec records the statement. It cannot check whether it is true. The person who registers the asset is responsible.

## Target limits

- Loopback and private addresses are refused unless `UNISEC_ALLOW_PRIVATE=1`. Turn this on only where analysts may probe
  the network the server is in.
- Cloud metadata, link-local, multicast and tunnel addresses are always refused.
- A host name is resolved once, every address is checked, and built-in checks connect to that address. A DNS change
  between check and scan therefore has no effect on them. Nuclei and git resolve the name again themselves.
- At most 16 addresses and 1,024 ports per network asset.
- Dashboard users can scan `https://` git repositories. Paths on the server are refused unless they are inside
  `UNISEC_SCAN_ROOT`. Command-line users can scan any directory their own account can read.
- Container images are read over HTTPS, from approved addresses only, also when the registry redirects to its storage. Registries
  on the same machine may use HTTP. unisec has no registry login and does not use the one of Docker.
- An AWS scan runs only if the credentials belong to the account that was authorised.

## Safe scanning

Web checks send only read requests (`GET`, `HEAD`, `OPTIONS`), only to the authorised host. Input checks use harmless
markers. Links are followed only within the authorised address, slowly, up to a limit, and not if they look as if they
change something ([details](scanners.md)). API answers are
read for the names of their fields and not stored. Nmap runs without scripts. No check logs in.

Every Nuclei template is read before a scan and used only if all its requests are reads to the target. Templates that send
data, run commands, upload files, use other protocols or contact other servers are left out, as are those tagged as denial
of service, intrusive, brute force or similar. Nuclei sends at most 25 requests per second.

A read should not change anything, but a badly built application can break that rule. Scan a test copy first if you are not
sure.

A scan is still traffic: it appears in logs and may trigger alarms. Tell the operators first.

## Accounts

| Role | May |
|---|---|
| viewer | see everything except the admin page, export reports |
| analyst | also register and revoke assets, start scans, change statuses, use the AI assistant |
| admin | also manage users and read the audit log |

Passwords have at least 12 characters and are stored as scrypt hashes. Sessions last 12 hours and only a hash of the token
is stored. The cookie is `HttpOnly`, `Secure` and `SameSite=Strict`. Ten failed logins lock a user name for 15 minutes.

The command line has no login: anyone who can open the database is trusted. Its audit entries start with `cli:`.

## Audit log

Logins and failed logins, assets created, refused, authorised and revoked, scans, status changes, exports, AI requests and
user changes. The application never changes or removes entries, but someone with database access can. Copy the table
elsewhere if you need proof against that.

## Data

- Secrets found in code are stored in redacted form. Contents of exposed files are not stored.
- Git runs programs named in a repository's settings. The history check never loads those settings.
- Repositories are cloned to a temporary directory and removed after the scan. Nothing in them is ever run, also not by the trust
  check, and programs of the same name in the current folder are never mistaken for the scanners. Scanning a malicious repository is meant to be harmless, but a virus scanner on your computer may react to its files.
- Messages about new problems go to the chat and mail server you set. They contain the names of assets, the severity and the
  title of problems, and CVE numbers, but no places, evidence or descriptions. Titles can contain names from your systems.
  Messages about watched packages name the package and its versions.
- Keys come from the environment. They are never stored in the database and never passed to external scanners.
- Package names and versions go to OSV, and to PyPI or deps.dev for their licences. Detected service versions go to NVD.
  `UNISEC_OFFLINE=1` stops all of this.
- The lists of flaws that attackers use are downloaded complete, once a day. Nobody is asked about a single CVE, because that
  would tell them which ones you have. `UNISEC_OFFLINE=1` stops this too.
- Reports list weaknesses in your systems. Treat them as confidential.

## AI assistant

Off unless `OPENAI_API_KEY` and `OPENAI_MODEL` are set. It runs only when a user asks for it, and each use is in the audit
log.

- **Sent:** rule, title, severity, CWE, CVE, CVSS, description and fix of the chosen findings. For a summary, at most 40.
- **Not sent:** evidence, code, locations, and the names of assets, users, buckets and other cloud resources. Target names
  and IPv4 addresses are removed from the texts that are sent. The name of a setting, cookie or environment variable
  can still be sent, never its value.
- The assistant can only explain stored findings. It has no way to create or change one. CVE numbers in its answer that are
  not in the data are replaced by a note.
- The answer can still be wrong. Check it before acting on it.
- Requests ask the provider not to store them. Your contract with the provider decides what it does.

## AWS

Create a role or user with only [this policy](aws-readonly-policy.json). It reads configuration and cannot read stored
objects or change anything. Prefer temporary credentials. Do not use the AWS-managed administrator policies.

## Deployment checklist

- [ ] `POSTGRES_PASSWORD` is long, random and only in `.env`, which only the operator can read.
- [ ] Remote access goes through a reverse proxy with HTTPS that also limits requests per address.
- [ ] `UNISEC_ALLOW_PRIVATE` is off unless internal scanning is intended.
- [ ] The database volume is backed up.
- [ ] Images are rebuilt regularly. All downloads are fixed to exact copies, so somebody has to [raise them](publishing.md).
- [ ] The owner's accounts hold the repository, server, AWS and API keys.

In the supplied `docker-compose.yml`, the containers drop their Linux capabilities, and all except the database have a
read-only file system. The scanner runs as an unprivileged user. The database and queue sit on a network without internet
access. Only the dashboard is published, on 127.0.0.1.
