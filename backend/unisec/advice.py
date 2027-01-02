"""What to do about the findings, in order. Built from stored findings only, without the AI assistant."""
import re
from collections import Counter
from pathlib import PurePosixPath

from packaging.version import InvalidVersion, Version

from .db import FindingRow
from .schema import SEVERITIES

# what the finding says -> name, what to do, where. The first match wins.
KINDS = [(re.compile(rx, re.IGNORECASE), *rest) for rx, *rest in (
    (r"^AWS access key", "AWS access key", ("Create a new key, switch to it, then deactivate and delete the old one. Look in "
     "CloudTrail for use you do not recognise."), "https://console.aws.amazon.com/iam/home#/security_credentials"),
    (r"^Azure storage key", "Azure storage key", ("In the storage account, open Access keys and choose Rotate key for the key that "
     "leaked."), "https://learn.microsoft.com/azure/storage/common/storage-account-keys-manage"),
    (r"^GitHub token", "GitHub token", "Delete the token and create a new one with only the permissions it needs.",
     "https://github.com/settings/tokens"),
    (r"^GitLab token", "GitLab token", "Revoke the token and create a new one.",
     "https://gitlab.com/-/user_settings/personal_access_tokens"),
    (r"^Slack token", "Slack token", "Revoke the token in the app's settings and reinstall the app.", "https://api.slack.com/apps"),
    (r"^Stripe key", "Stripe key", "Roll the key, and look for payments you do not recognise.", "https://dashboard.stripe.com/apikeys"),
    (r"^Google API key", "Google API key", "Create a new key, restrict it to the services it needs, then delete the old one.",
     "https://console.cloud.google.com/apis/credentials"),
    (r"^AI provider key", "AI provider key", "Delete the key in the provider's console, create a new one, and check the usage.", None),
    (r"^Private key", "private key", "Create a new key pair. Remove the old public key or certificate everywhere it is trusted.", None),
    (r"^Signing key", "signing key", ("Create a new random value, for example with: python -c \"import secrets; "
     "print(secrets.token_hex(32))\". Everyone will have to log in again."), None),
    (r"^Service key", "service key", ("Regenerate the key at the service that issued it. For Azure AI services: open the resource, "
     "then Keys and Endpoint, then Regenerate."), None),
    (r"(?:mail|smtp)\w*pass", "mail password", ("For Gmail, delete the leaked app password and create a new one. For another "
     "provider, change the password. Look for messages you did not send."), "https://myaccount.google.com/apppasswords"),
    (r"^Password in URL|\bdb_?pass|database|['\"]password['\"]\s*:", "database or service password",
     "Change the password on the server that uses it.", None),
    (r"", "other credential", "Find out what it opens, then replace it there.", None),
)]
KEY_FILE = re.compile(r"(?i)\.(?:pem|key|p12|pfx|ppk|jks)$|(?:^|/)id_(?:rsa|dsa|ecdsa|ed25519)$")
MARK = "[redacted]"
MAX_PROBLEMS = 15  # a longer list is not a plan
MAX_PLACES = 20
COMMANDS = """git clone YOUR-REPOSITORY-ADDRESS cleaned
cd cleaned
git filter-repo --sensitive-data-removal{options}"""
PUSH = "git push --force --mirror origin"


def is_leak(f: FindingRow) -> bool:
    return f.cwe == "CWE-798" or f.rule_id == "history.data-file"


def suggest(rows: list[FindingRow]) -> list[dict]:
    """One plan per asset with unresolved findings: leaks, then what attackers already use, then by severity."""
    by_asset: dict[int, list[FindingRow]] = {}
    for f in rows:
        if f.status in ("open", "acknowledged") and f.severity != "info":
            by_asset.setdefault(f.asset_id, []).append(f)
    plans = []
    for i, fs in by_asset.items():
        malware = [f for f in fs if f.rule_id.startswith("malicious.")]
        danger = [f for f in fs if f.rule_id.startswith("trust.") and f.severity in ("critical", "high")]
        leaks = [f for f in fs if is_leak(f)]
        steps = [_step(f.title, f.remediation, [f], _link(f)) for f in malware] + ([_danger(danger)] if danger else []) + (_leaks(leaks) if leaks else [])
        steps += _problems([f for f in fs if f not in leaks and f not in danger and f not in malware])
        steps.append(_step("Scan again", "Findings that are gone are marked as fixed by themselves."))
        plans.append({"asset_id": i, "asset": fs[0].asset.name, "leaks": len(leaks), "findings": len(fs), "steps": steps})
    return plans


def _step(title: str, text: str, fs: list[FindingRow] = (), link: str | None = None, code: list[dict] = ()) -> dict:
    places = sorted({f.location for f in fs})
    if len(places) > MAX_PLACES:
        places = [*places[:MAX_PLACES], f"and {len(places) - MAX_PLACES} more"]
    return {"title": title, "text": text, "severity": min((f.severity for f in fs), key=SEVERITIES.index, default=None),
            "exploited": any(f.exploited for f in fs), "places": places, "link": link, "code": list(code)}


def _danger(fs: list[FindingRow]) -> dict:
    return _step("Do not install, open or run this yet", f"{'; '.join(dict.fromkeys(f.title for f in fs))}. Read these places first, in a plain text viewer or on the website "
                 "where the code came from. If you cannot explain what they do, do not use it. If you already ran it, disconnect that computer, and replace its keys and passwords from another one. "
                 "If this is your own project and all of it is intended, mark these findings as an accepted risk.", fs)


def _problems(fs: list[FindingRow]) -> list[dict]:
    """One step for each kind of problem, and one for all packages of a file."""
    groups: dict[tuple, list[FindingRow]] = {}
    for f in fs:
        if f.rule_id.startswith("dependency."):
            key = ("packages", f.location)
        elif f.rule_id.startswith("image.package."):
            key = ("image", f.location)
        elif f.rule_id.startswith("cve."):
            key = ("service", f.evidence)
        else:  # "Public storage bucket: <name>": the name belongs to the place, not to the problem
            key = ("problem", f.rule_id, f.title if f.asset.kind == "code" and not f.rule_id.startswith("licence.") else f.title.split(": ", 1)[0])
        groups.setdefault(key, []).append(f)
    steps = [_packages(key[1], found) if key[0] == "packages" else _service(key[1], found) if key[0] == "service"
             else _image(key[1], found) if key[0] == "image"
             else _step(key[2], _attacks(found) + found[0].remediation, found, _link(found[0])) for key, found in groups.items()]
    sizes = [len(found) for found in groups.values()]
    chance = [max(f.epss or 0 for f in found) for found in groups.values()]
    order = sorted(range(len(steps)), key=lambda i: (
        not steps[i]["exploited"], SEVERITIES.index(steps[i]["severity"]), -round(chance[i], 1), -sizes[i]))
    chosen = [steps[i] for i in order[:MAX_PROBLEMS]]
    if rest := order[MAX_PROBLEMS:]:
        chosen.append(_step("Then look at the rest", f"{len(rest)} less urgent kinds of problem remain, with {sum(sizes[i] for i in rest)} "
                            "findings. They join this plan when the steps above are done."))
    return chosen


def _link(f: FindingRow) -> str | None:
    return next((r for r in f.references or [] if str(r).startswith("https://")), None)


def _attacks(fs: list[FindingRow]) -> str:
    used = sorted({f.cve for f in fs if f.exploited})
    if not used:
        return ""
    more = f" and {len(used) - 3} more" if len(used) > 3 else ""
    return f"Do this now: attackers already use {', '.join(used[:3])}{more}. "


def _known(fs: list[FindingRow]) -> str:
    return f"{len(fs)} known vulnerabilit{'y' if len(fs) == 1 else 'ies'}"


def _service(evidence: str, fs: list[FindingRow]) -> dict:
    name = evidence.removeprefix("Detected ")
    return _step(f"Update {name}", f"{_attacks(fs)}This version has {_known(fs)}, for example "
                 f"{', '.join(f.cve for f in sorted(fs, key=lambda f: (not f.exploited, -(f.cvss or 0)))[:3] if f.cve)}. Install the newest version from your "
                 "system or vendor. If that is a Linux distribution's package, it may be fixed already without a new version number: "
                 "check its changelog, then mark the findings as false positives.", fs, _link(fs[0]))


def _image(name: str, fs: list[FindingRow]) -> dict:
    counts = Counter(f.evidence.replace("==", " ") for f in fs)
    lines = [f"{package}: {n}" for package, n in counts.most_common()]
    return _step(f"Rebuild {name} with updated system packages", f"{_attacks(fs)}{_known(fs)} in {len(counts)} packages, and updates exist for all of them. "
                 "Build again with: docker build --pull --no-cache. That fetches the newest version of the base image. If the next scan still finds "
                 "them, take a newer base image, or add a line to the Dockerfile after FROM: RUN apt-get update && apt-get upgrade -y on Debian "
                 "and Ubuntu, RUN apk upgrade --no-cache on Alpine. Then replace the running containers: they keep the old packages. If the image "
                 "is not yours, use its newest version.", fs, None, [{"name": "packages and number of vulnerabilities", "content": "\n".join(lines)}])


def _packages(path: str, fs: list[FindingRow]) -> dict:
    by_package: dict[str, list[FindingRow]] = {}
    for f in fs:
        by_package.setdefault(f.evidence, []).append(f)
    lines, big, stuck = [], [], []
    for package, found in sorted(by_package.items(), key=lambda x: x[0].lower()):
        name, _, now = package.rpartition("==")
        fixes = _fixes(found)
        target = safe_version(now, [x for x in fixes if x])
        if not all(fixes) or not target:
            stuck.append(package)
        if target:
            lines.append(f"{name}=={target}" if path.endswith(".txt") else f"{name}  {now} -> {target}")
            if _branch(Version(now)) != _branch(target):
                big.append(name)
    text = (f"{_attacks(fs)}{_known(fs)} in {len(by_package)} package{'s' * (len(by_package) > 1)}. ")
    if lines:
        text += ("The list shows the lowest versions that fix them. Newer versions can have problems of their own, which only the next scan "
                 "shows, so take the newest release you can. Remove packages you do not use instead. If a package only came in through "
                 "another one, upgrade that one. Then install and run your tests. ")
    if big:
        text += f"Read the release notes first for {', '.join(big)}: this is a big step that can change how the package works. "
    if stuck:
        text += f"No fixed version is known for every problem of {', '.join(stuck)}: watch for a new release or replace it."
    return _step(f"Upgrade the packages in {path}", text.strip(), fs, code=[{"name": path, "content": "\n".join(lines)}] if lines else [])


def _fixes(found) -> list[list[str]]:
    return [re.findall(r"[^\s,]+", m[1].rstrip(".")) if (m := re.search(r"Fixed in: (.+)$", f.remediation)) else [] for f in found]


def upgrade_text(package: str, found) -> tuple[str, str]:
    """(problem, what to do) for all vulnerabilities of "name==version"."""
    name, _, now = package.rpartition("==")
    fixes = _fixes(found)
    target = safe_version(now, fixes) if all(fixes) else None
    return f"{name} {now}: {_known(found)}", f"Upgrade to {target} or newer." if target else "Not all have a fixed version: look for a replacement."


def _branch(v: Version) -> tuple[int, ...]:
    return v.release[:1] if v.major else v.release[:2]  # below 1.0 every minor version may break things


def safe_version(now: str, fixes: list[list[str]]) -> Version | None:
    """The lowest listed version that has every fix. fixes: for each vulnerability, the first good version of each branch."""
    try:
        current = Version(now)
        good = [sorted(v for v in map(Version, f) if v > current) for f in fixes]
    except InvalidVersion:
        return None
    if not good or not all(good):
        return None
    return next((t for t in sorted({v for f in good for v in f}) if all(_has_fix(t, f) for f in good)), None)


def _has_fix(target: Version, fixes: list[Version]) -> bool:
    """3.0.0 is newer than the fix in 2.3.8, but not fixed if 3.x got its fix in 3.0.1."""
    before, after = [v for v in fixes if v <= target], [v for v in fixes if v > target]
    if not before or not after:
        return bool(before)
    depth = 2 if before[-1].major == after[0].major else 1
    return (target.major, target.minor)[:depth] == (before[-1].major, before[-1].minor)[:depth]


def _leaks(fs: list[FindingRow]) -> list[dict]:
    secrets = [f for f in fs if f.rule_id != "history.data-file"]
    data = [f for f in fs if f.rule_id == "history.data-file"]
    past = [f for f in secrets if f.rule_id == "history.secret"]
    now = [f for f in secrets if f.rule_id != "history.secret"]
    steps = []
    if past or data:
        steps.append(_step("Make the repository private", "If other people can read the repository, make it private until this list "
                           "is done. This does not undo the leak: treat every credential below as copied."))
    groups: dict[int, list[FindingRow]] = {}
    for f in secrets:
        text = f"{f.title} {f.evidence}"
        groups.setdefault(next(i for i, k in enumerate(KINDS) if k[0].search(text)), []).append(f)
    for i, found in sorted(groups.items()):
        _, name, text, link = KINDS[i]
        steps.append(_step(f"Replace the {name}", text, found, link))
    if data:
        steps.append(_step("Check the database files", "Look at what the old versions contain. If they hold other people's data, find "
                           "out whether you must tell them. Passwords stored in them count as leaked too.", data))
    if now:
        steps.append(_step("Take the credentials out of the files", "Put the new values in environment variables or a secret manager. "
                           "Never commit them: add files such as .env to .gitignore.", now))
    if past or data:
        steps.append(_clean_history(past, now, data))
    return steps


def _path(f: FindingRow) -> str:
    return re.sub(r" \(commit \w+\)$|:\d+$", "", f.location)


def _clean_history(past: list[FindingRow], now: list[FindingRow], data: list[FindingRow]) -> dict:
    remove = {_path(f) for f in data} | {_path(f) for f in past if KEY_FILE.search(_path(f))}
    patterns, by_hand = set(), []
    for f in [*past, *(n for n in now if n.rule_id == "secret")]:
        if _path(f) in remove:
            continue
        shown = re.sub(r" \(\d+ different values?, committed [^)]*\)$", "", f.evidence)
        if MARK in shown and shown != MARK:
            patterns.add(_pattern(shown))
        else:
            by_hand.append(f)
    # Names of files come from the scanned repository. They are data in a file here and never part of a command.
    paths = sorted(p for p in remove if "==>" not in p and "\n" not in p)
    code, options = [], ""
    if patterns:
        code.append({"name": "replace.txt", "content": "\n".join(sorted(patterns))})
        options += " --replace-text ../replace.txt"
    if paths:
        code.append({"name": "remove.txt", "content": "\n".join(f"literal:{p}" for p in paths)})
        options += " --invert-paths --paths-from-file ../remove.txt"
    text = ("Do this last, when the old credentials no longer work. It rewrites every commit, so agree on it with everyone who "
            "uses the repository and keep a backup. Install the tool with: pip install git-filter-repo. ")
    if options:
        text += ("Save the text below as files, next to the new folder that the first command creates. Then run the commands. "
                 "Before you push, scan the new folder 'cleaned' as an asset of its own: it must have no leaks left. ")
        code.append({"name": "commands", "content": COMMANDS.format(options=options)})
        code.append({"name": "commands after the scan is clean", "content": PUSH})
    if paths:
        text += f"The files in remove.txt also disappear from the latest version ({', '.join(PurePosixPath(p).name for p in paths[:3])}" \
                f"{', …' if len(paths) > 3 else ''}). "
    text += ("GitHub refuses the part of the push that belongs to pull requests; that is expected. "
             "Afterwards everyone deletes their old copy and clones again. Copies on pull request pages and in forks "
             "stay: ask GitHub Support to remove them.")
    if by_hand:
        text += " The places listed here need a line of your own in replace.txt."
    return _step("Clean the Git history", text, by_hand, "https://docs.github.com/authentication/keeping-your-account-and-data-secure/"
                 "removing-sensitive-data-from-a-repository", code)


def _pattern(shown: str) -> str:
    """A git filter-repo rule that finds the credential by the text around it. unisec never stores the value itself."""
    parts = [re.escape(p).replace("=", r"\x3d") for p in shown.split(MARK)]  # "==>" separates the two halves of a rule
    rule = f"({parts[0]})" + "".join(rf"[^'\"\r\n]{{4,}}({p})" for p in parts[1:])
    return f"regex:{rule}==>" + "***REMOVED***".join(rf"\{i}" for i in range(1, len(parts) + 1))
