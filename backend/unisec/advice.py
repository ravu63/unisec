"""What to do about leaked credentials, in order. Built from stored findings only, without the AI assistant."""
import re
from pathlib import PurePosixPath

from .db import FindingRow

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
COMMANDS = """git clone YOUR-REPOSITORY-ADDRESS cleaned
cd cleaned
git filter-repo --sensitive-data-removal{options}"""
PUSH = "git push --force --mirror origin"


def is_leak(f: FindingRow) -> bool:
    return f.cwe == "CWE-798" or f.rule_id == "history.data-file"


def suggest(rows: list[FindingRow]) -> list[dict]:
    """One plan per asset that has unresolved leaks."""
    by_asset: dict[int, list[FindingRow]] = {}
    for f in rows:
        if is_leak(f) and f.status in ("open", "acknowledged"):
            by_asset.setdefault(f.asset_id, []).append(f)
    return [{"asset_id": i, "asset": fs[0].asset.name, "leaks": len(fs), "steps": _steps(fs)} for i, fs in by_asset.items()]


def _step(title: str, text: str, fs: list[FindingRow] = (), link: str | None = None, code: list[dict] = ()) -> dict:
    return {"title": title, "text": text, "places": sorted({f.location for f in fs}), "link": link, "code": list(code)}


def _steps(fs: list[FindingRow]) -> list[dict]:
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
    steps.append(_step("Scan again", "Findings that are gone are marked as fixed by themselves."))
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
