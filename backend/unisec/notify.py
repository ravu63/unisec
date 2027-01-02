"""Messages about new problems, by email and to a chat. They leave the system, so they name problems but not places."""
import html
import logging
import re
import smtplib
import ssl
from email.message import EmailMessage
from urllib.parse import unquote, urlsplit

import httpx

from .config import ENV
from .db import FindingRow, Scan
from .schema import SEVERITIES

log = logging.getLogger("unisec")
SHOWN = 10


def configured() -> bool:
    return bool(ENV("UNISEC_WEBHOOK_URL") or ENV("UNISEC_SMTP_URL"))


def _clean(s: str, limit: int = 150) -> str:
    s = " ".join(re.sub(r"[\x00-\x1f\x7f]", " ", s).split())
    return s if len(s) <= limit else s[:limit] + "..."


def compose(scan: Scan, new: list[FindingRow], attacked: list[FindingRow], broken: list[str], failed: bool) -> tuple[str, str] | None:
    """(subject, text), or None if there is nothing to say."""
    asset, out, about = _clean(scan.asset.name, 80), [], []

    def section(title: str, rows: list[FindingRow], line) -> None:
        out.extend([title, *(f"- {line(f)}" for f in rows[:SHOWN])])
        if len(rows) > SHOWN:
            out.append(f"- and {len(rows) - SHOWN} more")
        out.append("")
    if new:
        n = f"{len(new)} new problem{'s' * (len(new) > 1)}"
        about.append(f"{n} in {asset}")
        rows = sorted(new, key=lambda f: (not f.exploited, SEVERITIES.index(f.severity)))
        section(f"The automatic scan of {asset} found {n}:", rows,
                lambda f: f"{f.severity}: {_clean(f.title)}{' (used in attacks)' * f.exploited}")
    if attacked:
        about.append("known problems are now used in attacks")
        section("Attackers have started to use these known problems:", attacked, lambda f: f"{f.cve} in {_clean(f.asset.name, 80)}")
    if failed:
        about.append(f"the automatic scan of {asset} failed")
        out += [f"The automatic scan of {asset} failed, so new problems may go unnoticed. The Scans page says why.", ""]
    elif broken:
        about.append(f"a check of {asset} stopped working")
        out += [f"These checks of {asset} worked before and failed this time: {', '.join(broken)}. New problems may go unnoticed.", ""]
    if not out:
        return None
    if url := ENV("UNISEC_URL"):
        out.append(f"{url.rstrip('/')}/" + (f"findings?scan_id={scan.id}" if new else "findings" if attacked else "scans"))
    return "unisec: " + ", ".join(about), "\n".join(out).strip()


def compose_watched(package: str, what: str, signs: list[str]) -> tuple[str, str]:
    """The names of packages are public, and without them the message would be of no use."""
    out = [f"{_clean(package)}: {_clean(what, 300)}", *(f"- {_clean(s)}" for s in signs[:SHOWN])]
    if len(signs) > SHOWN:
        out.append(f"- and {len(signs) - SHOWN} more")
    out += ["", "Do not install this version before you have looked at it." if "malware" not in what else "If it is installed somewhere, treat all keys and passwords on that computer as stolen."
            ] if "could not be checked" not in what else ["", "So a bad update may go unnoticed. The page Trust check says why."]
    if url := ENV("UNISEC_URL"):
        out.append(f"{url.rstrip('/')}/trust")
    return f"unisec: look at the package {_clean(package)}", "\n".join(out)


def send(subject: str, text: str) -> str:
    """"ok", or which way failed: "error" if none worked, "partial" if one did. Never raises, and never repeats an address or password from the settings."""
    problems, sent = [], False
    for name, setting, way in (("chat", "UNISEC_WEBHOOK_URL", _webhook), ("email", "UNISEC_SMTP_URL", _email)):
        if value := ENV(setting):
            try:
                way(value, subject, text)
                sent = True
            except httpx.HTTPStatusError as e:
                problems.append(f"{name}: HTTP {e.response.status_code}")
            except smtplib.SMTPResponseException as e:
                problems.append(f"{name}: {type(e).__name__} {e.smtp_code}")
            except Exception as e:  # noqa: BLE001 - its text could contain the secret address
                problems.append(f"{name}: {type(e).__name__}")
    if problems:
        log.error("message not sent: %s", "; ".join(problems))
        return ("partial: " if sent else "error: ") + "; ".join(problems)
    return "ok"


def _webhook(url: str, subject: str, text: str) -> None:
    host = (urlsplit(url).hostname or "").lower()
    if host.endswith(("discord.com", "discordapp.com")):
        # titles come from scanned systems: no links and no @everyone from them
        body = {"content": re.sub(r"([\\*_`~|\[\]<>])", r"\\\1", f"{subject}\n{text}")[:1900], "allowed_mentions": {"parse": []}}
    else:  # Slack, Mattermost, Rocket.Chat, and anything that reads JSON
        body = {"text": html.escape(f"{subject}\n{text}", quote=False)}
    httpx.post(url, json=body, timeout=15, follow_redirects=False).raise_for_status()


def _email(url: str, subject: str, text: str) -> None:
    u = urlsplit(url)
    msg = EmailMessage()
    msg["Subject"], msg["To"] = subject[:200], ENV("UNISEC_MAIL_TO") or ""
    msg["From"] = ENV("UNISEC_MAIL_FROM") or (unquote(u.username) if u.username else "unisec@localhost")
    if not msg["To"]:
        raise ValueError("UNISEC_MAIL_TO is not set")
    msg.set_content(text)
    tls = ssl.create_default_context()
    if u.scheme == "smtps":
        server = smtplib.SMTP_SSL(u.hostname, u.port or 465, timeout=30, context=tls)
    else:
        server = smtplib.SMTP(u.hostname, u.port or 587, timeout=30)
    with server:
        if u.scheme != "smtps" and u.query != "tls=off":  # off: for a relay on the same machine or network
            server.starttls(context=tls)
        if u.username:
            server.login(unquote(u.username), unquote(u.password or ""))
        server.send_message(msg)
