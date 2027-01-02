"""The finding format that every scanner must produce."""
import hashlib
from typing import Literal

from pydantic import BaseModel, Field

Severity = Literal["critical", "high", "medium", "low", "info"]
Kind = Literal["web", "network", "code", "cloud"]
Status = Literal["open", "acknowledged", "accepted_risk", "false_positive", "fixed"]
SEVERITIES = ["critical", "high", "medium", "low", "info"]


class Finding(BaseModel):
    rule_id: str
    title: str
    severity: Severity
    description: str
    remediation: str = ""
    location: str  # URL, host:port, path:line or cloud resource
    evidence: str = ""  # must already be redacted
    cwe: str | None = None
    cve: str | None = None
    cvss: float | None = Field(None, ge=0, le=10)
    references: list[str] = []
    # Two tools reporting the same problem must give the same key. Default: rule + location.
    dedup_key: str = ""
    source: str = ""  # filled in by the engine: the check that produced it

    @property
    def fingerprint(self) -> str:
        return hashlib.sha256((self.dedup_key or f"{self.rule_id}|{self.location}").encode()).hexdigest()


class Component(BaseModel):
    """A package that the target contains. Checks return these together with their findings."""
    type: Literal["pypi", "npm", "golang", "maven", "deb", "apk"]
    name: str
    version: str
    licence: str = ""
    files: list[str]
    system: str = ""  # debian, ubuntu or alpine


def severity_from_cvss(score: float | None) -> Severity:
    if score is None:
        return "medium"
    return ("critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4
            else "low" if score > 0 else "info")


class CheckPartial(Exception):
    """A check that found things but did not get everywhere. What it did not see again may still be there."""

    def __init__(self, reason: str, findings: list[Finding], unseen: set[str] | None = None):
        super().__init__(reason)
        self.findings = findings
        self.unseen = unseen  # the only places that were not seen, if that is known


class CheckSkipped(Exception):
    """A check that cannot run here (tool not installed, not applicable). Reported, not hidden."""
