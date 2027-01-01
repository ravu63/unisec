"""Cloud configuration: Terraform, Docker and Kubernetes files, a live AWS account (read-only calls), or a container image."""
import contextlib
import json
import re
from collections.abc import Iterator
from datetime import UTC, datetime
from functools import lru_cache
from pathlib import Path

import hcl2
import yaml
from hcl2.utils import SerializationOptions

from .. import config, tools
from ..schema import CheckSkipped, Finding
from . import image
from .code import redact, secrets_in

ANYWHERE = {"0.0.0.0/0", "::/0"}
ADMIN_PORTS = {22, 23, 135, 445, 1433, 1521, 2375, 3306, 3389, 5432, 5900, 5985, 6379, 9200, 11211, 27017}
SECRET_NAME = re.compile(r"(?i)pass(?:word|wd)?|secret|token|api_?key|private_?key|credential")


@contextlib.contextmanager
def checks(target: str, _ports: str | None = None):
    if target.startswith("aws:"):
        yield aws_checks(target.removeprefix("aws:"))
        return
    if target.startswith("image:"):
        yield image.checks(target.removeprefix("image:"))
        return
    with tools.checkout(target) as root:
        yield {
            "terraform": lambda: terraform(root),
            "docker": lambda: docker(root),
            "kubernetes": lambda: kubernetes(root),
            "checkov": lambda: checkov(root),
        }


def _find(rule, title, sev, cwe, location, desc, fix, evidence="", key="") -> Finding:
    return Finding(rule_id=f"cloud.{rule}", title=title, severity=sev, cwe=cwe, location=location, description=desc,
                   remediation=fix, evidence=evidence, dedup_key=key and f"cloud.{rule}|{key}")


def _unread(path: str, e: Exception) -> Finding:
    return _find("unread", f"File not checked: {path}", "info", None, path,
                 f"The file could not be parsed ({type(e).__name__}), so problems in it are not reported.",
                 "Fix the syntax and scan again.")


def _list(v) -> list:
    return v if isinstance(v, list) else [] if v is None else [v]


def open_ingress(lo, hi, proto, cidrs) -> tuple[str, str] | None:
    """(severity, port text) if the rule lets the whole internet in to something other than plain web ports."""
    if not ANYWHERE & {str(c) for c in cidrs}:
        return None
    if str(proto) in ("-1", "all"):
        return "critical", "all ports"
    try:
        lo, hi = int(lo), int(hi)
    except (TypeError, ValueError):
        return "medium", "ports set by a variable"
    if lo == hi and lo in (80, 443):
        return None
    return ("high" if any(lo <= p <= hi for p in ADMIN_PORTS) else "medium"), f"port {lo}" if lo == hi else f"ports {lo}-{hi}"


OPEN_TEXT = ("Firewall rule open to the internet", "CWE-284", "Every address on the internet can connect to ",
             "Allow only the address ranges that need access.")


# --- Terraform ------------------------------------------------------------------------------------------------

def _resources(root: Path) -> Iterator[tuple[str, str, str, str, dict] | Finding]:
    """(file, block, type, name, body)"""
    any_file = False
    for path, text in tools.files(root):
        if not path.endswith(".tf"):
            continue
        any_file = True
        try:
            doc = hcl2.loads(text, serialization_options=SerializationOptions(with_meta=True, strip_string_quotes=True))
        except Exception as e:  # noqa: BLE001 - the parser raises many types; one bad file must not stop the rest
            yield _unread(path, e)
            continue
        for block in ("resource", "data"):
            for entry in doc.get(block, []):
                for rtype, named in entry.items():
                    for name, body in named.items() if isinstance(named, dict) else ():
                        if isinstance(body, dict):
                            yield path, block, rtype, name, body
        for entry in doc.get("provider", []):
            for name, body in entry.items():
                if isinstance(body, dict):
                    yield path, "provider", name, "", body
    if not any_file:
        raise CheckSkipped("no Terraform files")


def terraform(root: Path) -> Iterator[Finding]:
    for item in _resources(root):
        if isinstance(item, Finding):
            yield item
            continue
        path, block, rtype, name, b = item

        def hit(rule, title, sev, cwe, desc, fix, evidence="", at=b, path=path, rtype=rtype, name=name, top=b):
            res = f"{rtype}.{name}".rstrip(".")
            line = at.get("__start_line__") or top.get("__start_line__", 1)
            return _find(f"tf.{rule}", f"{title}: {res}", sev, cwe, f"{path}:{line}", desc, fix, evidence,
                         key=f"{path}|{res}|{evidence}")

        rules = []
        if rtype == "aws_security_group":
            rules = [(r, r.get("from_port"), r.get("to_port"), r.get("protocol"),
                      _list(r.get("cidr_blocks")) + _list(r.get("ipv6_cidr_blocks")))
                     for r in _list(b.get("ingress")) if isinstance(r, dict)]
        elif rtype == "aws_security_group_rule" and b.get("type") == "ingress":
            rules = [(b, b.get("from_port"), b.get("to_port"), b.get("protocol"),
                      _list(b.get("cidr_blocks")) + _list(b.get("ipv6_cidr_blocks")))]
        elif rtype == "aws_vpc_security_group_ingress_rule":
            rules = [(b, b.get("from_port"), b.get("to_port"), b.get("ip_protocol"), [b.get("cidr_ipv4"), b.get("cidr_ipv6")])]
        for at, lo, hi, proto, cidrs in rules:
            if r := open_ingress(lo, hi, proto, cidrs):
                title, cwe, desc, fix = OPEN_TEXT
                yield hit("ingress", title, r[0], cwe, desc + r[1] + ".", fix, r[1], at)

        if rtype in ("aws_s3_bucket", "aws_s3_bucket_acl") and str(b.get("acl", "")).startswith("public-"):
            yield hit("s3-acl", "Public storage bucket", "high", "CWE-732", "The bucket's ACL lets anyone read it.",
                      "Set the ACL to private and add aws_s3_bucket_public_access_block.", f"acl = {b['acl']}")
        if rtype == "aws_s3_bucket_public_access_block":
            off = [k for k in ("block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets")
                   if b.get(k) in (None, False, "false")]
            if off:
                yield hit("s3-block", "Public access block incomplete", "medium", "CWE-732",
                          "Not enabled: " + ", ".join(off) + ".", "Set all four options to true.")
        if rtype in ("aws_db_instance", "aws_rds_cluster_instance") and b.get("publicly_accessible") in (True, "true"):
            yield hit("rds-public", "Database reachable from the internet", "high", "CWE-668",
                      "publicly_accessible is true.", "Set publicly_accessible to false.")
        for kind, attr in (("aws_db_instance", "storage_encrypted"), ("aws_ebs_volume", "encrypted"),
                           ("aws_rds_cluster", "storage_encrypted"), ("aws_efs_file_system", "encrypted")):
            if rtype == kind and block == "resource" and b.get(attr) in (None, False, "false"):
                yield hit("encryption", "Storage not encrypted", "medium", "CWE-311", f"{attr} is not enabled.",
                          f"Set {attr} = true.")
        if rtype == "aws_iam_policy_document":
            for s in _list(b.get("statement")):
                if s.get("effect", "Allow") == "Allow" and "*" in _list(s.get("actions")) and "*" in _list(s.get("resources")):
                    yield hit("iam-admin", *IAM_TEXT, at=s)
        if re.fullmatch(r"aws_iam_(?:role_|user_|group_)?policy", rtype) and _admin_text(str(b.get("policy", ""))):
            yield hit("iam-admin", *IAM_TEXT)
        if "policy_attachment" in rtype and str(b.get("policy_arn", "")).endswith(":policy/AdministratorAccess"):
            yield hit("iam-attach", "AdministratorAccess attached", "high", "CWE-250",
                      "The identity has full control of the account.", "Attach a policy with only the needed actions.")
        for k, v in b.items():
            if isinstance(v, str) and "${" not in v and (
                    (SECRET_NAME.search(k) and len(v) >= 6 and rtype.startswith("aws")
                     and not k.endswith(("_arn", "_id", "_name", "_length", "_type"))) or k in ("access_key", "secret_key")):
                yield hit("secret", "Credential in Terraform", "high", "CWE-798", f"{k} contains a literal value.",
                          "Read it from a secret manager and rotate the exposed one.", f"{k} = [redacted]")


IAM_TEXT = ("IAM policy grants everything", "high", "CWE-250", "The policy allows every action on every resource.",
            "List only the actions and resources that are needed.")


def _admin_text(policy: str) -> bool:
    star = r"\"?\s*[=:]\s*\[?\s*\\?\"\*\\?\""
    return any(re.search(r"Action" + star, s) and re.search(r"Resource" + star, s) and not re.search(r"\"Deny\\?\"", s)
               for s in re.split(r"\}\s*,\s*\{", policy))


# --- Docker ---------------------------------------------------------------------------------------------------

def _yaml_docs(text: str) -> Iterator[tuple[int, object]]:
    loader = yaml.SafeLoader(text)
    try:
        while loader.check_node():
            node = loader.get_node()
            yield node.start_mark.line + 1, loader.construct_document(node)
    finally:
        loader.dispose()


def unpinned(image: str) -> bool:
    last = image.rsplit("/", 1)[-1]
    return "@" not in image and "$" not in image and (":" not in last or last.endswith(":latest"))


def docker(root: Path) -> Iterator[Finding]:
    seen = False
    for path, text in tools.files(root):
        name = Path(path).name.lower()
        if re.fullmatch(r"(?:.*\.)?(?:dockerfile|containerfile)(?:\..*)?", name):
            seen = True
            yield from dockerfile(path, text)
        elif re.fullmatch(r"(?:docker-)?compose.*\.ya?ml", name):
            seen = True
            try:
                for line, doc in _yaml_docs(text):
                    yield from compose(path, line, doc)
            except (yaml.YAMLError, AttributeError, TypeError) as e:
                yield _unread(path, e)
    if not seen:
        raise CheckSkipped("no Docker files")


def dockerfile(path: str, text: str) -> Iterator[Finding]:
    lines, steps, i = text.splitlines(), [], 0
    while i < len(lines):
        start, s = i, lines[i].strip()
        while s.endswith("\\") and i + 1 < len(lines):
            i += 1
            s = s[:-1] + " " + lines[i].strip()
        i += 1
        if s and not s.startswith("#"):
            op, _, arg = s.partition(" ")
            steps.append((start + 1, op.upper(), arg.strip()))
    stages, user, last_from = set(), None, 1

    def hit(rule, title, sev, cwe, n, desc, fix, ev=""):
        return _find(f"docker.{rule}", title, sev, cwe, f"{path}:{n}", desc, fix, ev, key=f"{path}|{ev or title}")

    for n, op, arg in steps:
        if op == "FROM":
            words = [w for w in arg.split() if not w.startswith("--")]
            image, user, last_from = words[0] if words else "", None, n
            if image and image not in stages and image != "scratch" and unpinned(image):
                yield hit("latest", "Base image not pinned", "low", "CWE-1357", n, "The image can change without notice.",
                          "Use a specific tag or digest.", image)
            if len(words) == 3:
                stages.add(words[2])
        elif op == "USER":
            user = arg
        elif op == "ADD" and re.search(r"https?://", arg) and "--checksum" not in arg:
            yield hit("add-url", "Remote file added without a checksum", "medium", "CWE-494", n,
                      "The download is not verified.", "Use ADD --checksum, or download and verify it.", redact(arg)[:150])
        elif op == "RUN" and re.search(r"(?:curl|wget)[^|;&]*\|\s*(?:sudo\s+)?(?:ba|z)?sh\b", arg):
            yield hit("pipe-shell", "Download piped into a shell", "medium", "CWE-494", n,
                      "Whatever the server returns is executed.", "Download, verify a checksum, then run.", redact(arg)[:150])
        elif op in ("ENV", "ARG"):
            for k, v in re.findall(r"([A-Za-z_]\w*)[= ]\"?([^\s\"]+)", arg):
                if SECRET_NAME.search(k) and "$" not in v and len(v) >= 6 and not k.upper().endswith("_FILE"):
                    yield hit("secret", f"Credential in image: {k}", "high", "CWE-798", n,
                              "Anyone with the image can read this value.", "Pass it at run time or use build secrets.",
                              f"{op} {k}=[redacted]")
    if user is None or user.split(":")[0] in ("root", "0"):
        yield hit("root", "Container runs as root", "medium", "CWE-250", last_from,
                  "A break-out from the application starts with root rights.", "Create a user and add a USER instruction.")


def compose(path: str, line: int, doc) -> Iterator[Finding]:
    for name, s in ((doc or {}).get("services") or {}).items():
        def hit(rule, title, sev, desc, fix, ev="", cwe="CWE-250", name=name):
            return _find(f"compose.{rule}", f"{title}: {name}", sev, cwe, f"{path}:{line}", desc, fix, ev,
                         key=f"{path}|{name}|{ev}")
        if s.get("privileged"):
            yield hit("privileged", "Privileged container", "high", "It has nearly full control of the host.",
                      "Remove privileged and add only the capabilities needed.")
        if s.get("network_mode") == "host":
            yield hit("host-network", "Container uses the host network", "medium", "Network isolation is off.",
                      "Publish the needed ports instead.")
        if any("docker.sock" in str(v) for v in _list(s.get("volumes"))):
            yield hit("socket", "Docker socket mounted", "high", "Access to the socket equals root on the host.",
                      "Remove the mount.")
        env = s.get("environment") or {}
        pairs = env.items() if isinstance(env, dict) else [str(e).partition("=")[::2] for e in env]
        for k, v in pairs:
            if SECRET_NAME.search(str(k)) and v and "$" not in str(v) and not str(k).upper().endswith("_FILE"):
                yield hit("secret", "Credential in compose file", "high", f"{k} has a literal value.",
                          "Use an untracked .env file or Docker secrets.", f"{k}=[redacted]", "CWE-798")


# --- Kubernetes -----------------------------------------------------------------------------------------------

def _pod_spec(d: dict) -> dict | None:
    spec = d.get("spec") or {}
    if d["kind"] == "Pod":
        return spec
    if d["kind"] == "CronJob":
        spec = (spec.get("jobTemplate") or {}).get("spec") or {}
    if d["kind"] in ("Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job", "CronJob"):
        return (spec.get("template") or {}).get("spec") or {}
    return None


def kubernetes(root: Path) -> Iterator[Finding]:
    seen = False
    for path, text in tools.files(root):
        if not path.endswith((".yml", ".yaml")) or not re.search(r"(?m)^apiVersion:", text) or "{{" in text:
            continue  # {{: a Helm template, not YAML yet
        seen = True
        try:
            for line, doc in _yaml_docs(text):
                for d in _list(doc.get("items")) if isinstance(doc, dict) and doc.get("kind") == "List" else [doc]:
                    if isinstance(d, dict) and d.get("kind"):
                        yield from manifest(path, line, d)
        except (yaml.YAMLError, AttributeError, TypeError) as e:
            yield _unread(path, e)
    if not seen:
        raise CheckSkipped("no Kubernetes manifests")


def manifest(path: str, line: int, d: dict) -> Iterator[Finding]:
    res = f"{d['kind']}/{(d.get('metadata') or {}).get('name', '?')}"

    def hit(rule, title, sev, desc, fix, part="", cwe="CWE-250", ev=""):
        return _find(f"k8s.{rule}", f"{title}: {res}{part and ' ' + part}", sev, cwe, f"{path}:{line}", desc, fix, ev,
                     key=f"{path}|{res}|{part}|{ev}")

    if d["kind"] in ("ClusterRole", "Role"):
        for r in _list(d.get("rules")):
            if "*" in _list(r.get("verbs")) and "*" in _list(r.get("resources")):
                yield hit("rbac", "Role grants everything", "high", "All verbs on all resources are allowed.",
                          "List only the needed verbs and resources.")
    if d["kind"] == "ClusterRoleBinding" and (d.get("roleRef") or {}).get("name") == "cluster-admin":
        yield hit("cluster-admin", "cluster-admin granted", "high", "The subject controls the whole cluster.",
                  "Bind a narrower role.")
    spec = _pod_spec(d)
    if spec is None:
        return
    pod_sc = spec.get("securityContext") or {}
    for k in ("hostNetwork", "hostPID", "hostIPC"):
        if spec.get(k):
            yield hit("host-ns", f"{k} enabled", "high", "The pod shares a namespace with the node.", f"Remove {k}.", ev=k)
    for v in _list(spec.get("volumes")):
        if v.get("hostPath"):
            yield hit("hostpath", "Host directory mounted", "medium", "The pod can access files on the node.",
                      "Use a persistent volume.", ev=str(v["hostPath"].get("path")))
    for c in _list(spec.get("containers")) + _list(spec.get("initContainers")):
        sc, part = c.get("securityContext") or {}, f"[{c.get('name', '?')}]"
        if sc.get("privileged"):
            yield hit("privileged", "Privileged container", "critical", "It has nearly full control of the node.",
                      "Set privileged: false.", part)
        if sc.get("allowPrivilegeEscalation") is not False:
            yield hit("escalation", "Privilege escalation allowed", "medium", "Processes can gain more rights.",
                      "Set allowPrivilegeEscalation: false.", part)
        if not sc.get("runAsNonRoot", pod_sc.get("runAsNonRoot")):
            yield hit("root", "Container may run as root", "medium", "runAsNonRoot is not set.", "Set runAsNonRoot: true.", part)
        if added := {"ALL", "SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE"} & set(_list((sc.get("capabilities") or {}).get("add"))):
            yield hit("caps", "Dangerous capability added", "high", ", ".join(sorted(added)), "Drop ALL and add only what is needed.", part)
        if unpinned(str(c.get("image", ""))):
            yield hit("latest", "Image not pinned", "low", "The image can change without notice.", "Use a tag or digest.",
                      part, "CWE-1357", str(c.get("image", "")))
        if not (c.get("resources") or {}).get("limits"):
            yield hit("limits", "No resource limits", "low", "One container can starve the node.",
                      "Set CPU and memory limits.", part, "CWE-770")
        for e in _list(c.get("env")):
            value = str(e.get("value") or "")
            if value and (SECRET_NAME.search(str(e.get("name"))) and "$(" not in value or secrets_in(value)):
                yield hit("secret", "Credential in manifest", "high", f"{e['name']} has a literal value.",
                          "Use a Secret with valueFrom.", part, "CWE-798", f"{e['name']}=[redacted]")


# --- Checkov --------------------------------------------------------------------------------------------------

def checkov(root: Path) -> list[Finding]:
    data = tools.run_json("checkov", "-d", str(root), "-o", "json", "--quiet", "--compact", "--skip-download",
                          "--framework", "terraform", "dockerfile", "kubernetes", "github_actions")
    return parse_checkov(data)


def parse_checkov(data) -> list[Finding]:
    out = []
    for block in _list(data):
        for c in (block.get("results") or {}).get("failed_checks", []):
            path = c["file_path"].replace("\\", "/").lstrip("/")
            sev = str(c.get("severity") or "MEDIUM").lower()  # the open-source edition gives no severity
            out.append(Finding(
                rule_id=f"checkov.{c['check_id']}", title=f"{c['check_name']}: {c['resource']}"[:300],
                severity=sev if sev in ("critical", "high", "medium", "low") else "medium", description=c["check_name"],
                location=f"{path}:{c['file_line_range'][0]}", remediation="Change the configuration so that this check passes.",
                references=[c["guideline"]] if c.get("guideline") else [],
                dedup_key=f"checkov|{c['check_id']}|{path}|{c['resource']}"))
    return out


# --- AWS account ----------------------------------------------------------------------------------------------

def aws_checks(account: str) -> dict:
    import boto3
    from botocore.config import Config
    from botocore.exceptions import BotoCoreError, ClientError

    cfg = Config(connect_timeout=10, read_timeout=30, retries={"max_attempts": 3})
    session = boto3.Session()  # standard credential chain; credentials are never stored by unisec
    first = session.region_name or "us-east-1"
    regions = [r.strip() for r in (config.ENV("UNISEC_AWS_REGIONS") or first).split(",")]
    client = lambda name, region=None: session.client(name, region_name=region or first, config=cfg)
    try:
        actual = client("sts").get_caller_identity()["Account"]
    except (BotoCoreError, ClientError) as e:
        raise RuntimeError(f"No usable AWS credentials: {type(e).__name__}") from e
    if actual != account:
        raise RuntimeError("The AWS credentials belong to a different account than the authorised one")

    @lru_cache(maxsize=1)
    def iam():
        return client("iam")

    def pages(c, op, key, **kw):
        for page in c.get_paginator(op).paginate(**kw):
            yield from page[key]

    def missing(call, *codes):
        """Result of call, or None when AWS answers with one of the 'not configured' codes."""
        try:
            return call()
        except ClientError as e:
            if e.response["Error"]["Code"] in codes:
                return None
            raise

    def s3():
        c = client("s3")
        for name in (b["Name"] for b in c.list_buckets()["Buckets"]):
            arn = f"arn:aws:s3:::{name}"
            block = missing(lambda n=name: c.get_public_access_block(Bucket=n), "NoSuchPublicAccessBlockConfiguration")
            conf = (block or {}).get("PublicAccessBlockConfiguration", {})
            if not (conf and all(conf.values())):
                yield _find("aws.s3-block", f"Public access block incomplete: {name}", "medium", "CWE-732", arn,
                            "The bucket could be made public by an ACL or policy.", "Turn on all four options.")
            policy = missing(lambda n=name: c.get_bucket_policy_status(Bucket=n), "NoSuchBucketPolicy")
            grants = c.get_bucket_acl(Bucket=name)["Grants"]
            by_policy = policy and policy["PolicyStatus"]["IsPublic"] and not conf.get("RestrictPublicBuckets")
            by_acl = any(g["Grantee"].get("URI", "").endswith(("/AllUsers", "/AuthenticatedUsers")) for g in grants) \
                and not conf.get("IgnorePublicAcls")
            if by_policy or by_acl:
                yield _find("aws.s3-public", f"Public storage bucket: {name}", "critical", "CWE-732", arn,
                            "Anyone can access the bucket through its " + ("policy." if by_policy else "ACL."),
                            "Remove the public grant and turn on the public access block.")

    def identities():
        root_arn = f"arn:aws:iam::{account}:root"
        summary = iam().get_account_summary()["SummaryMap"]
        if not summary.get("AccountMFAEnabled"):
            yield _find("aws.root-mfa", "Root user has no MFA", "critical", "CWE-308", root_arn,
                        "The root password alone gives full control.", "Enable MFA for the root user.")
        if summary.get("AccountAccessKeysPresent"):
            yield _find("aws.root-key", "Root user has access keys", "critical", "CWE-250", root_arn,
                        "Root keys cannot be restricted.", "Delete them and use roles.")
        policy = missing(lambda: iam().get_account_password_policy(), "NoSuchEntity")
        if not policy or policy["PasswordPolicy"].get("MinimumPasswordLength", 0) < 14:
            yield _find("aws.password-policy", "Weak password policy", "medium", "CWE-521", root_arn,
                        "No policy, or a minimum length below 14.", "Require at least 14 characters.")
        for u in pages(iam(), "list_users", "Users"):
            n, arn = u["UserName"], u["Arn"]
            if missing(lambda n=n: iam().get_login_profile(UserName=n), "NoSuchEntity") \
                    and not iam().list_mfa_devices(UserName=n)["MFADevices"]:
                yield _find("aws.user-mfa", f"Console user without MFA: {n}", "high", "CWE-308", arn,
                            "A stolen password is enough to sign in.", "Require MFA.")
            for k in pages(iam(), "list_access_keys", "AccessKeyMetadata", UserName=n):
                age = (datetime.now(UTC) - k["CreateDate"]).days
                if k["Status"] == "Active" and age > 90:
                    yield _find("aws.old-key", f"Access key older than 90 days: {n}", "medium", "CWE-324", arn,
                                f"The key is {age} days old.", "Rotate it, or use roles.", f"key …{k['AccessKeyId'][-4:]}",
                                key=k["AccessKeyId"])
            if any(p["PolicyName"] == "AdministratorAccess" for p in
                   pages(iam(), "list_attached_user_policies", "AttachedPolicies", UserName=n)):
                yield _find("aws.user-admin", f"Administrator rights on a user: {n}", "high", "CWE-250", arn,
                            "Long-lived credentials with full control.", "Use a role with narrower rights.")
        for p in pages(iam(), "list_policies", "Policies", Scope="Local", OnlyAttached=True):
            doc = iam().get_policy_version(PolicyArn=p["Arn"], VersionId=p["DefaultVersionId"])["PolicyVersion"]["Document"]
            for s in _list((json.loads(doc) if isinstance(doc, str) else doc)["Statement"]):
                if s["Effect"] == "Allow" and "*" in _list(s.get("Action")) and "*" in _list(s.get("Resource")):
                    title, sev, cwe, desc, fix = IAM_TEXT
                    yield _find("aws.iam-admin", f"{title}: {p['PolicyName']}", sev, cwe, p["Arn"], desc, fix)
                    break

    def network():
        title, cwe, desc, fix = OPEN_TEXT
        for region in regions:
            for g in pages(client("ec2", region), "describe_security_groups", "SecurityGroups"):
                for r in g["IpPermissions"]:
                    cidrs = [x["CidrIp"] for x in r.get("IpRanges", [])] + [x["CidrIpv6"] for x in r.get("Ipv6Ranges", [])]
                    if o := open_ingress(r.get("FromPort"), r.get("ToPort"), r["IpProtocol"], cidrs):
                        yield _find("aws.ingress", f"{title}: {g['GroupName']}", o[0], cwe,
                                    f"arn:aws:ec2:{region}:{account}:security-group/{g['GroupId']}", desc + o[1] + ".", fix,
                                    o[1], key=f"{g['GroupId']}|{o[1]}")

    def databases():
        for region in regions:
            for d in pages(client("rds", region), "describe_db_instances", "DBInstances"):
                arn, n = d["DBInstanceArn"], d["DBInstanceIdentifier"]
                if d.get("PubliclyAccessible"):
                    yield _find("aws.rds-public", f"Database reachable from the internet: {n}", "high", "CWE-668", arn,
                                "PubliclyAccessible is on.", "Turn it off and use private subnets.")
                if not d.get("StorageEncrypted"):
                    yield _find("aws.rds-encryption", f"Database not encrypted: {n}", "medium", "CWE-311", arn,
                                "StorageEncrypted is off.", "Restore a snapshot copy with encryption on.")

    def logging():
        if not client("cloudtrail").describe_trails()["trailList"]:
            yield _find("aws.cloudtrail", "CloudTrail is off", "high", "CWE-778", f"arn:aws:cloudtrail:{first}:{account}:trail",
                        "Account activity is not recorded.", "Create a multi-region trail.")

    return {"aws-s3": s3, "aws-iam": identities, "aws-network": network, "aws-rds": databases, "aws-cloudtrail": logging}
