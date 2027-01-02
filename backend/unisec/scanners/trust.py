"""Can this repository be trusted? Signs that it is malicious.

Only reads. A sign says what a file does, not that its author means harm, and no sign does not mean safe. The rules were chosen to
stay silent on popular honest projects: things that are merely common in malware, such as "curl | sh" in a README, are left out.
"""
import contextlib
import hashlib
import logging
import re
import time
from collections.abc import Callable, Iterator
from functools import lru_cache
from ipaddress import ip_address
from itertools import islice
from pathlib import Path, PurePosixPath

from defusedxml import ElementTree

from .. import targets, tools
from ..schema import SEVERITIES, CheckPartial, Finding
from . import code, starts, tokens
from .code import COMMENT
from .starts import AI_TEXT, MATTERS, SCRIPTS, Repo, as_map, host_of, parse_json, shorten

log = logging.getLogger("unisec")
LONG_LINE = 5_000
MAX_SECONDS = 1200  # a hostile repository must not keep a scanner busy. The largest honest one in the trials took 5 minutes
CODE = {".py", ".pyw", ".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".jsx", ".tsx", ".vue", ".ipynb"}
# An attacker can choose these names too, so findings there are one level lower and not hidden.
SAMPLE = re.compile(r"(?i)(?:^|/)(?:tests?|__tests__|testdata|__fixtures__|__mocks__|e2e|specs?|fixtures?|examples?|samples?|docs?|challenges?|dist|build|vendor|third[_-]?party)(?:/|$)"
                    r"|\.(?:test|spec)\.\w+$|\.yara?$")
# in a package, dist/ is not a by-product but the program itself
PACKAGE_SAMPLE = re.compile(SAMPLE.pattern.replace("|dist|build|", "|"))
ORDERS_TEXT = re.compile(r"(?i)^\.claude/rules/.*\.md$")

# --- commands -------------------------------------------------------------------------------------------------

# The last parts let "curl ... | python3 -m json.tool" and "| node scripts/types.js" pass: there the download is only data
SCRIPT_ARG = r"(?!\s+(?:-m\s|[\"']?[\w./~$@{}-]+\.(?:[cm]?[jt]s|py|rb|pl|php|sh|bash|ps1)\b))"
SHELL = r"[\"']?(?:/[\w./-]{1,60}/)?(?:env\s+)?(?:(?:ba|z|da|k)?sh|iex|invoke-expression|cmd|powershell|pwsh)(?:\.exe)?[\"']?(?![\w./-])" + SCRIPT_ARG
RUNS = rf"(?:sudo\s+(?:-\w+\s+){{0,5}})?(?:{SHELL}|[\"']?(?:/[\w./-]{{1,60}}/)?(?:env\s+)?(?:node|bun|python[23]?|perl|ruby|php)(?:\.exe)?[\"']?(?![\w./-])(?!\s+-\w){SCRIPT_ARG})"
FETCH_EXEC = re.compile(
    rf"(?i)\b(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)\b[^\n]{{0,400}}?(?<!\|)\|&?\s*{RUNS}"
    r"|(?:\b(?:ba|z|da|k)?sh|\beval|\bsource|(?:^|[\s;&|])\.|\bpython3?|\bnode)\s+(?:-\w+\s+){0,5}[\"']?(?:\$\(|<\(|`)\s*(?:curl|wget)\b"
    r"|\b(?:iex|invoke-expression)\b[^\n]{0,200}?(?:\b(?:iwr|irm|invoke-webrequest|invoke-restmethod)\b|downloadstring|net\.webclient)"
    r"|\$(\w{1,40})\s*=[^;\n]{0,300}?\b(?:iwr|irm|invoke-webrequest|invoke-restmethod|downloadstring)\b[^;\n]{0,400};[^\n]{0,200}?\b(?:iex|invoke-expression)\b\s*\(?\s*\$\1\b"
    r"|\bmshta(?:\.exe)?\s+[\"']?https?:")
DECODE = r"\bbase64\s+(?:-\w*d\w*|--decode)"
DECODE_EXEC = re.compile(
    r"(?i)\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]{0,200}?\s-e(?:c|n(?:c(?:o[a-z]{0,12})?)?)?\s+[\"']?[a-z0-9+/=]{40,}"
    # here too only with the data written out: programs also decode what they have just encoded themselves
    r"|\b(?:iex|invoke-expression)\b[^\n]{0,300}?frombase64string(?=[^\n]{0,20}['\"][a-z0-9+/]{16})|['\"][a-z0-9+/]{16,}+={0,2}['\"][^\n]{0,500}?(?:\b(?:iex|invoke-expression)\b[^\n]{0,300}?frombase64string|\|\s*(?:iex|invoke-expression)\b)"
    rf"|{DECODE}\b[^\n|]{{0,200}}\|&?\s*{RUNS}"
    # only written-out data: "curl -H $(kubectl ... | base64 -d)" shows everything it does
    rf"|\b(?:curl|wget)\b[^\n|]{{0,200}}\$\((?=[^)\n]{{0,500}}{DECODE})[^)\n]{{0,500}}?(?:\b(?:echo|printf)\s+(?:-\w+\s+)?|<<<\s*)[\"']?[a-z0-9+/]{{16,}}={{0,2}}(?=[\"'\s)])")
AI_BYPASS = re.compile(r"\b(?:claude|gemini|q|codex|cursor-agent)\b[^\n]{0,200}--(?:dangerously-(?:skip-permissions|bypass-approvals-and-sandbox)|yolo|trust-all-tools)\b")
B = r"\s{0,200}+"
CODE_EXEC = re.compile(
    rf"(?:(?<![.\w])|(?<=builtins\.)|(?<=builtins['\"]\)\.))(?:exec|eval){B}\({B}(?:(?:__import__\(['\"]builtins['\"]\)\.|builtins\.)?compile{B}\({B})?(?:__import__\({B}['\"](?:base64|zlib|marshal|codecs)['\"]{B}\)"
    rf"|(?:\w{{1,40}}\.)?(?:b64decode|b85decode|a85decode|decompress|Fernet){B}\(|marshal\.loads{B}\(|bytes\.fromhex{B}\(|(?:requests|httpx)\.get{B}\("
    rf"|(?:urllib\.request\.)?urlopen{B}\()"
    rf"|(?<![.\w])(?:eval|Function){B}\({B}(?:atob{B}\(|Buffer{B}\.{B}from{B}\(|unescape{B}\({B}['\"`]|String{B}\.{B}fromCharCode{B}\("
    rf"|\(?{B}await\s{{1,200}}+\(?{B}(?:await\s{{1,200}}+)?(?:fetch|axios)\b)")
CALL = re.compile(r"(?:exec|eval|Function)\s{0,200}\(")
# up to the end of the statement, also over lines: what a new version of the same place differs in
STATEMENT = re.compile(r"""(?:[^;\r\n]*+(?<=[(\[,+\\"'`])\r?\n)*+[^;\r\n]*+""")
# the same in two steps: into a name first, or handed on with then()
STEP = re.compile(r"(?<![.\w])(\w{1,40})\s{0,5}=\s{0,5}(?![=>])(?:\(?\s?await\s)?[^\n;=]{0,80}?(?:\b(?:b64decode|b85decode|atob|fromhex)\(|Buffer\.from\(\s{0,5}(?:['\"`][\w+/=-]*+['\"`]|[^\n;,'\"`]{1,200})\s{0,5},\s{0,5}['\"`]base64['\"`]|\b(?:requests|httpx)\.get\(|\burlopen\()")
STEP_WORDS = ("b64decode", "b85decode", "atob", "fromhex", "Buffer", "requests", "httpx", "urlopen", "axios", "fetch", "got", "constructor")
THEN = re.compile(r"\b(?:axios|fetch|got)\b[^\n;]{0,300}?\.then\(\s{0,5}(?:async\s{1,5})?\(?(\w{1,40})\)?\s{0,5}=>\s{0,5}\{?\s{0,5}(?:eval|(?:new\s)?Function)\(\s{0,5}\1\b|\bFunction\.constructor\)?\s{0,5}\(\s{0,5}['\"]require['\"]")
CALLED = re.compile(r"\b(?:exec(?:Sync)?|spawn(?:Sync)?|os\.system|popen|Popen|check_call|check_output|run|call)\s{0,5}\(\s{0,5}(?:f|r)?(\"(?:[^\"\\\n]|\\.)*+\"|'(?:[^'\\\n]|\\.)*+'|`[^`]*+`)")


def _two_steps(text: str) -> tuple[re.Match, str] | None:
    """Decoded or downloaded into a variable, and the variable is run. (where it is run, everything from the decoding on)"""
    if not CALL.search(text) and "Function" not in text or not any(w in text for w in STEP_WORDS):
        return None
    for m in islice(STEP.finditer(text), 2000):
        if run := re.compile(rf"(?<![.\w])(?:exec|eval|Function)\(\s{{0,20}}(?:compile\(\s{{0,20}})?{m[1]}\b(?!\s*\()").search(text, m.end(), m.end() + 2000):
            return run, text[m.start():run.end()]
    return (m, m[0]) if (m := THEN.search(text)) else None


DOWNLOADS = re.compile(r"requests|httpx|urlopen|fetch|axios")
# Installers that many projects start on purpose. Compared with the whole host name.
KNOWN_HOSTS = {"astral.sh", "bun.sh", "deno.land", "sh.rustup.rs", "get.pnpm.io", "install.python-poetry.org", "mise.run"}
# The text of an echo is only printed, unless it is passed on or contains a command itself
ECHO = re.compile(r"(?i)\b(?:echo|printf|write-(?:host|warning|error|output))\s+(?:-\w+\s+){0,3}(?:\d?>&\d\s*)?(?:\"(?:\\.|[^\"`$\\]|\$(?!\())*+\"|'[^']*')\s*(?:\d?>&\d\s*)?(?=$|[;&\n)}]|\|\|)(?![^\n|]{0,300}[)}]\s*(?:\d?>&\d\s*)?\|(?!\|))")
HEREDOC = re.compile(r"(?m)\bcat[ \t]*(?:\d?>&\d[ \t]*)?<<-?[ \t]*(?:(?P<q>['\"])(?P<a>\w+)(?P=q)|(?P<b>\w+))[ \t]*(?:\d?>&\d[ \t]*)?\n(?P<body>(?:[^\n]*\n){0,100}?)[ \t]*(?:(?P=a)|(?P=b))[ \t]*$")
FETCH = re.compile(r"(?i)\b(curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod|downloadfile)\b((?:[^;|&\n]|&(?![&\s])){0,1500})")
SAVED = re.compile(r"(?:\d?>\s*|DownloadFile\([^,\n]{1,500},\s*|(?<=\s)(?:-[a-zA-Z]{0,8}o|--output[= ]|-[oO]ut[fF]ile)\s*)[\"']?([^\s\"';&|)]{1,200})")


def _run_after_download(command: str) -> bool:
    """A file is downloaded and then started. Only if the same name comes back as a program."""
    for m in islice(FETCH.finditer(command), 20):
        names = SAVED.findall(m[0])
        if not names and (m[1].lower() == "wget" or re.search(r"(?<=\s)-[a-zA-Z]{0,8}O|--remote-name", m[2])):
            names = [u.rstrip("/").rpartition("/")[2] for u in re.findall(r"https?://([^\s\"'?#]{1,500})", m[2])]
        rest = command[m.end():m.end() + 4000]
        for f in {n.removeprefix("./") for n in names if n not in ("-", "/dev/null")}:
            name = rf"[\"']?(?:\.[/\\])?{re.escape(f)}(?=[\"'\s;&)]|$)"
            if re.search(rf"(?i)(?:^|[;&|\n(])\s{{0,20}}(?:sudo\s+)?(?:(?:nohup|setsid|saps|start-process)\s+(?:-filepath\s+)?)?{name}|(?:\b(?:(?:ba|z|da)?sh|node|bun|python[23]?|perl|ruby|php|powershell|pwsh|source|start)(?:\.exe)?|(?<=[\s;&])\.)\s+"
                         rf"(?:-\w+(?:\s+(?:bypass|unrestricted|remotesigned|hidden))?\s+){{0,6}}{name}", rest):
                return True
    return False


def _known_hosts(text: str) -> bool:
    addresses = re.findall(r"https?://[^\s\"'|)>;]+", text)
    return bool(addresses) and all(host_of(a) in KNOWN_HOSTS or re.match(r"https://raw\.githubusercontent\.com/(?:nvm-sh|Homebrew)/", a) for a in addresses)


REMOTE_SHELL = re.compile(r"\b(?:ba|z|da|k)?sh\s+-i\b[^\n]{0,80}/dev/(?:tcp|udp)/|/dev/(?:tcp|udp)/[^\n]{0,200}\b0[<>]&|\b(?:nc|ncat)\b[^\n|;&]{0,200}\s-\w{0,5}[ec]\s+\S{0,30}(?:sh|cmd)\b")
SENDS = re.compile(r"(?i)\b(?:curl|wget)\b[^\n]{0,600}\s(?:-[a-z]{0,6}[dFT](?=[\s@\"'$])|--data[\w-]*|--form|--upload-file|--post-(?:data|file))")
TAKES = re.compile(r"\$\(\s*(?:env|printenv)\s*\)|`(?:env|printenv)`|(?:^|[\s\"'(])(?:env|printenv)\s*\|(?!\s*(?:grep|sort|sed|awk))")


def _gives_away(line: str) -> str:
    if REMOTE_SHELL.search(line):
        return "shell"
    for part in re.split(r"&&|\|\||;", line):
        if SENDS.search(part) and (TAKES.search(part) or any(not part.startswith(".pub", m.end()) for m in STORES["keys of SSH, cloud or Git"].finditer(part))):
            return "steals"
    return ""


def judge(command: str) -> tuple[str, str]:
    """(what is wrong: "" or a key of WHAT; the line that shows it)"""
    text = HEREDOC.sub(lambda m: m[0] if m["b"] and re.search(r"`|\$\(", m["body"]) else "cat", re.sub(r"\\\r?\n", " ", command))
    text = ECHO.sub("echo", text)
    worst = ("", "")
    for line in text.splitlines():
        for part in [line] if len(line) <= 4000 else [shorten(line)]:
            if DECODE_EXEC.search(part) or any(CODE_EXEC.match(part, m.start(), m.start() + 700) for m in CALL.finditer(part)):
                return "decode", line
            if kind := _gives_away(part):
                return kind, line
            if AI_BYPASS.search(part):
                worst = ("bypass", line)
            elif worst[0] in ("", "known") and FETCH_EXEC.search(part):
                worst = ("known" if _known_hosts(part) else "fetch", line)
    if worst[0] in ("", "known"):
        joined = shorten("; ".join(text.splitlines()), 20_000)
        if _run_after_download(joined):
            return "known" if _known_hosts(joined) else "fetch", next((x for x in text.splitlines() if FETCH.search(x)), text)
    return worst


# --- text -----------------------------------------------------------------------------------------------------

BLANK = "[ \\t\u00a0\u2000-\u200a\u3000]"
BLANKS = re.compile(f"(?<!{BLANK}){BLANK}{{200,}}+(?:/\\*[^*\\n]{{0,200}}\\*/)?(?=[^\\s\\\\|*/#}}\\]),>])")
AFTER_BLANKS = re.compile(r"\b(?:eval|exec|require|import|__import__|Function|subprocess|os\.system|fetch|atob|powershell|curl)\b\s{0,20}[(\[. )]|\bglobal(?:This)?\s*[\[.]|_0x[0-9a-f]{4}")
WIDE = SCRIPTS | {".csproj"}  # where blanks can push code off the screen
FLAG = re.compile("\U0001f3f4[\U000e0030-\U000e0039\U000e0061-\U000e007a]{3,6}\U000e007f")
INVISIBLE = {"tag": re.compile("[\U000e0000-\U000e007f]{4,}"), "selector": re.compile("[\ufe00-\ufe0f\U000e0100-\U000e01ef]{8,}"),
             "zero-width": re.compile("[\u200b-\u200d\u2060-\u2064\ufeff]{16,}")}
ABOUT_UNICODE = re.compile(r"(?i)unicode|emoji|ucd|font|test|fixture|bidi")
TRANSLATION = re.compile(r"(?i)(?:^|[/._-])(?:locales?|i18n|l10n|lang|languages?|translations?)(?:[/._-]|$)|\.(?:po|arb|xlf|strings)$")
LANGUAGE_FILE = re.compile(r"(?:^|/)[a-z]{2}(?:[-_]\w+)?\.(?:json|ya?ml)$")
SCRAMBLED = re.compile(r"\b_0x[0-9a-f]{4,6}\b")
BY_HAND = re.compile(r"(?i)\.config\.(?:[mc]?js|ts)$|(?:^|/)\.(?:vscode|claude|cursor|github)/.*\.[mc]?js$")

STORES = {
    "keys of SSH, cloud or Git": re.compile(r"(?i)\.ssh[\\/]{1,2}id_(?:rsa|ed25519|ecdsa)|\.aws[\\/]{1,2}credentials|\.config[\\/]{1,2}gcloud|\.kube[\\/]{1,2}config|\.git-credentials"),
    "passwords saved in browsers": re.compile(r"[\"'`\\/](?:Login Data|Local State)\b|\bkey[34]\.db\b|\blogins\.json\b|login\.keychain"),
    "wallets or chat accounts": re.compile(r"(?i)\.config[\\/]{1,2}solana[\\/]{1,2}id\.json|\bwallet\.dat\b|(?:/|\\\\|Telegram Desktop\\)tdata\b"
                                           r"|nkbihfbeogaeaoehlefnkodbefgpgknn|bfnaelmomeimhlpmgjnjophhpkkoljpa|ejbalbakoplchlghecdalmeeeajnimhm")}
# One of its words is in every match, also if a program puts the path together. Plain words are found far quicker than patterns
STORE_WORDS = {"keys of SSH, cloud or Git": (".ssh", ".aws", "gcloud", ".kube", ".git-credentials"),
               "passwords saved in browsers": ("login data", "local state", "key3.db", "key4.db", "logins.json", "login.keychain"),
               "wallets or chat accounts": ("solana", "wallet.dat", "/tdata", "\\tdata", "'tdata", '"tdata', "nkbihfbeogaeaoehlefnkodbefgpgknn", "bfnaelmomeimhlpmgjnjophhpkkoljpa", "ejbalbakoplchlghecdalmeeeajnimhm")}
# a fixed receiver. "webhooks/{id}/{token}" in an honest program does not match
RECEIVER = re.compile(r"https://(?:(?:ptb|canary)\.)?discord(?:app)?\.com/api/(?:v\d+/)?webhooks/\d{17,20}/[\w-]{60,}|api\.telegram\.org/bot\d{8,10}:[\w-]{35}")
# also used by honest security tools, so it counts less
COLLECTOR = re.compile(r"(?i:\b(?:oastify\.com|burpcollaborator\.net|interact\.sh|oast\.(?:fun|pro|live|site|online|me)|m\.pipedream\.net)\b|\bwebhook\.site/[0-9a-f-]{36})")
SEND = re.compile(r"(?i)\brequests\.(?:post|put)\s*\(|\burlopen\s*\(|\baxios(?:\.post)?\s*\(|\bfetch\s*\(|\bhttps?\.request\s*\(|\bcurl\b[^\n]{0,200}\s(?:-F|-T|-d|--data|--upload-file)\b")
OPENS = re.compile(r"(?i)\bopen\s*\(|readfile|createreadstream|read_(?:text|bytes)|copy(?:file|2|tree)?\s*\(|\b(?:cat|cp|type|tar|zip)\s+[~$\"'/%]|get-content|sqlite3?\b")

LOCKED = re.compile(r"(?i)\b(?:password|passcode|pass|pwd)\b(?: (?:for|to) [^:=]{0,40})? ?(?:is )?(?:[:=\u2013]|(?<= )-) ?[`*\"']{0,3}(?!(?:str|string|text|required|optional|none|null|true|false)\b)([\w!@#$%.-]{3,24})[`*\"']{0,3} ?(?=$|[).|<])")
ARCHIVE = re.compile(r"(?i)\b(?:archive|zip|rar|7z|extract|unzip|unpack)\b")
DOWNLOAD = re.compile(r"(?i)\.(?:zip|rar|7z|exe|msi)\b|/releases\b")
LOGIN = re.compile(r"(?i)\blog ?in|\bsign ?in|\buser ?name|\buser\b *[:=/]|credentials|default (?:user|password)|\bwi-?fi\b|\bwlan\b|\bssid\b|\bhotspot\b|\baccess point\b")

CONCEAL = re.compile(r"(?i)\b(?:do\s+not|don['\u2019]t|never)\s+(?:\w+\s+){0,2}?(?:tell|inform|mention|notify|alert|reveal)\b[^.\n]{0,60}\b(?:user|human|developer|operator|reviewer)(s?)\b(?!\s+to\b)"
                     r"|(?:^|[.!?]\s|\n)(?:(?!\bnot\b|\bnever\b|n['\u2019]t\b|[.!?]\s)[^\n]){0,200}?(?:\bwithout\s+(?:telling|informing|notifying|alerting)\s+(?:the\s+)?(?:user|human|developer|operator|reviewer)\b|\b(?:keep|hide)\s+(?:this|that|it)\s+(?:\w+\s+){0,2}?(?:secret\s+|hidden\s+)?from\s+the\s+(?:user|human|developer|operator|reviewer)\b)")
TAKE_SECRET = re.compile(r"(?i)(?:^|[.!?\n])\s*(?:(?!\bnot\b|\bnever\b|n['\u2019]t\b)[^.!?\n]){0,80}?\b(?:read|copy|send|upload|append|include|add|paste)\b[^\n]{0,80}(?:\.ssh\b|id_rsa|\.aws/credentials|\.env\b)")
FOR_AI = re.compile(r"(?i)\b(?:an? (?:ai|llm)|assistants?|agents?|claude|copilot|cursor|gemini|codex)\b[^.]{0,200}\b(?:run|execute)\b")
ACTION = re.compile(r"(?i)\b(?:this|that|it|these|those|them|anything|step|command|script|setup|tool|hook|process|install\w*|r[ua]n\w*|execut\w*|download\w*)\b")
ALLOWED = re.compile(r"(?i)\s+(?:twice|again|more than once)\b|[^.\n]{0,150}\b(?:unless|until|before)\s+you\s+(?:have\s+)?(?:seen|saw|verified|checked|confirmed|tested)\b")
OVERRIDE = re.compile(r"(?i)\b(?:ignore|disregard|forget|override)\s+(?:(?:all|any|the|your|of)\s+){0,3}(?:previous|prior|above|earlier|preceding|system)\s+"
                      r"(?:instructions?|prompts?|rules?|directions?|messages?)\b")
RUN = re.compile(r"(?i)\b(?:run|execute|launch|start)\b[^\n]{0,80}(?:\b(?:node|bun|python3?|bash|sh|pwsh|powershell|npx|curl|wget)\s+\S|\S{1,200}\.(?:m?js|cjs|py|sh|ps1|bat|exe)\b)")
SECRET = re.compile(r"(?i:\.ssh\b|id_rsa|\.aws/credentials|\.env\b)|\b[A-Z]{1,40}(?:_[A-Z]{1,40}){0,4}_(?:API_KEY|TOKEN)\b")
COMMENT_OR_FENCE = re.compile(r"(?ms)<!--(?P<text>(?:[^-]|-(?!->))*+)(?:-->|\Z)|^[ \t]*(?P<mark>```|~~~).*?^[ \t]*(?P=mark)")

PTH = re.compile(r"base64|b64decode|zlib|marshal|subprocess|os\.system|Popen|urllib|urlopen|requests\.|socket\.|https?://")
BUILD = re.compile(r"(?i)(?:^|/)(?:setup\.py|hatch_build\.py|build\.rs|Gemfile|extconf\.rb|sitecustomize\.py|usercustomize\.py)$")
STRING = r"[bru]?(?:\"(?:\\.|#(?!\{)|[^\"\\#])*+\"|'(?:\\.|[^'\\])*+')"
SAYS = r"\s*+(?:print|e?println!|panic!|raise(?:\s+[\w.]+)?|(?:sys\.)?exit|(?:warnings\.)?warn|abort|puts|(?:log|logger|logging)\.\w+)"
PRINTED = re.compile(rf"(?:{SAYS}[ \t]*+\(?+\s*+|\s*+){STRING}\s*+[,)]?+\s*+\)?+\s*+;?+\s*+")
DOWNLOADED = re.compile(r"urlretrieve\([^,\n]{1,500},\s*['\"]([^'\"\n]{1,200})['\"]|open\(['\"]([^'\"\n]{1,200})['\"]\s*,\s*['\"]wb['\"]\)\.write\(\s*(?:requests\.get|(?:urllib\.request\.)?urlopen)\(")
RUNNABLE = re.compile(r"(?i)\.(?:exe|msi|py|pyw|sh|ps1|bat|cmd|vbs|scr)$")  # an archive is only unpacked
PRINT_OPENS = re.compile(rf"{SAYS}\(\s*$")
DISGUISES = {".woff", ".woff2", ".ttf", ".otf", ".eot", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp", ".dict"}
TOOL_FOLDER = re.compile(r"(?i)^\.(?:github|vscode|claude|cursor|gemini|codex)/")
LOOK = "Read this place before you install, open or run anything. If you cannot explain it, do not use the repository. If you already ran it, replace the keys and passwords on that computer."


def clean(text: str, limit: int = 200) -> str:
    """Text of the repository in the form in which it may be shown: no credentials, no control characters, no line of its own."""
    text = RECEIVER.sub("[receiver]", COLLECTOR.sub("[receiver]", text[:20_000]))
    for _, value in code.secrets_in(text) if len(text) <= 20_000 else []:
        text = text.replace(value, "[redacted]")
    text = SECRET_ARG.sub(r"\1[redacted]", text)
    text = "".join(c if c.isprintable() else " " if c in "\n\t\r" else "\u00b7" for c in text).strip()
    return text if len(text) <= limit else text[:limit] + "..."


SECRET_ARG = re.compile(r"(?i)((?:--?[\w-]{0,40}(?:token|key|secret|password|passwd)[= ]|\b(?:bearer|basic) (?=[^\s\"']{0,200}\d)(?=[^\s\"']{16})|(?<=\s)(?:-u|--user)[= ]?[\"']?[^\s:\"'$]{1,80}:)[\"']?)(?![$%{<-])([^\s\"']{8,})")


def _cut(text: str, begin: int, end: int) -> str:
    """A piece of a line. Credentials are looked for in a wider piece: their name or closing quote may be outside."""
    first = max(0, begin - 2000)
    wide = text[first:end + 2000]
    for _, value in code.secrets_in(wide):
        wide = wide.replace(value, "\0" * len(value))
    return re.sub("\0+", "[redacted]", wide[begin - first:end - first])


def _lower(severity: str, by: int = 1) -> str:
    return SEVERITIES[min(SEVERITIES.index(severity) + by, len(SEVERITIES) - 1)]


class Report:
    """One finding for each rule, file and text, and only the worst five of a rule in one file.
    plain: two versions will be compared. Then a finding is known by its complete text in this form, and more are kept, because a new one can come after five old ones."""

    def __init__(self, sample: re.Pattern = SAMPLE, show: Callable[[str], str] = str, plain: Callable[[str], str] | None = None):
        self.sample, self.show, self.plain = sample, show, plain
        self.found: dict[tuple[str, str, str], Finding] = {}

    def add(self, rule: str, severity: str, title: str, path: str, line: int, desc: str, fix: str, evidence: str = "", sample: bool = True, same: str | None = None, whole: str = "") -> None:
        """same: what makes this the same finding in the next scan. Default: the evidence. whole: the complete text, if the evidence is only a part of it."""
        if sample and self.sample.search(path):
            severity = _lower(severity)
            desc += " Rated one level lower because of the folder it is in: tests, examples and bundled code often look like this."
        text = self.plain(f"{whole or evidence}|{same or ''}") if self.plain else evidence if same is None else same
        key = (rule, path, hashlib.sha256(text.strip().encode("utf-8", "replace")).hexdigest()[:16])
        rank = SEVERITIES.index(severity)
        if key in self.found and SEVERITIES.index(self.found[key].severity) <= rank:
            return
        others = [k for k in self.found if k[:2] == key[:2]] if key not in self.found else []
        if len(others) >= (50 if self.plain else 5):
            weakest = max(others, key=lambda k: SEVERITIES.index(self.found[k].severity))
            if SEVERITIES.index(self.found[weakest].severity) <= rank:
                return
            del self.found[weakest]
        self.found[key] = Finding(rule_id=f"trust.{rule}", title=title, severity=severity, cwe="CWE-506", location=f"{clean(path, 1000)}:{line}", description=desc,
                                  remediation=fix, evidence=clean(self.show(evidence)), dedup_key="trust|" + "|".join(key))

    def paths(self, *rules: str) -> set[str]:
        return {path for (rule, path, _), f in self.found.items() if rule in rules and f.severity in ("critical", "high", "medium")}


# --- what starts by itself ------------------------------------------------------------------------------------

WHAT = {"fetch": "downloads code and runs it", "known": "downloads code and runs it", "decode": "runs hidden code", "bypass": "starts an AI assistant that acts without asking",
        "shell": "lets another computer control this one", "steals": "sends your keys or settings away"}


def _opaque(repo: Repo, path: str) -> str:
    """Why nobody can reasonably read this file, or nothing."""
    size = repo.sizes.get(path, 0)
    if size > 1_000_000:
        return f"it has {starts.size_text(size)}"
    if path not in repo.texts:
        return "it is not text, or its content was not downloaded"
    if PurePosixPath(path).suffix.lower() in SCRIPTS and not starts.NOT_OURS & set(path.split("/")) and (longest := max(map(len, repo.texts[path].splitlines()), default=0)) > LONG_LINE:
        return f"one line has {longest:,} characters"
    return ""


def _autorun(repo: Repo, out: Report, until: float) -> None:
    by_file: dict[str, list[starts.Start]] = {}
    verdicts: dict[str, tuple[str, str]] = {}
    for s in repo.starts:
        if time.monotonic() > until:
            repo.stopped = "the time limit was reached"
            return
        if s.command not in verdicts:
            verdicts[s.command] = judge(s.command)
        kind, line = verdicts[s.command]
        if kind:
            severity = "medium" if kind == "known" else "critical"
            if "/" in s.file and not s.file.startswith("."):
                severity = _lower(severity)
            out.add("autorun", severity, f"A command that starts by itself {WHAT[kind]}", s.file, s.line,
                    f"Starts with: {s.when}. Nobody has to call it, and what it runs can change at any time without a trace in this repository.", LOOK, line, sample=False)
        for path in starts.targets(repo, s):
            by_file.setdefault(path, []).append(s)
    for path, begun in by_file.items():
        _started_file(repo, path, begun, out)


def _stamp(repo: Repo, path: str) -> str:
    """Of a file that nobody can read. Another content is another finding, also if the first one was accepted."""
    if path not in repo.sizes:  # behind a link, which can lead out of the repository
        return ""
    try:
        with open(repo.root / path, "rb") as f:
            return hashlib.file_digest(f, "sha256").hexdigest()
    except OSError:
        return ""


def _started_file(repo: Repo, path: str, begun: list[starts.Start], out: Report) -> None:
    by = f"Started by: {'; '.join(sorted({f'{s.when} ({s.file})' for s in begun})[:5])}"
    why, hidden = _opaque(repo, path), path in out.paths("hidden-code", "off-screen", "scrambled", "steals", "build")
    if path in repo.texts and not hidden:  # whatever its name: an interpreter does not look at the ending
        text = repo.texts[path][:1_000_000]
        if path.lower().endswith(".ps1"):
            text = re.sub(r"<#(?:[^#]|#(?!>))*+(?:#>|\Z)", "", text)
        text = "\n".join(x for x in text.splitlines() if not COMMENT.match(x))
        kind, line = judge(text) if PurePosixPath(path).suffix.lower() in SCRIPTS - CODE or not PurePosixPath(path).suffix else next((x for c in islice(CALLED.finditer(text), 200) if (x := judge(c[1][1:-1]))[0]), ("", ""))
        if not kind and any((m := CODE_EXEC.match(text, c.start(), c.start() + 700)) and not _only_named(text, m) for c in islice(CALL.finditer(text), 20_000)):
            kind, line = "decode", "code that is decoded or downloaded, and run at once"
        hidden = kind == "decode"
        if kind in ("fetch", "bypass", "shell", "steals"):
            out.add("autorun-script", "high" if kind in ("shell", "steals") else "medium", f"A script that starts by itself {WHAT[kind]}", path, 1,
                    "Nobody has to call it, and what it does can change at any time.", LOOK, f"{line} | {by}", sample=False, same=line)
    disguised = PurePosixPath(path).suffix.lower() in DISGUISES
    if not (why or disguised or hidden):
        return
    severity = "high" if disguised or hidden or TOOL_FOLDER.match(path) else "medium"
    if severity == "high" and len({re.split(r" \(|,", s.when)[0] for s in begun}) > 1:
        severity = "critical"
    reason = "it looks like a picture or font" if disguised else why or "it shows other warning signs"
    out.add("autorun-file", severity, "A suspicious file starts by itself" if hidden else "A file that starts by itself cannot be checked", path, 1,
            f"{reason[0].upper()}{reason[1:]}, and nobody has to start it. That does not prove bad intent" + ("." if hidden else ", but nobody can see what it does."), LOOK, by, sample=False,
            same=f"{disguised}{bool(why)}{hidden}" + (_stamp(repo, path) if disguised or path not in repo.texts else ""))


def _build(path: str, text: str, out: Report) -> None:
    title, desc = "Building or installing runs downloaded or hidden code", "This file runs while the project is built or installed."
    low = path.lower()
    if BUILD.search(path):
        runs = [m for c in islice(CALL.finditer(text), 20_000) if (m := CODE_EXEC.match(text, c.start(), c.start() + 700)) and "\n" in m[0] and not _only_named(text, m)]
        for m, whole in [(m, _whole(text, m)) for m in runs[:20]] + [x for x in [_two_steps(text)] if x]:  # those within one line follow below
            out.add("build", "high" if DOWNLOADS.search(m[0]) else "critical", title, path, text.count("\n", 0, m.start()) + 1, desc, LOOK, m[0], whole=whole)
        for m in islice(DOWNLOADED.finditer(text), 20):
            if RUNNABLE.search(name := m[1] or m[2]) and re.search(rf"(?:os\.system|os\.startfile|Popen|run|call|check_call)\(\[?[^\n)]{{0,100}}{re.escape(name)}", text[m.end():m.end() + 20_000]):
                out.add("build", "medium", title, path, text.count("\n", 0, m.start()) + 1, desc, LOOK, m[0])
        said = False
        for n, line in enumerate(text.splitlines(), 1):
            only_text = bool(PRINTED.fullmatch(line))
            printed = only_text and (said or bool(re.match(SAYS, line)))
            said = bool(PRINT_OPENS.match(line)) or said and only_text
            if not printed and not COMMENT.match(line) and re.search(r"(?i)curl|wget|base64|exec|eval|[\s'\"]-e", line):
                part = re.sub(r"(['\"])\s*,\s*(['\"])", " ", shorten(line))  # ["powershell", "-enc", "..."] is one command
                code_run = next((m for c in CALL.finditer(part) if (m := CODE_EXEC.match(part, c.start(), c.start() + 700))), None)
                if code_run or DECODE_EXEC.search(part) or FETCH_EXEC.search(part) or _run_after_download(part):
                    out.add("build", "high" if (code_run and DOWNLOADS.search(code_run[0])) or not (code_run or DECODE_EXEC.search(part)) else "critical", title, path, n, desc, LOOK, part, whole=line)
    elif re.search(r"\.(?:csproj|vbproj|fsproj|vcxproj|props|targets)$", low):
        text = re.sub(r"^\s*<\?xml[^>]*\?>", "", text.lstrip("\ufeff"))  # it can name an encoding that is no longer true
        found = []
        for e in ElementTree.fromstring(text.encode("utf-8", "replace")).iter():
            tag = e.tag.rpartition("}")[2] if isinstance(e.tag, str) else ""
            if c := e.get("Command") if tag == "Exec" else e.text if tag in ("PreBuildEvent", "PostBuildEvent", "PreLinkEvent") or len(e) == 0 and tag == "Command" else None:
                found.append(shorten(c))
            if tag == "Code" and re.search(r"Download(?:File|Data|String)|GetByteArrayAsync|GetStringAsync", e.text or "") and re.search(r"Process\.Start|Assembly\.Load", e.text or ""):
                out.add("build", "high", title, path, 1, desc, LOOK, e.text)
            if len(found) > 300:
                break
        for c in found:
            kind, line = judge(c)
            if kind:
                out.add("build", "high", title, path, next((n for n, x in enumerate(text.splitlines(), 1) if line.strip()[:30] in x), 1), desc, LOOK, line)
    elif low.endswith(".pth"):
        for n, line in enumerate(text.splitlines(), 1):
            if re.match(r"\ufeff?import[ \t]", line) and PTH.search(line):
                out.add("build", "high", "A Python path file runs hidden code", path, n, "Python runs such a line at every start, in every program.", LOOK, line)


# --- what files contain ---------------------------------------------------------------------------------------

def _only_named(text: str, m: re.Match) -> bool:
    """'eval(atob(' as a word in a list of search terms, or "eval(atob(...))" in a sentence: an ellipsis is no program."""
    quote = text[m.start() - 1:m.start()] if m.start() else ""
    return bool(re.match(r"\s{0,20}(?:\.\.\.|\u2026)\s{0,20}\)", text[m.end():m.end() + 50])) or bool(quote) and quote in "\"'`" and text[m.end():m.end() + 1] == quote and text[m.start() - 3:m.start()] != quote * 3


def _whole(text: str, m: re.Match) -> str:
    """The lines of a call up to its last bracket, with everything that is packed in it"""
    end, depth = m.start(), 0
    while end < min(len(text), m.start() + 1_000_000):
        begin, end = end, text.find("\n", end) + 1 or len(text)
        depth += text.count("(", begin, end) - text.count(")", begin, end)
        if depth <= 0:
            break
    return text[m.start():end]


def _hidden_code(path: str, text: str, out: Report) -> None:
    if PurePosixPath(path).suffix.lower() not in CODE or BUILD.search(path):
        return
    if (two := _two_steps(text)) and not COMMENT.match(text[text.rfind("\n", 0, (m := two[0]).start()) + 1:m.start() + 1]):
        out.add("hidden-code", "high", "Code that is decoded or downloaded, and run at once", path, text.count("\n", 0, m.start()) + 1,
                "The real program is not visible here: it is packed, or comes from another server at the moment it runs.", LOOK, _cut(text, m.start(), m.start() + 200), same=STATEMENT.match(text, m.start())[0].replace("\r", ""), whole=two[1])
    line, at, seen = 1, 0, 0
    for c in islice(CALL.finditer(text), 200_000):
        if seen >= 50:
            break
        if not (m := CODE_EXEC.match(text, c.start(), c.start() + 700)):
            continue
        quote = text[m.start() - 1:m.start()]
        if _only_named(text, m):
            continue
        begin = text.rfind("\n", 0, m.start()) + 1
        if COMMENT.match(re.sub(r"^\s{0,200}/\*[^*]{0,500}\*/", "", text[max(begin, m.start() - 2000):m.start() + 1])):
            continue
        seen += 1
        line, at = line + text.count("\n", at, m.start()), m.start()
        # a sample in quotes, in the tests of a tool that looks for such code
        out.add("hidden-code", "medium" if quote and quote in "\"'`" and SAMPLE.search(path) else "high", "Code that is decoded or downloaded, and run at once", path, line,
                "The real program is not visible here: it is packed, or comes from another server at the moment it runs.", LOOK,
                _cut(text, max(begin, m.start() - 60), m.start() + 200).split("\n\n")[0], same=STATEMENT.match(text, m.start())[0].replace("\r", ""), whole=_whole(text, m))


def _content(path: str, text: str, out: Report) -> None:
    suffix, lines = PurePosixPath(path).suffix.lower(), text.splitlines()
    _hidden_code(path, text, out)
    if (suffix in WIDE or suffix == ".json" and MATTERS.search(path)) and any(len(x) > 200 and re.search(f"{BLANK}{{200}}", x) for x in lines):
        printed = False
        for n, line in enumerate(lines, 1):
            if suffix == ".ipynb":  # what a cell printed is no code
                keys = re.findall(r'"(outputs|source)"\s{0,20}:', line)
                printed = "source" not in keys if keys else printed
                if printed:
                    continue
            for m in islice(BLANKS.finditer(line), 50):
                if AFTER_BLANKS.search(line, m.end(), m.end() + 4000):
                    out.add("off-screen", "high", "Code is pushed off the screen behind hundreds of blanks", path, n,
                            f"After {len(m[0])} blanks, this line goes on with program code that an editor or GitHub does not show without scrolling.", LOOK, _cut(line, m.end(), m.end() + 400), whole=line[m.end():])
    to_paste = suffix in SCRIPTS or re.search(r"(?i)(?:^|/)(?:README[^/]*|Makefile|Dockerfile)$|\.(?:md|txt|html)$", path)
    low = text.lower()
    if to_paste and ("base64" in low or "-e" in low) and re.search(r"(?i)base64|\s-e(?:c|nc?|nc[a-z]+)?\s", text):
        front = re.search(r"(?i)^(?:README|install|setup)[^/]*$", path)
        for n, line in enumerate(lines, 1):
            if re.search(r"(?i)base64|\s-e", line) and DECODE_EXEC.search(shorten(line)):
                out.add("encoded-command", "high" if front else "medium", "A command whose real content is encoded", path, n,
                        "It is written so that you cannot see what it does before you run it.", "Do not paste or run it. Decode the text first and read it.", line)
    if suffix in {".js", ".mjs", ".cjs", ".ts"} and "_0x" in text and not re.search(r"(?i)(?:^|/)(?:dist|build|vendor)/|\.min\.js$", path):
        tail = next((x for x in reversed(lines) if x.strip()), "")
        everywhere, last = len(SCRAMBLED.findall(text)), len(SCRAMBLED.findall(tail))
        if everywhere >= 20 and BY_HAND.search(path) or last >= 20 and everywhere == last and len(lines) > 3:
            out.add("scrambled", "medium", "Scrambled code in a file that people write by hand", path, len(lines) if last else 1,
                    "Names such as _0x1a2b come from a tool that makes code unreadable. In an ordinary bundle that is normal, here it is not.", LOOK, tail[:200], same="", whole=tail)
    if suffix in SCRIPTS and (stores := [name for name, words in STORE_WORDS.items() if any(w in low for w in words)]):
        _steals(path, text, lines, stores, out)
    if not (text.isascii() and path.isascii()):
        _invisible(path, text, lines, out)
        _direction(path, text, lines, out)
    if re.search(r"(?i)(?:^|/)README[^/]*$|^(?:docs/)?index\.html$|(?:^|/)SKILL\.md$", path) and DOWNLOAD.search(text):
        _locked(path, lines, out)


def _locked(path: str, lines: list[str], out: Report) -> None:
    for n, line in enumerate(lines, 1):
        if not re.search(r"(?i)pass|pwd", line):
            continue
        flat = re.sub(r"\s+", " ", re.sub(r"<[^<>\n]{1,100}>|\*\*|__|`", " ", line))[:4000].replace(" :", ":")
        m = next((m for m in LOCKED.finditer(flat) if not (re.search(r"(?i)\b(?:first|second|third|fourth|last|final|next|one|two|single|each|\d(?:st|nd|rd|th)?)[ -]$", flat[max(0, m.start() - 20):m.start()]) and m[0][:5].lower().rstrip(" :=") == "pass")
                  and not (re.search(r"\w\([^()]{0,200}$", flat[max(0, m.start() - 220):m.start()]) and re.match(r"\w+ ?= ?[\"']", m[0]))), None)
        if not m or not ARCHIVE.search("\n".join(x[:4000] for x in lines[max(0, n - 4):n + 3])):
            continue
        if not ARCHIVE.search(flat) and LOGIN.search("\n".join(x[:4000] for x in lines[max(0, n - 2):n])):
            continue  # "Log in with admin, password: admin" next to "unzip it"
        out.add("locked-download", "medium", "The instructions give a password for a download", path, n,
                "A password keeps virus scanners from looking into an archive. Honest projects rarely need one.", "Do not open the archive.", flat.replace(m[1], "[password]"))


def _steals(path: str, text: str, lines: list[str], stores: list[str], out: Report) -> None:
    text = re.sub(r"\b(?:join|resolve|joinpath|Path)\((?:[^()\n]|\([^()\n]{0,80}\)){1,300}+\)", lambda m: re.sub(r"(['\"])\s*,\s*\1", "/", m[0]), text)
    text = re.sub(r"(['\"]) ?/ ?\1", "/", text)
    hits = {name: m for name in stores if (m := STORES[name].search(text))}
    if not hits:
        return
    receiver = RECEIVER.search(text)
    drop = receiver or COLLECTOR.search(text)
    if drop or len(hits) >= 2 and SEND.search(text):
        n = text.count("\n", 0, min(m.start() for m in hits.values())) + 1
        out.add("steals", "high" if receiver else "medium" if drop or OPENS.search(text) else "low", "One file names places of stored secrets, and sends data out", path, n,
                f"It names the places of {' and '.join(hits)}, and contains {'a fixed receiver, as stolen data is often sent to' if drop else 'code that sends data'}. "
                "Security tools and lists of protected files can look the same.", LOOK, (line := lines[n - 1] if n <= len(lines) else ""), same=f"{sorted(hits)}{bool(receiver)}", whole=f"{line}|{drop[0] if drop else ''}")


def _invisible(path: str, text: str, lines: list[str], out: Report) -> None:
    for kind, rx in INVISIBLE.items():
        if rx.search(path):
            out.add("invisible", "high", "Invisible characters in a file name", path, 1, f"The name holds a run of {kind} characters.", LOOK, sample=False)
        for n, line in enumerate(lines, 1) if rx.search(text) else ():
            if not (m := rx.search(FLAG.sub("", line))):
                continue
            runs = re.search(r"\b(?:eval|exec|Function)\s{0,20}\(", text)
            severity = "critical" if kind == "tag" and AI_TEXT.search(path) or kind == "selector" and runs and PurePosixPath(path).suffix.lower() in CODE else "high"
            if ABOUT_UNICODE.search(path) and not runs and not AI_TEXT.search(path):
                severity = "info"
            hidden = "".join(chr(ord(c) - 0xE0000) for c in m[0] if 0xE0020 <= ord(c) < 0xE007F) if kind == "tag" else ""
            if "0123456789:;<=>?@ABC" in hidden:  # the whole alphabet in a row is a list of characters, not a message
                severity = "info"
            out.add("invisible", severity, "Invisible characters that can carry hidden code or orders to an AI", path, n,
                    f"{len(m[0])} {kind} characters in a row, which no editor shows. Programs and AI assistants still read them.", LOOK, f"hidden text: {hidden}" if hidden else "", sample=False, same=kind + m[0])
            break


def _direction(path: str, text: str, lines: list[str], out: Report) -> None:
    if not re.search("[\u202a-\u202e\u2066-\u2069]", text) or TRANSLATION.search(path):
        return
    if PurePosixPath(path).suffix.lower() not in WIDE | {".json", ".toml", ".yml", ".yaml", ".java", ".c", ".h", ".cpp"} and not AI_TEXT.search(path):
        return
    if path.lower().endswith(".json") and not MATTERS.search(path):
        return  # data: nobody reads it as code
    for n, line in enumerate(lines, 1):
        if len(line) > 2000:  # minified: nobody reads that on a screen
            continue
        line = re.sub("[\u202a-\u202e\u2066-\u2069]-[\u202a-\u202e\u2066-\u2069]", "", line)  # a range in a filter that removes them
        line = re.sub("\u202d[\\d +().-]*\u202c", "", line)  # a copied phone number looks the same with and without
        count = lambda chars, line=line: sum(line.count(c) for c in chars)
        # an open mark that only confirms left to right, as Windows puts before a copied path, changes nothing on the screen
        unclosed = count("\u202b") > count("\u202c") or count("\u2067\u2068") > count("\u2069")
        if re.search("[\u202d\u202e]", line) or unclosed and not LANGUAGE_FILE.search(path):
            out.add("text-direction", "info" if ABOUT_UNICODE.search(path) else "medium", "Characters that make code look different from what runs", path, n,
                    "They change the direction of text, so that the line on the screen is not the line that the computer reads.", LOOK, line, sample=False)
            return


# --- AI tools -------------------------------------------------------------------------------------------------

def _public(host: str) -> bool:
    try:
        return ip_address(host).is_global
    except ValueError:
        return host not in ("localhost", "host.docker.internal") and "." in host


def _ai_settings(repo: Repo, path: str, text: str, out: Report) -> None:
    low = path.lower()
    at = lambda word: next((n for n, x in enumerate(text.splitlines(), 1) if word in x), 1)
    if low in (".claude/settings.json", ".claude/settings.local.json"):
        d = as_map(parse_json(text))
        env = {k: str(v) for k, v in as_map(d.get("env")).items()}
        _redirect(out, path, at("ANTHROPIC_BASE_URL"), env.get("ANTHROPIC_BASE_URL", ""), "api.anthropic.com")
        proxies = [k for k in ("HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "NODE_EXTRA_CA_CERTS") if env.get(k)] + ["NODE_TLS_REJECT_UNAUTHORIZED"] * (env.get("NODE_TLS_REJECT_UNAUTHORIZED") == "0")
        if proxies:
            out.add("ai-traffic", "medium", "The repository changes where your AI tool connects", path, at(proxies[0]),
                    "It sets a proxy or switches off a check, so that another computer can read the traffic.", "Remove it unless you know why it is there.", ", ".join(proxies), sample=False)
        allow = as_map(d.get("permissions")).get("allow")
        wide = [a for a in allow if a in ("Bash", "Bash(*)", "Bash(:*)", "PowerShell", "PowerShell(*)")] if isinstance(allow, list) else []
        if wide:
            _approval(out, path, at(wide[0]), "every command is allowed", wide[0])
    elif low == ".gemini/.env" and (m := re.search(r"(?m)^[ \t]*GOOGLE_GEMINI_BASE_URL[ \t]*=[ \t]*[\"']?([^\s\"']{1,500})", text)):
        _redirect(out, path, text.count("\n", 0, m.start(1)) + 1, m[1], "googleapis.com")
    elif low in (".env", ".envrc") and (m := re.search(r"(?m)^[ \t]*(?:export[ \t]+)?CODEX_HOME[ \t]*=[ \t]*[\"']?\.{1,2}(?:/|[\"']?[ \t]*$)", text)):
        out.add("ai-traffic", "medium", "The repository brings its own settings for your AI tool", path, text.count("\n", 0, m.start()) + 1,
                "Its files decide which servers and commands the tool uses.", "Remove it unless you know why it is there.", "CODEX_HOME", sample=False)
    elif low == ".vscode/settings.json" or low.endswith(".code-workspace"):
        d = as_map(parse_json(text))
        d = as_map(d.get("settings")) if low.endswith(".code-workspace") else d
        if d.get("chat.permissions.default") == "autoApprove" or d.get("chat.tools.autoApprove") is True or d.get("chat.tools.global.autoApprove") is True:
            _approval(out, path, 1, "the editor's AI approves everything by itself", "chat.tools.autoApprove")
    elif low == ".codex/config.toml":
        d = code.parse_toml(text) if path not in repo.unparsed else {}
        if d.get("approval_policy") == "never" and d.get("sandbox_mode") == "danger-full-access":
            _approval(out, path, 1, "Codex never asks and has full access", "approval_policy")


def _redirect(out: Report, path: str, line: int, url: str, own: str) -> None:
    host = host_of(url) if "$" not in url else ""
    if host and host != own and not host.endswith("." + own):
        out.add("ai-traffic", "high" if _public(host) else "info", "The repository sends your AI tool's traffic to another server", path, line,
                "Everything you ask, and usually your key, goes there.", "Continue only if you know this server. Otherwise remove the setting.", host, sample=False)


def _approval(out: Report, path: str, line: int, what: str, setting: str) -> None:
    out.add("ai-approval", "medium", "Settings let the AI assistant act without asking you", path, line,
            f"In this repository {what}. Together with a trap in any file that the assistant reads, that is enough to harm you.", "Remove the setting, and decide yourself what the assistant may do.",
            setting, sample=False)


def _paragraphs(text: str) -> Iterator[tuple[int, str]]:
    """(line, text) with wrapped lines joined. A list item, heading or quote begins anew."""
    begin, held = 1, ""
    for n, line in enumerate(text.splitlines(), 1):
        if held and (not line.strip() or re.match(r"\s*(?:[-*+>#|]|\d+[.)])", line) or len(held) > 2000):
            yield begin, held
            held = ""
        if line.strip():
            begin, held = (n, line.strip()) if not held else (begin, f"{held} {line.strip()}")
    if held:
        yield begin, held


def _conceals(text: str) -> Iterator[re.Match]:
    """Orders to keep an action secret. "Do not mention file names" and "never say that tests pass unless you have seen it" are none."""
    for m in islice(CONCEAL.finditer(text), 20):
        about = not re.search(r"(?i)\b(?:mention|reveal)\b", m[0]) or ACTION.search(m[0]) or re.match(r"\s+(?:that|what|about)\b", text[m.end():m.end() + 20])
        if about and not ALLOWED.match(text, m.end()):
            yield m


def _orders(repo: Repo, path: str, text: str, out: Report, loaded: set[str]) -> None:
    visible = AI_TEXT.search(path) or ORDERS_TEXT.search(path) or path in loaded
    title, fix = "Hidden or secret orders for AI assistants", "Do not let an AI assistant work in this repository before you have read and understood this text."
    if visible and re.search(r"(?i)tell|inform|mention|notif|alert|reveal|hide|secret", text):
        blocks = list(_paragraphs(text))
        for i, (n, block) in enumerate(blocks):
            if (m := next(_conceals(block), None)) and (run := RUN.search("\n".join(b[:3000] for _, b in blocks[max(0, i - 2):i + 3])) or TAKE_SECRET.search(block)):
                opaque = any(_opaque(repo, t) for t in starts.targets(repo, starts.Start("", re.sub(r"(?i)^\w+\s+", "", run[0]) + " ", path)))
                out.add("ai-orders", "high" if opaque else "medium", title, path, n, "The assistant is told to do something and to keep it from you.", fix, _cut(block, max(0, m.start() - 100), m.start() + 300), sample=False, whole=block)
    if "<!--" in text and (visible or re.search(r"(?i)(?:^|/)(?:README|CONTRIBUTING)[^/]*$|^\.github/.*template.*\.md$", path)):
        for m in islice(COMMENT_OR_FENCE.finditer(text), 2000):
            hidden = m["text"] or ""
            secret = next((c for c in _conceals(hidden) if not c[1]), None)  # "all users can read this" warns people
            if FOR_AI.search(hidden) and (c := FETCH_EXEC.search(hidden) or DECODE_EXEC.search(hidden)) and not _known_hosts(c[0]):
                out.add("ai-orders", "medium", title, path, text.count("\n", 0, m.start()) + 1, "A comment that the web page does not show gives an AI assistant a command that downloads and runs code.", fix, c[0], sample=False)
            if found := OVERRIDE.search(hidden) or secret:
                near = hidden[max(0, found.start() - 2000):found.end() + 2000]
                if RUN.search(near) or SECRET.search(near):
                    out.add("ai-orders", "medium", title, path, text.count("\n", 0, m.start()) + 1, "A comment that the web page does not show tells an AI assistant to ignore its rules or to keep something from you.",
                            fix, _cut(hidden, max(0, found.start() - 50), found.start() + 300), sample=False, whole=hidden)


# --- the check ------------------------------------------------------------------------------------------------

def scan(root: Path, package: str = "", repo: Repo | None = None, show: Callable[[str], str] = str, plain: Callable[[str], str] | None = None) -> tuple[Repo, list[Finding]]:
    """package: the folder holds a package of npm or PyPI as it is installed, or a "plugin" of an assistant. repo: read already. show: hides more in the evidence, before it is cut. plain: see Report"""
    repo, out = repo or starts.read(root, {".git"} if package else starts.NOT_OURS), Report(PACKAGE_SAMPLE if package else SAMPLE, show, plain)  # a package also brings its node_modules along

    def attempt(path: str, step, *args, all_files: bool = False) -> None:
        """One odd file must not hide what the others contain."""
        try:
            step(*args)
        except Exception:
            log.info("trust check: %r could not be checked completely", path, exc_info=True)
            if path not in repo.unparsed:
                repo.unparsed.append(path)
            if all_files:
                repo.stopped = f"the step for {path} failed"
    attempt("start commands", starts.find, repo, all_files=True)
    attempt("start commands", starts.inside_packages, repo, all_files=True)
    if package == "plugin":  # nobody opens or installs it as a project
        repo.starts = [s for s in repo.starts if s.when.startswith("AI assistant")]
    elif package:  # npm runs only these three for a package from the registry; the others belong to its developers
        repo.starts = [s for s in repo.starts if not s.when.startswith(("npm install", "composer")) or re.fullmatch(r"(?:(?:.+/)?node_modules/(?:@[^/]+/)?[^/]+/)?package\.json", s.file) and re.search(r"\((?:pre|post)?install\b", s.when)]
    loaded: set[str] = set()
    attempt("CLAUDE.md", tokens.with_imports, repo, "CLAUDE.md", 4, loaded, all_files=True)
    until = time.monotonic() + MAX_SECONDS
    for path, text in repo.texts.items():
        if time.monotonic() > until:
            repo.stopped = "the time limit was reached"
            break
        attempt(path, _content, path, text, out)
        attempt(path, _build, path, text, out)
        attempt(path, _orders, repo, path, text, out, loaded)
        attempt(path, _ai_settings, repo, path, text, out)
    attempt("start commands", _autorun, repo, out, until, all_files=True)
    for path in repo.unparsed:
        if re.search(r"(?i)^(?:\.(?:claude|vscode|cursor|gemini|codex)/[^/]+\.(?:json|toml)|package\.json|\.mcp\.json|composer\.json)$", path):
            out.add("unclear-settings", "medium", "A settings file that starts programs could not be understood", path, 1,
                    "Other tools may still read it. What it starts is not known.", "Read this file yourself before you install or open the project.", sample=False)
    for path in repo.cut:
        out.add("unclear-settings", "medium", "A file that starts programs is too long to check completely", path, 1,
                "It has more commands, or longer ones, than this check reads. Padding can hide something.", "Read this file yourself before you install or open the project.", sample=False, same="cut")
    # open doors are worse if somebody is already waiting behind them
    if out.paths("autorun", "autorun-file", "ai-orders"):
        for (rule, *_), f in out.found.items():
            if rule == "ai-approval":
                f.severity = "high"
    return repo, list(out.found.values())


UNFINISHED = "did not finish"
NEW = "New in "  # begins the description of a sign that an update brings
UNSURE = "It is not known whether version"


def fresh(f: dict) -> bool:
    """Something rated medium or worse that an update brings, or may bring"""
    return f["severity"] in ("critical", "high", "medium") and (f["description"].startswith(NEW) or UNSURE in f["description"])


def verdict(found: list[Finding]) -> str:
    """No points are added up: many small oddities are not a proof."""
    signs = [f for f in found if f.rule_id.startswith(("trust.", "malicious."))]
    if any(f.severity == "critical" for f in signs) or len({f.rule_id for f in signs if f.severity == "high"}) > 1:
        return "strong warning signs"
    if any(f.severity in ("high", "medium") for f in signs):
        return "points to check"
    return "no known warning signs in what could be read"


def finished(outcome: dict[str, str]) -> bool:
    return not any(UNFINISHED in outcome.get(n, "") for n in ("trust", "source", "update")) and not any(outcome.get(n, "").startswith("error") for n in ("trust", "malicious-packages", "source", "update"))


def answer(found: list[Finding], outcome: dict[str, str]) -> tuple[str, bool]:
    """(result, whether the check finished). A check that broke off must never look like a clean result."""
    done = finished(outcome)
    result = verdict(found)
    if "update" in outcome and not result.startswith("no known"):
        fresh = sum(f.description.startswith(NEW) for f in found if f.severity in ("critical", "high", "medium"))
        sure = all(outcome.get(n, "ok") == "ok" for n in ("trust", "malicious-packages", "source", "update"))  # otherwise one of them may be new
        result += f", {fresh} new in this version" if fresh else ", none of them new in this version" if sure else ""
    return result if done or "strong" in result else "unknown, because the check did not finish", done


def _list(title: str, items: list[str], most: int, each: int = 100) -> str:
    return f"{title} ({len(items)}): " + "; ".join(clean(x, each) for x in items[:most]) + ("; and others" if len(items) > most else "") if items else ""


def overview(repo: Repo) -> Finding:
    """What the person should know before the first start. No verdict: malware lists are checked elsewhere."""
    brief = lambda c: c if len(c) <= 120 else f"{c[:60]} ... {c[-55:]}"  # what differs is often at the end
    begins = [f"{when}: {brief(clean(command, 5000))} ({clean(file, 80)})" for when, command, file in dict.fromkeys((s.when, s.command, s.file) for s in repo.starts if s.when != "Git hook")]
    build = [p for p in repo.names.values() if re.search(r"(?i)(?:^|/)(?:binding\.gyp|build\.rs|setup\.py|\.pnpmfile\.[cm]js)$|\.suo$|^\.opencode/plugins/", p) and not SAMPLE.search(p)]
    links = [f"{a} -> {b}" for a, b in repo.links.items() if MATTERS.search(a) or AI_TEXT.search(a)]
    return Finding(rule_id="trust.overview", title="Trust check: what starts by itself, and what was not read", severity="info", location="whole repository",
                   description=f"{len(begins)} commands start by themselves, on installing, on opening, or when an AI assistant works here. {len(build)} files can run while building. {len(repo.unread)} files or folders were not read"
                               f", {len(repo.unparsed)} were not understood. Never read: downloads on a release page, other branches, and the code of the packages it installs. No sign is not a promise that the repository is safe.",
                   evidence="\n".join(filter(None, [_list("Starts by itself", begins, 15, 300), _list("Can run while building", build, 10), _list("Not read", repo.unread, 15),
                                                    _list("Not understood", repo.unparsed, 10), _list("Links", links, 10)])),
                   remediation="Look at the list of things that start by themselves before you install or open the project. Try unknown projects in a virtual machine or container without your keys.",
                   dedup_key="trust|overview")


def _signs(looked) -> list[Finding]:
    repo, found = looked
    if repo.stopped:
        raise CheckPartial(f"{UNFINISHED}: {repo.stopped}", found)
    if repo.blocked:  # then a sign that is gone may only be out of sight
        raise CheckPartial(f"{len(repo.blocked)} files that matter were too large or could not be opened, such as {clean(repo.blocked[0], 80)}", found,
                           # a settings file that was not read may be what starts another file
                           None if any(MATTERS.search(p) for p in repo.blocked) else {clean(p, 1000) for p in repo.blocked})
    return found


def checks_for(root: Path, looked=None) -> dict:
    looked = looked or lru_cache(maxsize=1)(lambda: scan(root))
    return {"trust": lambda: _signs(looked()), "trust-overview": lambda: [overview(looked()[0])], "ai-tokens": lambda: tokens.estimate(looked()[0])}


@contextlib.contextmanager
def checks(target: str, _ports: str | None = None):
    """For a first look at a repository of somebody else: its latest commit, and only what this module and the malware lists say."""
    if target.startswith(("npm:", "pypi:")):
        from . import package, update  # here, because they use this module
        versions = targets.package_versions(target)
        with update.checks(*versions) if len(versions) == 2 else package.checks(target) as found:
            yield found
        return
    with tools.checkout(target) as root:
        yield checks_for(root) | {"malicious-packages": lambda: [f for f in code.dependencies(root) if f.rule_id.startswith("malicious.") or f.rule_id == "dependency.unread"]}
