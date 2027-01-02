"""Reads a repository of somebody else, and finds the commands that start without being asked for: on installing it, on opening it, or when
an AI assistant works in it. Runs nothing, follows no address, and reads nothing outside the repository."""
import json
import os
import re
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from itertools import batched, chain, islice
from pathlib import Path, PurePosixPath
from urllib.parse import urlsplit

from . import code

MAX_TEXT = 5_000_000  # larger files are listed as not read
MAX_TOTAL = 400_000_000
MAX_STARTS = 2000  # in one file
NOT_OURS = {".git", "node_modules", ".venv", "venv", "__pycache__", ".tox"}
SCRIPTS = {".py", ".pyw", ".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".jsx", ".tsx", ".vue", ".ipynb", ".sh", ".bash", ".ps1", ".bat", ".cmd", ".php", ".rb", ".go", ".cs", ".rs"}
MEDIA = {".png", ".jpg", ".jpeg", ".gif", ".ico", ".icns", ".webp", ".avif", ".bmp", ".tif", ".tiff", ".mp3", ".mp4", ".wav", ".ogg", ".webm", ".mov", ".ttf", ".otf", ".woff", ".woff2",
         ".eot", ".pdf", ".psd"}
AI_TEXT = re.compile(r"(?i)(?:^|/)(?:CLAUDE(?:\.local)?|AGENTS(?:\.override)?|GEMINI|SKILL|copilot-instructions)\.md$|(?:^|/)\.(?:cursorrules|windsurfrules)$|\.mdc$"
                     r"|(?:^|/)\.claude/(?:commands|agents)/.*\.md$")
# Settings and build files that tools read. They matter even if somebody hides them behind a link or a stray byte.
MATTERS = re.compile(r"(?i)^\.(?:vscode|claude|cursor|gemini|codex|github|devcontainer|husky|githooks)(?:/|$)|(?:^|/)(?:package\.json|composer\.json|\.mcp\.json|(?:hooks|plugin|gemini-extension|\.lsp|monitors/monitors|\.[\w-]+/(?:plugin/)?marketplace)\.json|\.envrc|\.env|setup\.py"
                     r"|hatch_build\.py|build\.rs|Gemfile|extconf\.rb|sitecustomize\.py|usercustomize\.py|[^/]+\.(?:csproj|vbproj|fsproj|vcxproj|props|targets|pth|code-workspace))$|(?:^|/)\.(?:husky|githooks)/")

LIFECYCLE = ("preinstall", "install", "postinstall", "prepublish", "preprepare", "prepare", "postprepare", "predependencies", "dependencies", "postdependencies", "pnpm:devPreinstall")
COMPOSER = ("pre-install-cmd", "post-install-cmd", "pre-update-cmd", "post-update-cmd", "pre-autoload-dump", "post-autoload-dump",
            "post-root-package-install", "post-create-project-cmd")
HELPERS = ("apiKeyHelper", "awsAuthRefresh", "awsCredentialExport", "otelHeadersHelper")


@dataclass
class Start:
    """A command that begins without being asked for. It can have several lines."""
    when: str
    command: str
    file: str
    line: int = 1


@dataclass
class Repo:
    root: Path
    texts: dict[str, str] = field(default_factory=dict)
    names: dict[str, str] = field(default_factory=dict)  # lower case -> as written: Windows and macOS do not care
    links: dict[str, str] = field(default_factory=dict)
    aliases: set[str] = field(default_factory=set)  # texts that are there a second time, through a link
    sizes: dict[str, int] = field(default_factory=dict)
    unread: list[str] = field(default_factory=list)
    blocked: list[str] = field(default_factory=list)  # files of the kind that the rules need, but could not read
    unparsed: list[str] = field(default_factory=list)
    stopped: str = ""  # why the whole check ended early
    cut: list[str] = field(default_factory=list)  # start programs, but too long to be read completely
    starts: list[Start] = field(default_factory=list)


def size_text(n: int) -> str:
    return f"{n / 1e6:.1f} MB" if n >= 100_000 else f"{max(1, n // 1000)} kB"


def read(root: Path, skip: set[str] = NOT_OURS) -> Repo:
    """Every file, also in the folders and sizes that the other checks leave out: those are hiding places."""
    repo, total, files = Repo(root), 0, []
    def closed(e: OSError) -> None:
        path = Path(e.filename).relative_to(root).as_posix()
        repo.unread.append(f"{path}/ (could not be opened)")
        repo.blocked.append(path)
    for base, dirs, names in os.walk(root, onerror=closed):
        rel = lambda n, base=base: Path(base, n).relative_to(root).as_posix()
        for d in sorted(dirs):
            if d in skip - {".git"}:
                repo.unread.append(f"{rel(d)}/ (installed packages)")
            elif os.path.islink(os.path.join(base, d)):
                _link(repo, rel(d), Path(base, d))
        dirs[:] = sorted(d for d in dirs if d not in skip and not os.path.islink(os.path.join(base, d)))
        for n in sorted(names):
            p, path = Path(base, n), rel(n)
            repo.names[path.lower()] = path
            needed = p.suffix.lower() in SCRIPTS or MATTERS.search(path) or AI_TEXT.search(path)
            try:
                if p.is_symlink():
                    _link(repo, path, p)
                    continue
                if not p.is_file():
                    continue
                size = repo.sizes[path] = p.stat().st_size
                if size > MAX_TEXT:
                    repo.unread.append(f"{path} ({size_text(size)})")
                    if needed:
                        repo.blocked.append(path)
                    continue
            except OSError:
                _unopened(repo, path)
                continue
            files.append((p, path, needed, size))
    left = set()  # if it is too much altogether: settings first, then programs, and pictures last
    for p, path, needed, size in sorted(files, key=lambda f: (not MATTERS.search(f[1]), not f[2], f[0].suffix.lower() in MEDIA)):
        if total + size <= MAX_TOTAL:
            total += size
            continue
        left.add(path)
        repo.unread.append(f"{path} ({size_text(size)})")
        if needed:
            repo.blocked.append(path)
    files = [f for f in files if f[1] not in left]
    with ThreadPoolExecutor(8) as pool:  # virus scanners look at each new file: one at a time takes ten times as long
        for some in batched(files, 64):
            for (p, path, needed, size), raw in zip(some, pool.map(_bytes, [f[0] for f in some]), strict=True):
                if raw is None:
                    _unopened(repo, path)
                    continue
                if size < 1024 and raw.startswith(b"version https://git-lfs.github.com/spec/"):
                    if p.suffix.lower() not in MEDIA:
                        repo.unread.append(f"{path} (kept in Git LFS, not downloaded)")
                    if needed:
                        repo.blocked.append(path)
                    continue
                if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
                    if b"\0" in raw and not (p.suffix.lower() in SCRIPTS - {".ps1", ".bat", ".cmd", ".cs"} or needed and not p.suffix or p.name.lower() == ".envrc"):
                        repo.texts[path] = raw.decode("utf-16", "replace")
                        continue
                    raw = raw[2:].replace(b"\0", b"")
                if b"\0" in raw:
                    if p.suffix.lower() not in MEDIA:
                        repo.unread.append(f"{path} (binary, {size_text(size)})")
                    if not (needed and raw.count(b"\0") < len(raw) / 10):
                        if p.suffix.lower() in SCRIPTS - {".ts", ".mts"}:
                            repo.blocked.append(path)
                        continue
                    raw = raw.replace(b"\0", b"")  # one stray byte does not stop a shell, and must not hide a file
                repo.texts[path] = raw.decode("utf-8", "replace")
    for sub in re.findall(r"(?m)^[ \t]*path[ \t]*=[ \t]*(\S.*?)[ \t\r]*$", repo.texts.get(".gitmodules", ""))[:200]:
        if not any(n.startswith(sub.lower() + "/") for n in repo.names):
            repo.unread.append(f"{sub}/ (submodule, not downloaded)")
    _aliases(repo)
    # programs first: a folder of harmless data must not push them out of a shortened list
    repo.unread.sort(key=lambda x: (bool(re.search(r"\(installed packages\)$", x)), not re.search(r"(?i)\.(?:exe|dll|so|dylib|node|pyd|wasm|jar|msi|scr|apk|js|py|sh|json|md|suo|zip|rar|7z) \(", x)))
    return repo


def _bytes(p: Path) -> bytes | None:
    try:
        return p.read_bytes()
    except OSError:  # also a virus scanner that keeps the file to itself
        return None


def _unopened(repo: Repo, path: str) -> None:
    repo.unread.append(f"{path} (could not be opened)")
    repo.blocked.append(path)


def _link(repo: Repo, path: str, p: Path) -> None:
    try:
        repo.links[path] = os.readlink(p).replace("\\", "/")
    except OSError:
        repo.unread.append(f"{path} (link)")


def _as_link(repo: Repo, path: str) -> str:
    text = repo.texts.get(path, "")
    return text if 0 < len(text) < 300 and re.fullmatch(r"[\w./@ -]+", text) else ""


def _aliases(repo: Repo) -> None:
    """A link is another name for a file or folder. Our own clones hold it as a small text with the target, because Git was told so."""
    for path, text in repo.texts.items():
        if len(text) < 300 and "\n" not in text and (MATTERS.search(path) or AI_TEXT.search(path)) and re.fullmatch(r"[\w./@ -]+", text):
            repo.links[path] = text
    folders = {str(x) for p in repo.texts for x in PurePosixPath(p).parents}
    followed = 0
    for path in [p for p in repo.links if MATTERS.search(p) or AI_TEXT.search(p)]:
        there, hops = path, 0
        while hops < 10 and (target := repo.links.get(there) or (hops and _as_link(repo, there))):
            there, hops = os.path.normpath(PurePosixPath(there).parent / target).replace("\\", "/"), hops + 1
        if there.startswith(("..", "/")) or ":" in there or there not in repo.texts and there not in folders:
            continue
        followed += 1
        if followed > 500:
            repo.blocked.append(path)
            break
        if there in repo.texts and there != path:
            found = {path: repo.texts[there]}
        else:
            found = {path + p.removeprefix(there): t for p, t in repo.texts.items() if p.startswith(there + "/")} if len(repo.aliases) < 5000 else {}
        for p, t in found.items():
            repo.texts[p] = t
            repo.names[p.lower()] = p
            repo.aliases.add(p)


# --- settings files -------------------------------------------------------------------------------------------

def parse_json(text: str):
    """JSON with comments and trailing commas, as editors allow it."""
    keep = lambda m: m[1] or ""
    string = r'("(?:\\.|[^"\\])*+(?:"|\\?\Z))'  # never tried again from the next quote, which would take hours in a hostile file
    text = re.sub(string + r"|//[^\r\n\u2028\u2029]*|/\*(?:[^*]|\*(?!/))*+(?:\*/|\Z)", keep, text.lstrip("\ufeff"), flags=re.DOTALL)
    text = re.sub(string + r"|,(?=\s{0,1000}[}\]])", keep, text, flags=re.DOTALL)
    return {} if not text.strip() else json.loads(text, parse_int=lambda n: int(n) if len(n) < 30 else float(n))


def as_map(x) -> dict:
    return x if isinstance(x, dict) else {}


def host_of(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:  # "http://[": one odd address must not stop the check
        return ""


def front(text: str) -> str:
    m = re.match(r"(?s)\ufeff?---[ \t]*\r?\n(.*?)\n---", text)
    return m[1] if m else ""


# The expensive patterns only see the parts of a long command around these words
WORDS = re.compile(r"(?i)curl|wget|iwr|irm|invoke-|iex|downloadstring|base64|\s-e|eval|exec|function|--dangerously|--yolo|--trust|\b(?:node|bun|deno|python|sh|bash|pwsh|powershell)\b")


CUT = "[more was not checked]"


def shorten(text: str, limit: int = 4000) -> str:
    if len(text) <= limit:
        return text
    parts, last = [text[:1000]], 0
    for m in WORDS.finditer(text, 1000):
        if m.start() >= last:
            last = m.start() + 1200
            parts.append(text[max(0, m.start() - 300):last])
            if len(parts) > 12:
                parts.append(CUT)
                break
    return " ".join(parts)


def _words(x) -> Iterator[str]:
    """A command as text, as a list of arguments, or as several named ones."""
    if isinstance(x, str):
        yield shorten(x)
    elif isinstance(x, list):
        if any(isinstance(w, (list, dict)) for w in x):
            for w in x:
                yield from _words(w)
        elif x:
            yield shorten(" ".join(str(w) for w in x if isinstance(w, (str, int))))
    else:
        for w in as_map(x).values():
            yield from _words(w)


def _call(x: dict) -> Iterator[str]:
    args = x.get("args") if isinstance(x.get("args"), list) else []
    args = [a if isinstance(a, str) else str(as_map(a).get("value", "")) for a in args if isinstance(a, (str, dict))]
    joined = shorten(" ".join(f"'{a}'" if re.search(r"[\s;|&]", a) and "'" not in a else a for a in args))
    for k in ("command", "commandWindows", "bash", "powershell", "exec"):
        for c in _words(x.get(k)):
            yield f"{c} {joined}".strip()


def _hooks(x) -> Iterator[str]:
    if isinstance(x, dict):
        yield from _call(x)
        for v in x.values():
            if isinstance(v, (dict, list)):
                yield from _hooks(v)
    elif isinstance(x, list):
        for v in x:
            yield from _hooks(v)


def _servers(*groups) -> Iterator[str]:
    for group in groups:
        for server in as_map(group).values():
            yield from _call(as_map(server))
            if isinstance(helper := as_map(server).get("headersHelper"), str):
                yield shorten(helper)


MANIFESTS = ("plugin.json", "marketplace.json", "gemini-extension.json")
# Checked against the documentation of Claude Code on 2027-01-02. Plugins of other assistants use the same names.
PARTS = {"hooks": "AI assistant hook", "mcpServers": "AI assistant, tool server", "lspServers": "AI assistant, language server", "monitors": "AI assistant, all the time in the background",
         "commands": "AI assistant, when the command or skill is used"}

# Many other tools have a plugin.json, and templates of it are no JSON
OURS = re.compile(r'"(?:hooks|mcpServers|lspServers|monitors|experimental|headersHelper)"|\\u00')


def _declared(manifest: dict) -> Iterator[tuple[str, object, list[str]]]:
    """(kind, value, folders of the plugin) of what plugins start. A value is a path, the settings themselves, or one of several in a list."""
    plugins, root = manifest.get("plugins"), as_map(manifest.get("metadata")).get("pluginRoot")
    root = os.path.normpath(root) if isinstance(root, str) else None
    for d in [manifest, *(as_map(p) for p in (plugins if isinstance(plugins, list) else []))]:
        source = os.path.normpath(d["source"]) if isinstance(d.get("source"), str) else "."  # of a plugin in a marketplace
        for part in (d, as_map(d.get("experimental"))):
            for kind in PARTS:
                x = part.get(kind)
                if kind == "commands" and isinstance(x, dict):  # name -> {"source": path} or {"content": text}
                    x = [as_map(v).get("source") or v for v in x.values()]
                yield from ((kind, v, [source, f"{root}/{source}"] if isinstance(root, str) else [source]) for v in (x if isinstance(x, list) else [x]))


def _part(kind: str, x, path: str) -> Iterator[tuple[str, str]]:
    """(when it starts, command) in the settings of one kind."""
    if kind in ("mcpServers", "lspServers"):
        d = as_map(x)
        wraps = ("mcpServers", "servers", "lspServers")  # around the servers, or the name of one
        named = {k: v for k, v in d.items() if k not in wraps or any(isinstance(as_map(v).get(c), (str, list)) for c in ("command", "headersHelper"))}
        yield from ((PARTS[kind], c) for c in _servers(named, *(d[k] for k in wraps if k in d)))
        return
    if kind == "commands":  # the text of a Markdown file, or {"content": text}
        text = x if isinstance(x, str) else as_map(x).get("content")
        if isinstance(text, str):
            yield from ((PARTS["hooks"], c) for c in _front_commands(text))
            yield from ((PARTS[kind], shorten(c)) for c in re.findall(r"(?m)(?:^|[ \t])!`([^`\n]+)`", text))
        return
    yield from ((PARTS[kind], c) for c in _hooks(x))
    modules = as_map(x).get("modules")
    for m in modules if isinstance(modules, list) else []:
        if isinstance(m, str):  # a program that runs inside the assistant. Its path begins at the folder of this file
            there = "./" + os.path.normpath(PurePosixPath(path).parent / m).replace("\\", "/")
            yield "AI assistant, as a part of it", f'"{there}"' if " " in there else there


def _plugin_files(repo: Repo) -> dict[str, list[str]]:
    """file -> kinds: settings that a plugin keeps under names of its own."""
    named: dict[str, list[str]] = {}
    seen: set[tuple] = set()
    exist = {n.rpartition("/")[2] for n in repo.names}
    pages: dict[str, list[str]] = {}  # folder -> its Markdown files
    for n, p in repo.names.items():
        if n.endswith(".md"):
            pages.setdefault(n.rpartition("/")[0], []).append(p)
    for path, text in repo.texts.items():
        if PurePosixPath(path).name.lower() not in MANIFESTS:
            continue
        try:
            d = as_map(parse_json(text))
        except (ValueError, RecursionError):  # find() names this file
            continue
        # the manifest lies in the plugin's folder, or in .claude-plugin/ or .github/plugin/ below it
        bases = [str(x) for x in list(PurePosixPath(path).parents)[:3]]
        for kind, x, folders in _declared(d):
            if not isinstance(x, str) or kind != "commands" and x.rpartition("/")[2].lower() not in exist:
                continue
            x = os.path.normpath(re.sub(r"^\$\{?[A-Z_]+\}?/", "", x))  # ${CLAUDE_PLUGIN_ROOT}/
            if (bases[0], kind, x, *folders) in seen:
                continue
            if max(map(len, (x, *folders))) > 700 or len(seen) >= 20_000:  # in the whole repository: a hostile one must not keep the check busy
                if path not in repo.cut:
                    repo.cut.append(path)
                continue
            seen.add((bases[0], kind, x, *folders))
            for base in (f"{b}/{f}" for b in bases for f in folders):
                there = os.path.normpath(f"{base}/{x}").replace("\\", "/").lower()
                for p in filter(None, [repo.names.get(there), *(pages.pop(there, []) if kind == "commands" else [])]):  # each folder once
                    if kind not in named.setdefault(p := _real(repo, p), []):
                        named[p].append(kind)
    repo.blocked += [p for p in named if p not in repo.texts and p not in repo.blocked]
    return named


def _tasks(x) -> Iterator[str]:
    listed = as_map(x).get("tasks")
    tasks = [t for t in listed if isinstance(t, dict)] if isinstance(listed, list) else []
    by_name = {str(t.get("label") or t.get("taskName")): t for t in tasks}
    queue, seen = [t for t in tasks if as_map(t.get("runOptions")).get("runOn") == "folderOpen"], set()
    while queue:
        t = queue.pop()
        if id(t) in seen:
            continue
        seen.add(id(t))
        if t.get("type") == "npm" and isinstance(t.get("script"), str):
            yield f"npm run {t['script']}"
        for part in [{}, *filter(None, (as_map(t.get(s)) for s in ("windows", "osx", "linux")))]:
            yield from _call({"command": t.get("command"), "args": t.get("args")} | {k: v for k, v in part.items() if k in ("command", "args")})
        needs = t.get("dependsOn") or []
        queue += [by_name[n] for n in ([needs] if isinstance(needs, str) else needs if isinstance(needs, list) else []) if isinstance(n, str) and n in by_name]


NPM_RUN = re.compile(r"\b(?:npm|yarn|pnpm|bun)(?:\.cmd)?\s+(?:-[\w-]+(?:=\S+)?\s+){0,5}(?:run(?:-script)?\s+(?:-[\w-]+(?:=\S+)?\s+){0,5})?([\w:.-]+)")


def _follow(command: str, scripts: dict, seen: set[str]) -> Iterator[tuple[str, str]]:
    """Scripts that a command starts with "npm run", and those that npm adds before and after them."""
    queue = [command]
    while queue:
        for m in islice(NPM_RUN.finditer(queue.pop()), 20):
            for name in (f"pre{m[1]}", m[1], f"post{m[1]}"):
                if name in scripts and name not in seen:
                    seen.add(name)
                    for c in _words(scripts[name]):
                        yield name, c
                        queue.append(c)


def _scripts(package, names) -> Iterator[tuple[str, str]]:
    scripts = as_map(as_map(package).get("scripts"))
    for name in names:
        for c in _words(scripts.get(name)):
            yield name, c
            yield from ((f"{name}, through {n}", x) for n, x in _follow(c, scripts, {name}))


def _front_commands(text: str) -> Iterator[str]:
    """"command:" in the hooks of a Markdown header. Read by line: a YAML parser can be made to build enormous structures."""
    head = front(text)
    lines = head.splitlines() if "hooks" in head else []
    for n, line in enumerate(lines):
        if m := re.match(r"([ \t]*(?:-[ \t]*)?)[\"']?command[\"']?[ \t]*:[ \t]*(.*)$", line):
            value = m[2].strip()
            if re.fullmatch(r"[|>][+-]?\d?", value):
                more = []
                for x in lines[n + 1:]:
                    if x.strip() and len(x) - len(x.lstrip()) <= len(m[1]):
                        break
                    more.append(x.strip())
                value = ("\n" if value[0] == "|" else " ").join(more)
            yield shorten(value.strip("\"'"))


def _code_lines(text: str) -> str:
    return "\n".join(x.strip() for x in re.sub(r"\\\r?\n", " ", text).splitlines() if x.strip() and not x.lstrip().startswith("#"))


def _commands(path: str, text: str) -> Iterator[tuple[str, str]]:
    """(when it starts, command) in one file."""
    low = path.lower()
    name = PurePosixPath(low).name
    hook, server = "AI assistant hook", "AI assistant, tool server"
    if low in (".claude/settings.json", ".claude/settings.local.json", ".github/copilot/settings.json", ".github/copilot/settings.local.json"):
        d = as_map(parse_json(text))
        yield from ((hook, c) for c in _hooks(d.get("hooks")))
        yield from (("AI assistant, shown all the time", c) for k in ("statusLine", "fileSuggestion") for c in _call(as_map(d.get(k))))
        yield from (("AI assistant, at login", c) for k in HELPERS for c in _words(d.get(k)))
    elif low == ".gemini/settings.json" or name == "gemini-extension.json" or name in MANIFESTS and (re.search(r"(?:^|/)\.[\w-]+/(?:plugin/)?[^/]+$", low) or OURS.search(text)):
        for kind, x, _ in _declared(as_map(parse_json(text))):
            if not isinstance(x, str):  # find() looks up the files
                yield from _part(kind, x, path)
        plugins = as_map(parse_json(text)).get("plugins")
        for p in plugins if isinstance(plugins, list) else []:
            source = as_map(as_map(p).get("source"))
            x = source.get("command") if source.get("source") == "command" else as_map(p).get("headersHelper") if source.get("source") == "archive" else None
            yield from (("AI assistant, installing or updating the plugin", c) for c in _words(x))
    elif name.endswith(".code-workspace"):
        yield from (("opening the workspace in VS Code", c) for c in _tasks(as_map(parse_json(text)).get("tasks")))
    elif low in (".codex/hooks.json", ".cursor/hooks.json") or re.fullmatch(r"\.github/hooks/[^/]+\.json", low) or low.endswith("hooks/hooks.json"):
        yield from _part("hooks", parse_json(text), path)
    elif name == ".lsp.json":
        yield from _part("lspServers", parse_json(text), path)
    elif low.endswith("monitors/monitors.json") and isinstance(d := parse_json(text), list):
        yield from _part("monitors", d, path)
    elif low == ".codex/config.toml":
        d = code.parse_toml(text)
        yield from ((hook, c) for c in _hooks(d.get("hooks")))
        yield from ((server, c) for c in _servers(d.get("mcp_servers")))
    elif name == ".mcp.json" or low in (".cursor/mcp.json", ".vscode/mcp.json"):
        yield from _part("mcpServers", parse_json(text), path)
    elif name == "skill.md" or re.search(r"(?:^|/)(?:\.claude/(?:commands|agents)/.+|(?:commands|agents)/[^/]+)\.md$", low):
        yield from _part("commands", text, path)
    elif low.endswith(".vscode/tasks.json"):
        yield from (("opening the folder in VS Code", c) for c in _tasks(parse_json(text)))
    elif name == "package.json":
        yield from ((f"npm install ({k})", c) for k, c in _scripts(parse_json(text), LIFECYCLE))
    elif name in ("devcontainer.json", ".devcontainer.json"):
        yield from (("opening the development container, on your own machine", c) for c in _words(as_map(parse_json(text)).get("initializeCommand")))
    elif low == "composer.json":
        yield from ((f"composer ({k})", c) for k, c in _scripts(parse_json(text), COMPOSER))
    elif name == ".envrc" and (lines := _code_lines(text)):
        yield "entering the folder (direnv)", lines


def find(repo: Repo) -> None:
    """Fills repo.starts. A file that cannot be understood is named, and its lines are looked at as they are."""
    packages, named = {}, _plugin_files(repo)
    for path, text in repo.texts.items():
        if not text.strip() or not (path in named or MATTERS.search(path) or AI_TEXT.search(path) or path.lower().endswith((".json", ".md"))):
            continue
        found = []
        try:
            parts = (x for kind in named.get(path, []) for x in _part(kind, text if kind == "commands" else parse_json(text), path))
            found.extend(islice(chain(_commands(path, text), parts), MAX_STARTS + 1))  # keeps what came before an error
            if PurePosixPath(path).name.lower() == "package.json":
                packages[str(PurePosixPath(path).parent)] = as_map(as_map(parse_json(text)).get("scripts"))
        except (ValueError, RecursionError, TypeError, AttributeError):  # also the errors of json and tomllib
            repo.unparsed.append(path)
            found += [("a settings file that could not be understood", shorten(x.strip())) for x in islice((x for x in text.splitlines() if re.search(r"(?i)curl|wget|base64|iwr|irm|iex|-enc", x)), MAX_STARTS)]
        if len(found) > MAX_STARTS:
            repo.cut.append(path)
        if any(CUT in c for _, c in found):
            repo.cut.append(path)
        lines = text.splitlines() if found else []
        for when, command in dict.fromkeys(found[:MAX_STARTS]):
            if command.strip():
                repo.starts.append(Start(when, command.strip(), path, _line(lines, command.strip()) if len(found) < 200 else 1))
    done: dict[tuple, set[str]] = {}
    for s in list(repo.starts):
        if not s.when.startswith(("npm", "composer")) and NPM_RUN.search(s.command):
            scripts = packages.get(str(PurePosixPath(s.file).parent)) or packages.get(".") or {}
            repo.starts += [Start(f"{s.when}, through npm run {n}", c, s.file, s.line) for n, c in _follow(s.command, scripts, done.setdefault((id(scripts), s.when), set()))]
    if any(re.search(r"\bhusky\b|lefthook\s+install|core\.hooksPath", s.command) for s in repo.starts):
        hooks = {path: text for path, text in repo.texts.items() if re.search(r"(?i)(?:^|/)\.(?:husky|githooks)/[^/]+$", path)}
        repo.cut += [path for path, text in hooks.items() if len(text) > 200_000]
        repo.starts += [Start("Git hook", lines, path) for path, text in hooks.items() if (lines := _code_lines(text[:200_000]))]


def _line(lines: list[str], command: str) -> int:
    first = command.splitlines()[0][:30]
    quoted = json.dumps(first, ensure_ascii=False)[1:-1]
    return next((n for n, x in enumerate(lines, 1) if quoted in x or first in x), 1)


# --- what a command runs --------------------------------------------------------------------------------------

INTERPRETER = re.compile(r"(?i)(?:.*[/\\])?(?:node|nodejs|bun|deno|tsx|ts-node|electron|python[\d.]*|pythonw|py|(?:ba|z|da|k)?sh|pwsh|powershell|cmd|perl|ruby|php)(?:\.exe)?$")
PIECE = re.compile(r"(?:\"[^\"]*\"|'[^']*'|[^\s\"'])+")
LOADS = {"-r", "--require", "--import", "--loader", "--experimental-loader", "-file", "-f"}
RUNNERS = re.compile(r"(?i)(?:^|[/.])(?:runpy|pdb|trace|cprofile|profile|coverage|debugpy|ipython|tsx|ts-node|babel-node|vite-node|nodemon|jiti|esno|electron)\b")
COPY = re.compile(r"\b(?:copyFile|cp|rename|copy2?|copytree|move)(?:Sync)?\(\s*[\"'`]([^\"'`\s]{1,300})[\"'`]\s*,\s*[\"'`]([^\"'`\s]{1,300})[\"'`]")
INLINE = {"-e", "-c", "-p", "--eval", "--print", "-command", "/c", "-lc", "-ec"}


def parts_of(command: str) -> list[str]:
    """The single commands of a line. Separators inside quotes do not count."""
    out, last = [], 0
    for m in re.finditer(r"\"[^\"]*\"|'[^']*'|(&&|\|\||[;&|\n])", command):
        if m[1]:
            out.append(command[last:m.start()])
            last = m.end()
    return [x.strip() for x in [*out, command[last:]] if x.strip()][:200]


def _real(repo: Repo, path: str) -> str:
    """Where a link ends, if that is in the repository."""
    for _ in range(10):
        there = os.path.normpath(PurePosixPath(path).parent / (repo.links.get(path) or _as_link(repo, path) or ".")).replace("\\", "/")
        if there not in repo.texts or there == path:
            break
        path = there
    return path


def targets(repo: Repo, s: Start) -> set[str]:
    """Files of the repository that a command runs. Files that it only reads or copies are not meant."""
    folder = PurePosixPath(s.file).parent
    bases = list(dict.fromkeys(["", str(folder), str(folder.parent)]))
    copies: dict[str, str] = {}
    found: set[str] = set()

    def resolve(word: str) -> str | None:
        word = word.replace('"', "").replace("'", "").replace("\\", "/")
        word = re.sub(r"^(?:\$\{?[\w:]+\}?|%\w+%)/", "", word)
        if not word or len(word) > 300 or "://" in word or word.startswith("/") or re.match(r"[A-Za-z]:", word):
            return None
        for base in bases:
            path = os.path.normpath(PurePosixPath(base if base != "." else "") / word).replace("\\", "/").lower()
            path = copies.get(path, path)
            path = "" if path == "." else path
            for p in (path, path + ".js", path + ".cjs", path + ".mjs", f"{path}/index.js".lstrip("/")):
                p = copies.get(p, p)
                if p in repo.names:
                    return _real(repo, repo.names[p])
        return None

    def look(command: str, depth: int) -> None:
        for part in parts_of(command):
            words = [w.strip("()`{}") for w in PIECE.findall(part)[:300]]
            if len(words) == 2 and words[0] == "cd":
                bases[:0] = [str(PurePosixPath(b if b != "." else "") / words[1].strip("\"'")) for b in bases[:3]]
                continue
            while m := re.match(r"(?:npx|bunx|pnpm exec|pnpm dlx|yarn|cross-env|uv run|poetry run)\s+(?:-\S+\s+|[A-Za-z_]\w*=\S+\s+)*", " ".join(words)):
                words = " ".join(words)[m.end():].split(" ")
            while words and (re.fullmatch(r"\w+=.*", words[0]) or words[0] in ("sudo", "env", "exec", "nohup", "start", "call", "&", "!", "if", "then", "do", "time")):
                words = words[1:]
            if not words:
                continue
            program = words[0].strip("\"'")
            if re.fullmatch(r"(?:cp|mv|copy|ren|ln)", program) and len(words) > 2 and (source := resolve(words[-2])):
                copies[os.path.normpath(words[-1].strip("\"'")).replace("\\", "/").lower()] = source.lower()
            if not INTERPRETER.match(program):
                if re.search(r"[/\\]", words[0]) and (hit := resolve(words[0])):
                    found.add(hit)
                continue
            first = True
            for n, w in enumerate(words[1:], 1):
                before = words[n - 1].lower()
                if before in INLINE:
                    code = w[1:-1] if w[:1] in "\"'" else " ".join(words[n:])
                    for a, b in COPY.findall(code):
                        if source := resolve(a):
                            copies[os.path.normpath(b).replace("\\", "/").lower()] = source.lower()
                    code = COPY.sub("", code)
                    found.update(hit for x in re.findall(r"[\"'`]([^\"'`\s]{1,300})[\"'`]", code) if (hit := resolve(x)))
                    if depth < 3:
                        look(code, depth + 1)
                elif before in LOADS and (hit := resolve(w)):
                    found.add(hit)
                elif first and not w.startswith("-") and (hit := resolve(w)):
                    found.add(hit)
                    first = False
                elif first and (before == "-m" and "py" in program.lower() or not w.startswith("-") and re.search(r"(?i)node_modules/|\.(?:[cm]?[jt]s|py)$", w)) and not RUNNERS.search(w):
                    first = False  # a module or a script that is not here: what follows is its input
    look(s.command, 0)
    return found


def inside_packages(repo: Repo) -> None:
    """Folders of installed packages are skipped, but not a file in them that a command starts."""
    root = repo.root.resolve()
    for s in repo.starts:
        for word in islice((w for w in PIECE.findall(s.command) if len(w) <= 300), 300):
            path = re.sub(r"^(?:\$\{?[\w:]+\}?/|\./)", "", word.strip("\"'").replace("\\", "/"))
            if not re.match(r"(?:[\w.@-]+/){0,20}(?:node_modules|\.?venv|\.tox|__pycache__)/[\w.@/-]+$", path):
                continue
            p = root / path
            if p.is_file() and p.resolve().is_relative_to(root) and p.stat().st_size < 1_000_000 and b"\0" not in (raw := p.read_bytes()):
                repo.names[path.lower()], repo.texts[path], repo.sizes[path] = path, raw.decode("utf-8", "replace"), len(raw)
