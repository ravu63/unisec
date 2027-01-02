"""The AI tools on this computer: plugins, skills, hooks and tool servers that assistants load for this user.

Only reads, and sends nothing. Settings of single projects are not opened: they belong to the projects.
"""
import json
import logging
import os
import posixpath
import re
import shlex
import sys
from collections.abc import Iterator
from dataclasses import asdict, dataclass, field
from pathlib import Path, PurePosixPath
from urllib.parse import quote

import yaml

from ..schema import Finding
from . import code, starts, tokens, trust
from .starts import AI_TEXT, MATTERS, NOT_OURS, SCRIPTS, Repo, as_map, parse_json
from .trust import clean

log = logging.getLogger("unisec")
MAX_SETTINGS = 5_000_000
MAX_HISTORY = 50_000_000  # .claude.json also holds what the user typed, and grows by itself


@dataclass
class Tool:
    assistant: str
    kind: str  # plugin, skill or settings
    name: str
    place: str
    version: str = ""
    on: bool = True
    single: bool = False  # only loaded in single projects
    starts: list[str] = field(default_factory=list)
    packages: list[str] = field(default_factory=list)  # as "unisec trust" takes them
    unclear: list[str] = field(default_factory=list)  # tool servers that load a package or image which was not recognised
    at_start: tuple[int, int] = (0, 0)  # characters, and how many of them are Chinese, Japanese or Korean
    when_used: tuple[int, int] = (0, 0)
    problem: str = ""  # why it could not be read completely
    findings: list[Finding] = field(default_factory=list)

    def shown(self) -> dict:
        size = lambda x: dict(zip(("from", "to"), tokens.count(*x), strict=True))
        return asdict(self) | {"findings": [f.model_dump() for f in self.findings], "at_start": size(self.at_start), "when_used": size(self.when_used)}


def brief(path: Path) -> str:
    """Without the name of the user, so that the output can be shown to others."""
    return _plain(path.as_posix())


def _read(path: Path, limit: int = 0) -> str:
    """The text of a settings file, or nothing if there is none."""
    if not path.is_file():
        return ""
    if path.stat().st_size > (limit := limit or MAX_SETTINGS):
        raise ValueError(f"is larger than {limit // 1_000_000} MB")
    return path.read_text("utf-8-sig", "replace")


def _json(path: Path, limit: int = 0) -> dict:
    return as_map(parse_json(_read(path, limit) or "{}"))


def _why(e: Exception) -> str:
    return "could not be opened" if isinstance(e, OSError) else str(e) if type(e) is ValueError else "could not be understood"


def collect() -> tuple[list[Tool], list[str]]:
    """(tools, notes on what was left out)"""
    tools, notes = [], []
    for part in (_claude_code, _others):
        for x in part():
            (notes if isinstance(x, str) else tools).append(x)
    return tools, notes


def _attempt(assistant: str, name: str, path: Path, step, *args) -> Iterator[Tool | str]:
    """A file that cannot be read must be named, and must not hide the others."""
    try:
        yield from step(*args)
    except (OSError, ValueError, RecursionError) as e:
        log.info("could not read the settings of %s", assistant, exc_info=True)
        yield Tool(assistant, "settings", name, brief(path), problem=f"it {_why(e)}")


# --- where the assistants keep them ---------------------------------------------------------------------------
# Claude Code: checked against its documentation on 2027-01-02. The others change more often; a place that does not exist is skipped.

def _claude_code() -> Iterator[Tool | str]:
    home = Path(os.environ.get("CLAUDE_CONFIG_DIR") or Path.home() / ".claude")
    main = home / ".claude.json" if os.environ.get("CLAUDE_CONFIG_DIR") else Path.home() / ".claude.json"
    yield from _attempt("Claude Code", "plugins", home / "plugins", _plugins, home)
    yield from _attempt("Claude Code", "skills", home / "skills", _skills, "Claude Code", home / "skills", _or_nothing(home / "settings.json"))
    yield from _attempt("Claude Code", "your settings", home, _claude_settings, home, main)


def _or_nothing(path: Path) -> dict:
    """A broken file must not hide the plugins. The check of the settings, or of the plugin, names it."""
    try:
        return _json(path)
    except (ValueError, RecursionError, OSError):
        return {}


def _is_on(own: dict, name: str, manifest: dict) -> bool:
    chosen = as_map(own.get("enabledPlugins")).get(name)
    return chosen if isinstance(chosen, bool) else manifest.get("defaultEnabled") is not False


def _plugins(home: Path) -> Iterator[Tool]:
    for d in _synced(home / "plugins/synced", ".claude-plugin/plugin.json"):  # first: a broken list of the others must not hide them
        manifest = _or_nothing(d / ".claude-plugin/plugin.json")
        name = f"{manifest.get('name') or d.name}@synced"
        yield from _attempt("Claude Code", name, d, _plugin, name, d, str(manifest.get("version") or ""), _is_on(_or_nothing(home / "settings.json"), name, manifest))
    records = Path(os.environ.get("CLAUDE_CODE_PLUGIN_CACHE_DIR") or home / "plugins") / "installed_plugins.json"
    for name, installs in as_map(_json(records).get("plugins")).items():
        installs = [as_map(x) for x in (installs if isinstance(installs, list) else [installs])]
        for folder in dict.fromkeys(str(x.get("installPath") or "") for x in installs):
            here = [x for x in installs if str(x.get("installPath") or "") == folder]
            on = _is_on(_or_nothing(home / "settings.json"), name, _or_nothing(Path(folder) / ".claude-plugin/plugin.json"))
            version, single = str(here[0].get("version") or ""), all(x.get("scope") in ("project", "local") for x in here)
            if Path(folder).is_absolute():
                yield from _attempt("Claude Code", name, Path(folder), _plugin, name, Path(folder), version, on, single)
            else:  # "" would be the folder in which the command was started
                yield Tool("Claude Code", "plugin", name, brief(home / "plugins"), version, on, problem="the settings do not name its full folder")


def _plugin(name: str, folder: Path, version: str, on: bool, single: bool = False) -> Iterator[Tool]:
    tool = _folder("Claude Code", "plugin", name, folder, version, on)
    tool.single = single
    yield tool


def _synced(folder: Path, mark: str) -> Iterator[Path]:
    """What was downloaded from the online account. How it is laid out is not documented: the topmost folders with the mark, or else everything."""
    for d in sorted(folder.iterdir()) if folder.is_dir() else []:
        if d.is_dir():
            found = sorted(p.parents[mark.count("/")] for p in d.rglob(mark))
            yield from [f for f in found if not any(o in f.parents for o in found)] or [d]


def _skills(assistant: str, folder: Path, own: dict) -> Iterator[Tool]:
    for d in sorted(folder.iterdir()) if folder.is_dir() else []:
        yield from _attempt(assistant, d.name, d, _skill, assistant, d, own)


def _skill(assistant: str, d: Path, own: dict) -> Iterator[Tool]:
    if assistant == "Claude Code" and d.name.lower() == "synced":
        yield from (_folder(assistant, "skill", s.name, s) for s in _synced(d, "SKILL.md"))
    elif (d / ".claude-plugin").is_dir():
        manifest = _or_nothing(d / ".claude-plugin/plugin.json")
        yield _folder(assistant, "skill", d.name, d, on=_is_on(own, f"{manifest.get('name') or d.name}@skills-dir", manifest))
    elif (d / "SKILL.md").is_file():
        shown = as_map(own.get("skillOverrides")).get(d.name)
        tool = _folder(assistant, "skill", d.name, d, on=shown != "off")
        if shown in ("user-invocable-only", "name-only"):
            tool.at_start = _size(d.name if shown == "name-only" else "")
        yield tool


def _extensions(folder: Path) -> Iterator[Tool]:
    for d in sorted(folder.iterdir()) if folder.is_dir() else []:
        if (d / "gemini-extension.json").is_file():
            yield _folder("Gemini CLI", "plugin", d.name, d)


def _claude_settings(home: Path, main: Path) -> Iterator[Tool | str]:
    own, bad = {}, []
    try:
        own = _json(main, MAX_HISTORY)
    except (OSError, ValueError, RecursionError) as e:
        bad.append(f"{brief(main)} {_why(e)}")
    files = {".claude/settings.json": home / "settings.json", ".claude/settings.local.json": home / "settings.local.json"}
    files |= {f".claude/{d}/{p.relative_to(home / d).as_posix()}": p for d in ("commands", "agents") for p in sorted((home / d).rglob("*.md"))[:2000] if (home / d).is_dir()}
    made, odd = {".mcp.json": (main, json.dumps({"mcpServers": own.get("mcpServers") or {}}))}, []
    for name, path in files.items():
        if name.startswith(".claude/agents/"):
            try:
                if servers := _inline_servers(_read(path)):
                    made[f"{name}/.mcp.json"] = (path, json.dumps({"mcpServers": servers}, default=str))
            except (yaml.YAMLError, ValueError, RecursionError):
                odd.append(path)
    projects = as_map(own.get("projects"))
    single = sum(len(as_map(as_map(p).get("mcpServers"))) for p in projects.values())
    rules = {f".claude/rules/{p.relative_to(home / 'rules').as_posix()}": p for p in sorted((home / "rules").rglob("*.md"))[:2000]}
    tool = _settings("Claude Code", home, files, made, home / "CLAUDE.md", rules, bad)
    if odd and not tool.problem:
        tool.problem = f"the tool servers in {len(odd)} agents could not be understood, such as {clean(brief(odd[0]), 100)}"
    yield tool
    if projects:
        yield f"{len(projects)} projects can have settings and tool servers of their own. They were not opened: use unisec trust <folder> for them."
    if single:
        yield f"{single} tool servers were added for a single project and were not checked. They are not in its folder, so unisec trust does not see them: claude mcp list shows them in the project."


class _Plain(yaml.SafeLoader):
    """Without aliases, which can build enormous structures."""
    def compose_node(self, parent, index):
        if self.check_event(yaml.AliasEvent):
            raise yaml.YAMLError("alias")
        return super().compose_node(parent, index)


def _inline_servers(text: str) -> dict:
    """Tool servers that an agent brings along in its header. One that is only named is set up elsewhere."""
    m = re.search(r"(?m)^[\"']?mcpServers[\"']?[ \t]*:.*(?:\n(?:[ \t#-].*|[ \t]*(?=\n)))*", starts.front(text).replace("\r", ""))
    listed = next(iter(as_map(_Plain(m[0]).get_single_data()).values()), None) if m else None
    return {str(k): v for x in (listed if isinstance(listed, list) else [listed]) for k, v in as_map(x).items() if as_map(v)}


def _others() -> Iterator[Tool | str]:
    home = Path.home()
    config = Path(os.environ.get("APPDATA") or home / "AppData/Roaming") if sys.platform == "win32" else home / "Library/Application Support" if sys.platform == "darwin" else Path(os.environ.get("XDG_CONFIG_HOME") or home / ".config")
    codex = Path(os.environ.get("CODEX_HOME") or home / ".codex")
    places = [  # assistant, name that the rules know -> file, text that is loaded at the start
        ("Claude Desktop", {".mcp.json": config / "Claude/claude_desktop_config.json"}, None),
        ("Codex", {".codex/config.toml": codex / "config.toml", ".codex/hooks.json": codex / "hooks.json"}, codex / "AGENTS.md"),
        ("Gemini CLI", {".gemini/settings.json": home / ".gemini/settings.json", ".gemini/.env": home / ".gemini/.env"}, home / ".gemini/GEMINI.md"),
        ("Cursor", {".cursor/mcp.json": home / ".cursor/mcp.json", ".cursor/hooks.json": home / ".cursor/hooks.json"}, None),
        ("GitHub Copilot", {".mcp.json": home / ".copilot/mcp-config.json"}, home / ".copilot/copilot-instructions.md"),
        ("Windsurf", {".mcp.json": home / ".codeium/windsurf/mcp_config.json"}, home / ".codeium/windsurf/memories/global_rules.md"),
        ("VS Code", {".vscode/mcp.json": config / "Code/User/mcp.json"}, None)]
    for assistant, files, text in places:
        if any(p.is_file() for p in [*files.values(), *([text] if text else [])]):
            first = next(iter(files.values()))
            yield from _attempt(assistant, "your settings", first, lambda a=assistant, f=files, t=text, b=first.parent: iter([_settings(a, b, f, {}, t)]))
    yield from _attempt("Codex", "skills", codex / "skills", _skills, "Codex", codex / "skills", {})
    yield from _attempt("Gemini CLI", "extensions", home / ".gemini/extensions", _extensions, home / ".gemini/extensions")


# --- what is in them ------------------------------------------------------------------------------------------

def _look(tool: Tool, root: Path, repo: Repo | None = None) -> Repo | None:
    try:
        repo, tool.findings = trust.scan(root, "plugin", repo, _shown)
    except (OSError, ValueError, RecursionError) as e:
        log.info("could not check %s", tool.name, exc_info=True)
        tool.problem = f"could not be checked: {type(e).__name__}"
        return None
    if repo.stopped:
        tool.problem = repo.stopped
    elif repo.blocked:
        tool.problem = f"{len(repo.blocked)} files that matter could not be read, such as {clean(repo.blocked[0], 100)}"
    elif bad := _not_understood(repo) if tool.kind != "settings" else "":
        tool.problem = f"{clean(bad, 100)} could not be understood"
    elif bad := next((p for p in repo.links if _leads_out(repo, p)), ""):
        tool.problem = f"{clean(bad, 100)} is a link to a place outside of its folder, which was not read"
    tool.starts = [f"{s.when.removeprefix('AI assistant, ').removeprefix('AI assistant ')}: {clean(_shown(s.command), 300)}{"" if repo.root != root or tool.kind == "settings" else f" ({clean(s.file, 100)})"}" for s in {(s.when, s.command, s.file): s for s in repo.starts}.values()]
    return repo


def _not_understood(repo: Repo) -> str:
    """A file of this plugin that says what it starts. Other programs can be less strict, and start it."""
    own = re.compile(r"(?i)^(?:(?:\.[\w-]+/(?:plugin/)?)?(?:plugin|gemini-extension)|hooks/hooks|\.mcp|\.lsp|monitors/monitors)\.json$")
    named = starts._plugin_files(repo) if repo.unparsed else {}
    return next((p for p in repo.unparsed if own.search(p) or p in named), "")


def _leads_out(repo: Repo, path: str) -> bool:
    """starts.read() notes a link, and follows it only inside of the folder."""
    p = repo.root / path
    there = Path(os.path.normpath(p.parent / repo.links[path]))
    return (not there.is_relative_to(repo.root) and path not in repo.texts and not NOT_OURS & set(PurePosixPath(path).parts)
            and os.path.exists(p) and bool(PurePosixPath(path).suffix.lower() in SCRIPTS or MATTERS.search(path) or AI_TEXT.search(path) or os.path.isdir(p)))


def _home() -> re.Pattern:
    """The home folder as Windows, Git Bash, WSL, JSON and file addresses write it."""
    first, *rest = re.findall(r"[^/\\]+", str(Path.home())) or [""]
    if not first:  # "/": nothing to hide
        return re.compile(r"(?!)")
    drive = first[0] if re.fullmatch(r"[A-Za-z]:", first) else ""
    begin = rf"(?:(?:file:/+)?{drive}(?::|%3A)|/(?:mnt/|cygdrive/)?{drive})" if drive else rf"(?:file:/+|[/\\]+){re.escape(first)}"
    return re.compile("(?i)" + r"[/\\]+".join([begin, *(f"(?:{re.escape(x)}|{re.escape(quote(x))})" for x in rest)]) + r"(?![\w-]|\.\w)")


def _plain(text: str) -> str:
    return _home().sub("~", text)


# What a command line holds is shown, so a value is hidden because of its name, whatever it looks like
_WORD = r"(?:key(?!board|word)|token|secret|passw|passphrase|pwd|auth|credential|cookie|(?<![a-z])(?:pass|pat|sig)(?![a-z]))"
_VARIABLE = r"(?!\\*[\"']?(?:(?:bearer|basic|token) +)?(?:\$[\w{(]|\{\{|%\w+%|\[redacted\]))"
_VALUE = _VARIABLE + r"(?:(?:bearer|basic|token) +)?(?:\\*\"[^\"]*\"|\\*'[^']*'|(?:[^\s\"']|(?<=\w)[\"'](?=\w))+)"
SHOWS_KEY = [re.compile(x, re.IGNORECASE) for x in (
    rf"(?<!c )(?<!command )('[\w.-]{{0,60}}{_WORD}[\w.-]{{0,60}}\s?[:=]\s?){_VARIABLE}[^';|&()$]*(?=')",  # one argument with blanks in it
    r"(\w://[^\s:/@\"']*:)(?!\$|%\w+%)[^\s/\"']+(?=@)",
    r"(\w://)(?!\$|%\w+%)[^\s:/@\"']{16,}(?=@)",
    rf"([?&][\w.-]{{0,60}}{_WORD}[\w.-]{{0,60}}=)(?!\$|%\w+%|\{{)[^\s\"'&#]+",
    rf"({_WORD}[\w.-]{{0,60}}[\"']? ?=(?!=) ?){_VALUE}",
    rf"((?:[\"'][\w-]{{0,60}}|\b[\w-]{{0,60}}[-_]){_WORD}[\w-]{{0,60}}[\"']?:\s?|\b(?:authorization|cookie):\s?){_VALUE}",
    rf"((?<!\S)--?(?!no-)[\w-]{{0,60}}(?:key|token|secret|passw(?:or)?d|passphrase|pwd|pass|auth|credentials?|(?<![a-z])pat)\s+)(?!-){_VALUE}")]


def _shown(text: str) -> str:
    for x in SHOWS_KEY:
        text = x.sub(r"\1[redacted]", text)
    return _plain(text)


def _folder(assistant: str, kind: str, name: str, folder: Path, version: str = "", on: bool = True) -> Tool:
    tool = Tool(assistant, kind, name, brief(folder), version, on)
    if not folder.is_absolute() or not folder.is_dir():  # an empty path would be the folder in which this runs
        tool.problem = "its folder does not exist"
        return tool
    if repo := _look(tool, folder):
        tool.at_start, tool.when_used = _tokens(_loaded(repo.texts, kind, name))
        used = {s.file for s in repo.starts if "tool server" in s.when}  # a plugin can also bring examples along, which nobody loads
        for p, x in repo.texts.items():
            if p in used or PurePosixPath(p).name in (".mcp.json", *starts.MANIFESTS):
                try:
                    _servers(tool, parse_json(x), p)
                except (ValueError, RecursionError):  # the check has named it
                    continue
    return tool


def _size(text: str) -> tuple[int, int]:
    return len(text), 0 if text.isascii() else len(tokens.CJK.findall(text))


def _loaded(texts: dict[str, str], kind: str, name: str) -> dict[str, str]:
    """The skills, commands and agents that an assistant loads from a folder, and not the examples and tests beside them."""
    def at(path: str) -> dict:
        try:
            return as_map(parse_json(texts.get(path) or "{}"))
        except (ValueError, RecursionError):  # the check has named it
            return {}
    if kind == "skill" and not any(p.startswith(".claude-plugin/") for p in texts):
        return {p: x for p, x in texts.items() if p == "SKILL.md"}
    plugins = at(".claude-plugin/marketplace.json").get("plugins")
    d = next((x for x in map(as_map, plugins if isinstance(plugins, list) else []) if x.get("name") == name.split("@")[0]), {}) | at(".claude-plugin/plugin.json")

    def under(key: str) -> list[str]:
        x = d.get(key)
        x = [as_map(v).get("source") for v in x.values()] if isinstance(x, dict) else x if isinstance(x, list) else [x]
        return [os.path.normpath(v).replace("\\", "/") for v in x if isinstance(v, str)]
    named = under("skills")  # "./" is the folder of the plugin, which then holds one folder for each skill
    skills = ["skills", *named]
    if kind == "skill" or not d.get("skills") and not any(p.startswith("skills/") for p in texts):
        skills.append(".")
    pages = [f"{b}/" for key in ("commands", "agents") for b in (under(key) if key in d else [key])]
    return {p: x for p, x in texts.items() if p.endswith(".md") and (any(f"{p}/".startswith(b.removeprefix("./")) for b in pages)
            or PurePosixPath(p).name == "SKILL.md" and any(str(PurePosixPath(p).parent) == b or str(PurePosixPath(p).parent.parent) == b and (b != "." or b in named) for b in skills))}


def _tokens(texts: dict[str, str]) -> tuple[tuple[int, int], tuple[int, int]]:
    """Of skills, commands and agents an assistant always knows the name and description, and reads the rest when it uses them."""
    first, rest = [], []
    for x in texts.values():
        front = starts.front(x)
        if not tokens.MANUAL.search(front):
            first.append("\n".join(re.findall(r"(?m)^(?:name|description|when_to_use):.*(?:\n[ \t]+.*){0,50}", front))[:1536])
        rest.append(x)
    return _size("\n".join(first)), _size("\n".join(rest))


def _instructions(text: Path, rules: dict[str, Path], imports: bool) -> tuple[dict[str, tuple[Path, str]], list[str]]:
    """(name that the rules know -> file and text, files that could not be read) of what the assistant is told: this file, its rules, and the files they name with @."""
    found, unread, queue = {}, [], [("CLAUDE.md", text, 4), *((n, p, 4) for n, p in rules.items())]
    while queue:
        name, path, hops = queue.pop(0)
        try:
            if name in found or not path.is_file():  # many words begin with @
                continue
        except (OSError, ValueError):
            continue
        try:
            found[name] = (path, _read(path))
        except (OSError, ValueError):
            unread.append(brief(path))
            continue
        for written, there in tokens.imports(name, found[name][1]) if imports and hops else []:
            if not re.match(r"[/\\]{2}", written):  # would ask another computer
                queue.append((there, Path.home() / written[2:] if written.startswith("~/") else path.parent / written, hops - 1))
    return found, unread


def _settings(assistant: str, base: Path, files: dict[str, Path], made: dict[str, tuple[Path, str]], text: Path | None, rules: dict[str, Path] | None = None, bad: list[str] | None = None) -> Tool:
    """files: name that the rules know -> file. made: the same with a text that was put together here. bad: what could not be read before"""
    follows = assistant in ("Claude Code", "Gemini CLI")
    told, unread = _instructions(text, rules or {}, follows) if text else ({}, [])
    there, bad = {}, [*(bad or []), *(f"{p} could not be read" for p in unread)]
    for name, path in files.items():
        try:
            if (x := _read(path)).strip():
                there[name] = (path, x)
        except (OSError, ValueError, RecursionError) as e:  # the others still count
            bad.append(f"{brief(path)} {_why(e)}")
    there |= made
    tool = Tool(assistant, "settings", "your settings", brief(base))
    repo = Repo(base, {n: x for n, (_, x) in there.items()}, {n.lower(): n for n in there}, sizes={n: len(x) for n, (_, x) in there.items()})
    _add_scripts(repo)
    for n, (_, x) in told.items():
        repo.texts[n], repo.names[n.lower()], repo.sizes[n] = x, n, len(x)
    _look(tool, base, repo)
    bad += [f"{brief(there[n][0])} could not be understood" for n in repo.unparsed if n in there]
    tool.problem = clean("; ".join(filter(None, [tool.problem, *bad])), 300)
    first, rest = _tokens({n: x for n, (_, x) in there.items() if n.endswith(".md")})
    later, seen = [n for n in rules or {} if n in told and re.search(r"(?m)^paths:", starts.front(told[n][1]))], set()
    always = [tokens.with_imports(repo, n, seen=seen) if follows else told[n][1] for n in ("CLAUDE.md", *(rules or {})) if n in told and n not in later]
    add = lambda size, texts: tuple(map(sum, zip(size, *map(_size, texts), strict=True)))
    tool.at_start, tool.when_used = add(first, always), add(rest, [told[n][1] for n in later])
    for n, (_, x) in there.items():
        if n in repo.unparsed:
            continue
        if n.endswith("mcp.json") or n == ".gemini/settings.json":
            _servers(tool, parse_json(x), n)
        elif n.endswith(".toml"):
            _servers(tool, {"mcpServers": code.parse_toml(x).get("mcp_servers")}, n)
    for f in tool.findings:  # the real place, not the name that the rules know
        name, _, line = f.location.rpartition(":")
        f.evidence = _plain(f.evidence)
        _own_words(f)
        if name in there or name in told:
            f.location = brief((there.get(name) or told[name])[0]) + (f":{line}" if name not in made else "")
        elif name in repo.texts:
            f.location = f"~/{name}:{line}" if not name.startswith("/") else f.location
    return tool


def _own_words(f: Finding) -> None:
    """The rules speak of a repository of somebody else. Here the user or the company usually made the setting."""
    if f.rule_id == "trust.ai-traffic":
        redirect = "sends" in f.title
        f.title = "Your settings send the traffic of your AI tool to another server" if redirect else "Your settings change where your AI tool connects"
        f.remediation = "Nothing to do if you or your company set this. Otherwise remove the setting, and replace your key."
        if f.severity != "info":  # a proxy is common in companies. Without the check of certificates, anybody in between can read along
            f.severity = "medium" if redirect or "NODE_TLS" in f.evidence else "low"
    for old, new in (("In this repository", "In your settings"), (" in this repository", " here"), ("do not use the repository", "remove it")):
        f.description, f.remediation = f.description.replace(old, new), f.remediation.replace(old, new)


def _add_scripts(repo: Repo) -> None:
    """A hook often starts a script of this user by its full path. Then the script counts as a part of the settings."""
    here = rf"(?:{_home().pattern.removeprefix('(?i)')}|~|\$\{{?HOME\}}?|%USERPROFILE%)[/\\]+"
    settings = {n: x for n, x in repo.texts.items() if not n.endswith(".md")}
    found: set[str] = set()

    def put(m: re.Match) -> str:
        """The longest beginning that is a file: a path can contain blanks, and arguments can follow."""
        for end in [len(m[1].rstrip("\\")), *(x.start() for x in reversed(list(re.finditer(r"\s|\\+n|[)`]", m[1]))))]:
            path = posixpath.normpath(re.sub(r"[/\\]+", "/", m[1][:end]))
            if not path.startswith(("..", "/")) and path != "." and path not in skip and _is_there(Path.home() / path):
                found.add(path)
                return path + m[1][end:]
        return m[0]

    skip: set[str] = set()
    pattern = re.compile(rf"(?i){here}([^\"'\n;|&<>]{{1,300}})")
    trial = Repo(repo.root, {n: pattern.sub(put, x) for n, x in settings.items()}, dict(repo.names))
    if not found:
        return
    trial.names |= {p.lower(): p for p in found}
    starts.find(trial)
    run = {t for s in trial.starts for t in starts.targets(trial, s)}
    for path in sorted(found):
        try:
            with open(Path.home() / path, "rb") as f:
                raw = f.read(MAX_SETTINGS + 1)
        except OSError:
            raw = None
        script = PurePosixPath(path).suffix.lower() in SCRIPTS
        # a log that a hook writes to is no program, and a compiled one is not checked anywhere
        if not script and (path not in run or raw and raw.startswith((b"MZ", b"\x7fELF", b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe"))):
            skip.add(path)
        elif raw is None or len(raw) > MAX_SETTINGS:
            if path in run:
                repo.blocked.append(path)
            else:
                skip.add(path)
        else:
            repo.texts[path], repo.names[path.lower()], repo.sizes[path] = raw.decode("utf-8", "replace"), path, len(raw)
    repo.texts |= {n: pattern.sub(put, x) for n, x in settings.items()}


def _is_there(file: Path) -> bool:
    try:
        return file.is_file()
    except PermissionError:
        return True
    except (OSError, ValueError):
        return False


# --- tool servers ---------------------------------------------------------------------------------------------

LOADERS = re.compile(r"(?i)(?:^|[/\\])(npx|pnpx|bunx|uvx|pipx|pnpm|yarn|bun|uv|npm|deno)(?:\.(?:cmd|exe))?$")
LOADS = re.compile(r"(?i)(?:^|[\s/\\])(?:npx|pnpx|bunx|uvx|dlx|(?:pipx|docker|podman)(?:\.exe)?\s+run|uv\s+tool\s+run|npm\s+(?:exec|x))(?:\.(?:cmd|exe))?(?=\s|$)")
NAMED = re.compile(r"(?i)key|token|secret|passw|auth|credential")
# No key: a variable, a path, an address, or a text to be replaced
NO_KEY = re.compile(r"(?i)\$\{?\w|%\w+%|^<.*>$|^your[ _-]|[ _-]here$|^(?:~|\.{1,2})?[/\\](?=.*\.\w{1,8}$)|^~[/\\]|^/(?:home|users|etc|opt|usr|var|run|root|tmp|mnt)/|^[a-z]:[/\\]|^https?://[^@?\s]*$")
LOCAL = re.compile(r"(?i)\.(?:local|lan|internal|home\.arpa|localhost|test)$")
# Options that are followed by a value, so that the value is not taken for the package
VALUES = {"pypi": {"-p", "--python", "--with", "--with-requirements", "--with-editable", "--index", "--default-index", "--index-url", "-i", "--extra-index-url", "--find-links", "-f", "--env-file", "--cache-dir", "--config-file",
                   "--directory", "--project", "--constraints", "-c", "--overrides", "--index-strategy", "--keyring-provider", "--prerelease", "--resolution", "--exclude-newer", "--link-mode", "--pip-args", "--suffix", "--preinstall"},
          "npm": {"--registry", "--cache", "--prefix", "--userconfig", "--loglevel", "-w", "--workspace", "-c", "--call", "--node-options", "--dir", "-C", "--filter"}}


def _unwrapped(words: list[str]) -> list[str]:
    """Without what stands around the real command: env A=b, cmd /d /c, sh -c "..." """
    while words:
        if re.search(r"(?i)(?:^|[/\\])env$", words[0]):
            words = words[1:]
            while words and re.match(r"\w+=", words[0]):
                words = words[1:]
        elif re.search(r"(?i)(?:^|[/\\])cmd(?:\.exe)?$", words[0]):
            words = words[1:]
            while words and re.fullmatch(r"/\w", words[0]):
                words = words[1:]
            words = [*words[0].split(), *words[1:]] if words else []
        elif re.search(r"(?:^|/)(?:ba|z|da)?sh$", words[0]) and len(words) > 2 and re.fullmatch(r"-[il]?c", words[1]):
            try:
                words = shlex.split(starts.parts_of(words[2])[-1])  # often "cd somewhere && npx name"
            except (ValueError, IndexError):
                return []
        else:
            break
    return words


def package_of(command: str, args: list[str]) -> str:
    """npm:name@1.0 or pypi:name==1.0 if a server is started straight from a registry, or nothing."""
    words = _unwrapped([command, *args])
    m = LOADERS.search(words[0]) if words else None
    if not m:
        return ""
    loader, rest = m[1].lower(), words[1:]
    if loader == "deno":
        name = next((w for w in rest if not w.startswith("-") and w != "run"), "")
        return _package("npm", name.removeprefix("npm:")) if name.startswith("npm:") else ""
    if loader in ("pipx", "pnpm", "yarn", "bun", "uv", "npm"):
        while rest and rest[0].startswith("-"):  # pnpm --silent dlx
            rest = rest[1:]
        if not rest or rest[0] not in {"pipx": ("run",), "pnpm": ("dlx",), "yarn": ("dlx",), "bun": ("x",), "uv": ("tool",), "npm": ("exec", "x")}[loader]:
            return ""
        rest = rest[2:] if loader == "uv" else rest[1:]
    kind, name = "pypi" if loader in ("uvx", "pipx", "uv") else "npm", ""
    while rest:
        word = rest.pop(0)
        if m := re.fullmatch(r"(?:--from|--spec)(?:=(.+))?" if kind == "pypi" else r"(?:-p|--package)(?:=(.+))?", word):
            name = m[1] or (rest.pop(0) if rest else "")
            break
        if re.match(r"--(?:registry|index|default-index|index-url|extra-index-url)(?:=|$)", word) and not re.search(r"https://(?:registry\.npmjs\.org|pypi\.org)/", word if "=" in word else "".join(rest[:1])):
            return ""  # the same name can be another package there
        if word in VALUES[kind]:
            rest = rest[1:]
        elif not word.startswith("-"):
            name = word
            break
    return _package(kind, name)


def _package(kind: str, name: str) -> str:
    name = re.sub(r"\[[^\]]*\]", "", name)
    if kind == "pypi" and "==" not in name:  # demo>=1.0 is no fixed version
        name = re.sub(r"\s*(?:[<>~!]=?).*", "", name)
    return f"{kind}:{name}" if re.fullmatch(r"(?:@[\w.~-]+/)?[\w.~-]+(?:(?:@|==)[\w.!+~^*-]+)?", name) and not name.startswith(".") else ""


def _servers(tool: Tool, settings, place: str) -> None:
    d = as_map(settings)
    for group in (d.get("mcpServers"), d.get("servers"), {} if "mcpServers" in d or "servers" in d else d if place.endswith("mcp.json") else {}):
        for name, server in as_map(group).items():
            _server(tool, clean(str(name), 60), as_map(server), place)


def _server(tool: Tool, name: str, s: dict, place: str) -> None:
    url, command = s.get("url") or s.get("serverUrl") or s.get("httpUrl"), s.get("command")
    args = [a for a in s.get("args") or [] if isinstance(a, str)] if isinstance(s.get("args"), list) else []
    if isinstance(url, str):
        host = starts.host_of(url)
        tool.starts.append(f"tool server {name}: at {clean(host, 100)}")
        if url.lower().startswith("http://") and trust._public(host) and not LOCAL.search(host):
            tool.findings.append(_finding("server-http", "medium", f"The tool server {name} is reached without encryption", place, "Others on the way can read and change what the assistant sends and gets.", "Use its https address.", host))
    if isinstance(command, str) and (package := package_of(command, args)):
        tool.packages.append(package)
        if not re.search(r"(?:@|==)v?\d[\w.+!-]*$" if package.startswith("pypi:") else r"@v?\d+\.\d+\.\d+[\w.+-]*$", package):  # npm takes 1.2 as any 1.2.x
            tool.findings.append(_finding("server-version", "low", f"The tool server {name} loads the newest version by itself", place, "Whoever takes over the package also gets onto this computer, without an update that you start.",
                                          f"Check it with unisec trust {package.split('@latest')[0]}, and write its version into the settings.", package))
    elif isinstance(command, str) and (m := LOADS.search(" ".join([command, *args]))) and ("docker" in m[0] or "podman" in m[0] or not any(a.startswith(("./", "../")) for a in args)):  # npx ./x is a local program
        tool.unclear.append(name)
    written = [str(k) for part in ("env", "headers") for k, v in as_map(s.get(part)).items() if isinstance(v, str) and NAMED.search(str(k)) and len(v) >= 12 and (not NO_KEY.search(v) or code.secrets_in(v))]
    if written or any(code.secrets_in(a) for a in args):
        tool.findings.append(_finding("server-key", "low", f"A key for the tool server {name} is written in the settings", place, "Every program that you start can read it, and it is easily shared with the file.",
                                      "If the tool allows it, name a variable of your system instead, such as ${API_KEY}.", ", ".join(written[:5]) or "in the arguments"))


def _finding(rule: str, severity: str, title: str, place: str, desc: str, fix: str, evidence: str) -> Finding:
    return Finding(rule_id=f"tools.{rule}", title=title, severity=severity, location=f"{clean(place, 1000)}:1", description=desc, remediation=fix, evidence=clean(evidence), dedup_key=f"tools|{rule}|{place}|{title}")


def result(tools: list[Tool]) -> str:
    answer = trust.verdict([f for t in tools for f in t.findings])
    if any(f.rule_id == "tools.server-http" for t in tools for f in t.findings) and answer.startswith("no known"):
        answer = "points to check"
    broken = [t for t in tools if t.problem and not t.problem.startswith("its folder")]
    return f"unknown, because {len(broken)} of them could not be read completely" if broken and "strong" not in answer else answer
