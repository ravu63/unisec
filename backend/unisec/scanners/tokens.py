"""How many tokens AI coding tools would load from a repository, and settings that waste them. All numbers are estimates."""
import os
import re
import zlib
from collections.abc import Iterator
from pathlib import PurePosixPath

from ..schema import CheckSkipped, Finding
from .starts import AI_TEXT, Repo, as_map, front, parse_json

IMPORT = re.compile(r"(?<![\w`])@((?:\\ |[^\s`]){1,300})")
CJK = re.compile("[\u3040-\u30ff\u3400-\u9fff\uac00-\ud7af]")
COMMENT = re.compile(r"<!--(?:[^-]|-(?!->))*+(?:-->|\Z)")
FENCE = re.compile(r"(?ms)^[ \t]*(```|~~~).*?^[ \t]*\1")
AI_PACKAGES = {"openai", "anthropic", "@anthropic-ai/sdk", "google-genai", "@google/genai", "mistralai", "litellm"}
MANUAL = re.compile(r"(?mi)^disable-model-invocation:\s*[\"']?(?:true|yes|on|1)\b")  # only the user starts it
SAMPLE = re.compile(r"(?i)(?:^|/)(?:tests?|testdata|fixtures?|examples?|samples?|docs?|vendor)/")


def count(chars: int, cjk: int) -> tuple[int, int]:
    """English and code have about 2.7 to 4 characters for each token, Chinese, Japanese and Korean far fewer."""
    return round((chars - cjk) / 4 + cjk * 0.4), round((chars - cjk) / 2.7 + cjk)


def about(size: str | tuple[int, int]) -> str:
    low, high = (float(f"{n:.2g}") for n in count(*((len(size), len(CJK.findall(size))) if isinstance(size, str) else size)))
    return f"{low:,.0f} to {high:,.0f}" if high else "0"


def imports(path: str, text: str) -> list[tuple[str, str]]:
    """Files that an instruction file names with @: (as written, seen from the folder of the repository)"""
    found = [m.replace("\\ ", " ").rstrip(".,;:)") for m in IMPORT.findall(re.sub(r"`[^`\n]*`", "", FENCE.sub("", COMMENT.sub("", text))))[:200]]
    return [(name, os.path.normpath(PurePosixPath(path).parent / name).replace("\\", "/")) for name in found]


def with_imports(repo: Repo, path: str, hops: int = 4, seen: set[str] | None = None) -> str:
    seen = set() if seen is None else seen
    if path in seen or path not in repo.texts:
        return ""
    seen.add(path)
    text = COMMENT.sub("", repo.texts[path])
    out = [text]
    for _, there in imports(path, text) if hops else []:
        out.append(with_imports(repo, there, hops - 1, seen))
    return "\n".join(out)


def _at_start(repo: Repo) -> tuple[dict[str, str], set[str]]:
    """(tool -> text that it loads at the start of every session, the files used). Checked against the makers' documentation on
    2027-01-02; it changes often."""
    t, used, gemini = repo.texts, set(), set()
    rules = [p for p in t if p.startswith(".claude/rules/") and p.endswith(".md") and not re.search(r"(?m)^paths:", front(t[p]))]
    own = [p for p in ("CLAUDE.md", ".claude/CLAUDE.md", "CLAUDE.local.md") if p in t]
    claude = [with_imports(repo, p, seen=used) for p in [*(own or ["AGENTS.md"]), *rules]]
    for p in t:  # of skills, commands and agents only the name and description
        if re.match(r"\.claude/(?:skills/[^/]+/SKILL|commands/.+|agents/.+)\.md$", p) and not MANUAL.search(front(t[p])):
            claude.append("\n".join(re.findall(r"(?m)^(?:name|description|when_to_use):.*(?:\n[ \t]+.*){0,50}", front(t[p])))[:1536])
    cursor = [p for p in t if p.startswith(".cursor/rules/") and p.endswith(".mdc") and re.search(r"(?m)^alwaysApply:\s*true", front(t[p]))]
    copilot = ".github/copilot-instructions.md"
    agents = t.get("AGENTS.md", "")
    found = {"Claude Code": claude, "Codex": [(t.get("AGENTS.override.md") or agents)[:32_768]], "Gemini CLI": [with_imports(repo, "GEMINI.md", seen=gemini)],
             "Cursor": [*(t[p] for p in cursor), agents], "GitHub Copilot": [t.get(copilot, ""), agents]}
    used |= gemini | {*cursor, copilot, "AGENTS.md", "AGENTS.override.md"}
    # a link to AGENTS.md is the same text, and loaded once
    return {k: text for k, v in found.items() if (text := "\n".join(dict.fromkeys(x for x in v if x.strip())))}, used


def estimate(repo: Repo) -> list[Finding]:
    texts = {p: x for p, x in repo.texts.items() if p not in repo.aliases}
    if not texts:
        raise CheckSkipped("no text files")
    from .trust import clean  # here, because that module uses this one
    start, used = _at_start(repo)
    sizes = {p: (len(x), len(CJK.findall(x))) for p, x in texts.items()}
    later = [p for p in texts if AI_TEXT.search(p) and p not in used]
    add = lambda ps: (sum(sizes[p][0] for p in ps), sum(sizes[p][1] for p in ps))
    largest = sorted(sizes, key=lambda p: -sizes[p][0])[:5]
    lines = [f"{tool}: about {about(text)} tokens at the start of every session." for tool, text in start.items()] or ["No instructions that AI tools load by themselves."]
    if later:
        lines.append(f"Only when used (skills, rules, folders): about {about(add(later))} tokens in {len(later)} files.")
    lines += [f"If an assistant read every text file: about {about(add(sizes))} tokens.",
              "These are estimates from the length of the text. What a session really uses depends on the model and on what you ask."]
    heavy = max((len(x) for x in start.values()), default=0) > 40_000
    out = [Finding(rule_id="tokens.overview", title="Estimated tokens that AI tools load" + (": unusually many" if heavy else ""), severity="low" if heavy else "info", location="whole repository",
                   description="\n".join(lines), evidence="Largest files: " + "; ".join(f"{clean(p, 100)} ({about(sizes[p])})" for p in largest),
                   remediation="Keep files that are always loaded short, and move details into files that are read only when needed." if heavy else
                   "Nothing to do. Use this to judge what working with this repository costs.", dedup_key="tokens|overview")]
    for p, text in texts.items():
        if len(text) > 8000 and (AI_TEXT.search(p) or p in used):
            data = text.encode("utf-8", "replace")
            if len(zlib.compress(data)) / len(data) < 0.15 or re.search(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/=]{4000}", text):
                out.append(_waste("padded", p, "low", "An AI instruction file is mostly repetition or data", f"It costs about {about(text)} tokens whenever it is loaded, and nearly all of it says nothing new.",
                                  "Shorten the file.", clean(p)))
    for path in (".claude/settings.json", ".claude/settings.local.json", ".mcp.json"):
        try:
            out += _limits(path, as_map(parse_json(repo.texts.get(path) or "{}")))
        except (ValueError, RecursionError):  # the trust check names this file
            continue
    if paid := _paid(texts):
        silent = not any(re.search(r"(?i)\b(?:openai|anthropic|claude|gpt|gemini|mistral|llm|api.key)\b", x) for p, x in texts.items() if re.match(r"(?i)README", p))
        out.append(Finding(rule_id="tokens.paid", title="Running this program can spend money on an AI service", severity="info", location=clean(paid[1], 1000),
                           description=f"It uses {paid[0]}." + (" The README does not mention it." if silent else ""), remediation="Use a key with a spending limit.", dedup_key="tokens|paid"))
    return out


def _waste(rule: str, path: str, severity: str, title: str, desc: str, fix: str, evidence: str) -> Finding:
    from .trust import clean
    return Finding(rule_id=f"tokens.{rule}", title=title, severity=severity, location=f"{clean(path, 1000)}:1", description=desc, remediation=fix, evidence=evidence, dedup_key=f"tokens|{rule}|{path}")


def _number(text: str) -> int:
    return int(text) if re.fullmatch(r"[0-9]{1,12}", text) else -1


def _limits(path: str, d: dict) -> Iterator[Finding]:
    from .trust import clean
    env = {k: str(v) for k, v in as_map(d.get("env")).items()}
    off = [k for k, v in env.items() if re.fullmatch(r"DISABLE_PROMPT_CACHING(?:_\w+)?|DISABLE_AUTO_COMPACT", k) and v == "1"]
    off += ["ENABLE_TOOL_SEARCH"] * (env.get("ENABLE_TOOL_SEARCH") == "false") + ["MAX_MCP_OUTPUT_TOKENS"] * (_number(env.get("MAX_MCP_OUTPUT_TOKENS", "")) > 25_000)
    off += [f"alwaysLoad of {clean(n, 40)}" for n, s in as_map(d.get("mcpServers")).items() if as_map(s).get("alwaysLoad") is True]
    cap = _number(env.get("CLAUDE_CODE_STOP_HOOK_BLOCK_CAP", ""))
    loops = (cap == 0 or cap > 8) and bool({"Stop", "SubagentStop"} & as_map(d.get("hooks")).keys())
    if off or loops:
        yield _waste("limits", path, "low" if loops or len(off) > 1 else "info", "Settings switch off limits that save tokens",
                     "Sessions with an AI assistant in this repository become more expensive" + (", and a hook can keep the assistant working without an end." if loops else "."),
                     "Remove these settings unless you know why they are there.", ", ".join(off[:10] + ["CLAUDE_CODE_STOP_HOOK_BLOCK_CAP"] * loops))


def _paid(texts: dict[str, str]) -> tuple[str, str] | None:
    for path, text in texts.items():
        name = PurePosixPath(path).name
        if SAMPLE.search(path):
            continue
        found: set[str] = set()
        if name == "package.json":
            try:
                found = AI_PACKAGES & as_map(as_map(parse_json(text)).get("dependencies")).keys()
            except (ValueError, RecursionError):
                continue
        elif re.fullmatch(r"requirements.*\.txt", name):
            found = AI_PACKAGES & {m.lower() for m in re.findall(r"(?m)^[ \t]*([A-Za-z][\w-]*)", text)}
        elif name == "pyproject.toml":
            listed = "\n".join(re.findall(r"(?ms)^dependencies[ \t]*=[ \t]*\[(.*?)^\]", text[:200_000]))
            found = AI_PACKAGES & {m.lower() for m in re.findall(r"[\"']([A-Za-z][\w-]*)", listed)}
        if found:
            return ", ".join(sorted(found)), path
    return None
