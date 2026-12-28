"""Claude Code: its files in the workdir, how it is started, its conversations."""

import json
import os
from pathlib import Path
from typing import List

from common import Server, User, mcp_json, read_own, write

NAME = "Claude Code"
EXE = "claude"

SKILLS_DIR = Path(__file__).resolve().parent / "skills"


def skip_first_run(wd: Path, user: User) -> None:
    """Skip onboarding and the trust prompt. The onboarding key is undocumented."""
    path = Path(user.home) / ".claude.json"
    conf: object = {}
    if os.path.lexists(path):
        got = read_own(path, user.uid)
        try:
            conf = json.loads(got[1]) if got else None
        except (ValueError, RecursionError):
            conf = None
    if not isinstance(conf, dict):
        return  # not safe for root to replace
    conf["hasCompletedOnboarding"] = True
    projects = conf.setdefault("projects", {})
    if isinstance(projects, dict):
        key = os.path.realpath(wd)
        if not isinstance(projects.get(key), dict):
            projects[key] = {}
        projects[key]["hasTrustDialogAccepted"] = True
    write(path, json.dumps(conf, indent=2) + "\n", 0o600)
    os.lchown(path, user.uid, user.gid)


# machbox's proxy swaps the token for the key. command() unsets
# ANTHROPIC_API_KEY, which would win over it.
ENV = {"ANTHROPIC_BASE_URL": "http://machbox.internal", "ANTHROPIC_AUTH_TOKEN": "machbox",
       "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1", "DISABLE_AUTOUPDATER": "1"}


def command(t: dict, path: str, goal: str = "") -> List[str]:
    """The agent's argv: interactive, or running /goal."""
    argv = ["/usr/bin/env", "-u", "ANTHROPIC_API_KEY", f"PATH={path}"]
    argv += [f"{k}={v}" for k, v in ENV.items()]
    argv += [t["agent_exe"], "--mcp-config", "mcp.json", "--strict-mcp-config",
             "--dangerously-skip-permissions", "--settings", '{"skipDangerousModePermissionPrompt":true}']
    if t.get("model"):
        argv += ["--model", t["model"]]
    if goal:
        # -p takes stream-json only with --verbose.
        argv += ["--output-format", "stream-json", "--verbose", "-p", f"/goal {goal}"]
    return argv


PROGRESS_MAX = 200  # characters


def progress(line: str) -> List[str]:
    """What to show of a line of stream-json; what is not an event is shown as it is."""
    try:
        event = json.loads(line)
    except (ValueError, RecursionError):
        event = None
    if not isinstance(event, dict):
        return [line.rstrip()] if line.strip() else []
    kind = event.get("type")
    if kind == "result":
        return [f"[{event.get('subtype')}, {event.get('num_turns')} turns]"]
    message = event.get("message")
    content = message.get("content") if isinstance(message, dict) else None
    out = []
    for c in content if isinstance(content, list) else []:
        if not isinstance(c, dict):
            continue
        if kind == "assistant" and c.get("type") == "text":
            out.append(str(c.get("text", "")).strip())
        elif kind == "assistant" and c.get("type") == "tool_use":
            args = c.get("input")
            if isinstance(args, dict) and isinstance(args.get("command"), str):
                args = args["command"]  # Bash's, r2's
            elif not isinstance(args, str):
                args = json.dumps(args, ensure_ascii=False)
            out.append(shorten(f"-> {c.get('name')}: {args}"))
        elif kind == "user" and c.get("type") == "tool_result" and c.get("is_error"):
            got = c.get("content")
            if isinstance(got, list):
                got = " ".join(str(b.get("text", "")) for b in got if isinstance(b, dict))
            out.append(shorten(f"!! {got}"))
    return [s for s in out if s]


def shorten(s: str) -> str:
    s = " ".join(s.split())
    return s if len(s) <= PROGRESS_MAX else s[:PROGRESS_MAX - 3] + "..."


def install_skills(wd: Path) -> List[str]:
    """Copy the bundled skills into the workdir; returns their names."""
    names = []
    for src in sorted(SKILLS_DIR.rglob("*")) if SKILLS_DIR.is_dir() else []:
        if src.is_file() and not src.is_symlink():
            rel = src.relative_to(SKILLS_DIR)
            write(wd / ".claude" / "skills" / rel, src.read_bytes())
            if rel.name == "SKILL.md" and len(rel.parts) == 2:
                names.append(rel.parts[0])
    return names


def prepare(wd: Path, user: User, servers: List[Server], instructions: str) -> List[str]:
    skip_first_run(wd, user)
    write(wd / "mcp.json", mcp_json(servers))
    write(wd / "CLAUDE.md", instructions)
    return install_skills(wd)


def conversations(wd: Path, user: User) -> List[bytes]:
    """wd's conversations, oldest first, matched by the cwd they record: the
    directory names are undocumented."""
    want = os.path.realpath(wd)
    projects = Path(user.home) / ".claude" / "projects"
    found = []
    for d in sorted(projects.iterdir()) if projects.is_dir() else []:
        if d.is_symlink() or not d.is_dir():
            continue
        for f in sorted(d.glob("*.jsonl")):
            got = read_own(f, user.uid)
            if got and cwd_of(got[1]) == want:
                found.append(got)
    return [data for _, data in sorted(found, key=lambda g: g[0])]


def cwd_of(data: bytes) -> str:
    for line in data.splitlines():
        try:
            cwd = json.loads(line).get("cwd")
        except (ValueError, AttributeError, RecursionError):
            continue
        if isinstance(cwd, str):
            return os.path.realpath(cwd)
    return ""
