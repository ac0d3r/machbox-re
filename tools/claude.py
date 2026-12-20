"""Claude Code, the agent: its files in the workdir, how it is started, and
what it kept of the session."""

import json
import os
from pathlib import Path
from typing import List

from common import Server, User, mcp_json, read_own, write

NAME = "Claude Code"
EXE = "claude"


def skip_first_run(wd: Path, user: User) -> None:
    """Mark onboarding done and the workdir trusted in ~/.claude.json. The
    trust key is documented; the onboarding one is not and may change."""
    path = Path(user.home) / ".claude.json"
    conf: object = {}
    if os.path.lexists(path):
        got = read_own(path, user.uid)
        try:
            conf = json.loads(got[1]) if got else None
        except (ValueError, RecursionError):
            conf = None
    if not isinstance(conf, dict):
        return  # not one root may replace: the screens will just show
    conf["hasCompletedOnboarding"] = True
    projects = conf.setdefault("projects", {})
    if isinstance(projects, dict):
        key = os.path.realpath(wd)
        if not isinstance(projects.get(key), dict):
            projects[key] = {}
        projects[key]["hasTrustDialogAccepted"] = True
    write(path, json.dumps(conf, indent=2) + "\n", 0o600)
    os.lchown(path, user.uid, user.gid)


# Through machbox's proxy, which swaps the placeholder bearer token for the
# key: ANTHROPIC_API_KEY would win over the token, and ask to be approved.
ENV = {"ANTHROPIC_BASE_URL": "http://machbox.internal", "ANTHROPIC_AUTH_TOKEN": "machbox",
       "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1", "DISABLE_AUTOUPDATER": "1"}


def command(t: dict, path: str, goal: str = "") -> List[str]:
    """env(1), then the agent: interactive, or /goal with goal. No permission
    prompts, as the VM is discarded; --settings skips bypass mode's warning."""
    argv = ["/usr/bin/env", "-u", "ANTHROPIC_API_KEY", f"PATH={path}"]
    argv += [f"{k}={v}" for k, v in ENV.items()]
    argv += [t["agent_exe"], "--mcp-config", "mcp.json", "--strict-mcp-config",
             "--dangerously-skip-permissions", "--settings", '{"skipDangerousModePermissionPrompt":true}']
    if t.get("model"):
        argv += ["--model", t["model"]]
    if goal:
        argv += ["-p", f"/goal {goal}"]
    return argv


def prepare(wd: Path, user: User, servers: List[Server], instructions: str) -> None:
    skip_first_run(wd, user)
    write(wd / "mcp.json", mcp_json(servers))
    write(wd / "CLAUDE.md", instructions)


def conversations(wd: Path, user: User) -> List[bytes]:
    """Conversations in ~/.claude/projects/*/<id>.jsonl for wd, oldest first
    (one per /clear), matched by the cwd they record: the directory name is
    undocumented. Root reads the user's files: no symlinked directories, and
    read_own."""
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
    """The real path of the first cwd a conversation records, or ""."""
    for line in data.splitlines():
        try:
            cwd = json.loads(line).get("cwd")
        except (ValueError, AttributeError, RecursionError):
            continue
        if isinstance(cwd, str):
            return os.path.realpath(cwd)
    return ""
