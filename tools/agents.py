"""The agents retool can set up. Each is an Agent: its executable,
prepare() writing its files in the workdir, and conversations() finding
what it kept of the session. retool takes the first in AGENTS the baseline
has; tools/re-chat, the session, starts it."""

import json
import os
from pathlib import Path
from typing import Callable, List, NamedTuple

from common import Server, User, mcp_json, write


class Agent(NamedTuple):
    name: str
    exe: str
    prepare: Callable[[Path, User, List[Server], str], None]  # (wd, user, servers, instructions)
    conversations: Callable[[Path, User], List[Path]]  # (wd, user) -> its .jsonl files, oldest first


# --- Claude Code


def claude_skip_first_run(wd: Path, user: User) -> None:
    """Mark onboarding done and the workdir trusted in the user's
    ~/.claude.json, which every run starts afresh from the baseline. The
    trust key is documented (permissions: workspace trust); the onboarding
    one is not, and a Claude Code release may change it."""
    path = Path(user.home) / ".claude.json"
    try:
        conf = json.loads(path.read_text())
    except FileNotFoundError:
        conf = {}
    except (OSError, ValueError):
        return  # not ours to replace: the screens will just show
    if not isinstance(conf, dict):
        return
    conf["hasCompletedOnboarding"] = True
    projects = conf.setdefault("projects", {})
    if isinstance(projects, dict):
        key = os.path.realpath(wd)
        if not isinstance(projects.get(key), dict):
            projects[key] = {}
        projects[key]["hasTrustDialogAccepted"] = True
    write(path, json.dumps(conf, indent=2) + "\n", 0o600)
    os.lchown(path, user.uid, user.gid)


def claude_prepare(wd: Path, user: User, servers: List[Server], instructions: str) -> None:
    claude_skip_first_run(wd, user)
    write(wd / "mcp.json", mcp_json(servers))
    write(wd / "CLAUDE.md", instructions)


def claude_conversations(wd: Path, user: User) -> List[Path]:
    """The conversations Claude Code kept in ~/.claude/projects/<dir>/<id>.jsonl
    for a session in wd: a new one per /clear. The directory's name is not
    documented, so a file is picked by the cwd its lines record."""
    want = os.path.realpath(wd)
    found = []
    for f in (Path(user.home) / ".claude" / "projects").glob("*/*.jsonl"):
        if f.is_file() and not f.is_symlink() and claude_cwd(f) == want:
            found.append(f)
    return sorted(found, key=lambda f: f.stat().st_mtime)


def claude_cwd(f: Path) -> str:
    """The real path of the first cwd a conversation file records, or ""."""
    try:
        with open(f, errors="replace") as lines:
            for line in lines:
                try:
                    cwd = json.loads(line).get("cwd")
                except (ValueError, AttributeError):
                    continue
                if isinstance(cwd, str):
                    return os.path.realpath(cwd)
    except OSError:
        pass
    return ""


AGENTS = [
    Agent("claude", "claude", claude_prepare, claude_conversations),
]
