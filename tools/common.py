"""Helpers the server modules and tools/claude.py share."""

import json
import os
import shutil
from pathlib import Path
from typing import List, NamedTuple


class Fail(Exception):
    """An error for the step's log; the step fails."""


class User(NamedTuple):
    """The console user: the session, its agent and MCP servers run as it."""
    name: str
    uid: int
    gid: int
    home: str


class Server(NamedTuple):
    """An MCP server the baseline has, run over stdio."""
    name: str  # the agent's name for it: its tools are mcp__<name>__*
    command: str
    args: List[str]
    about: str  # one line for the agent's instructions


def find_exe(name: str, home: str) -> str:
    """name in root's PATH, else where installers put it for the console user."""
    found = shutil.which(name)
    if found:
        return found
    for d in (f"{home}/.local/bin", "/opt/homebrew/bin", "/usr/local/bin", f"{home}/.claude/local"):
        p = os.path.join(d, name)
        if os.access(p, os.X_OK):
            return p
    return ""


def as_user(user: User, argv: List[str]) -> List[str]:
    if os.geteuid() == user.uid:
        return argv
    return ["sudo", "-n", "-H", "-u", user.name, "--"] + argv


def write(path: Path, text: str, mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    path.chmod(mode)


def mcp_json(servers: List[Server]) -> str:
    """The usual {"mcpServers": ...} file, which most agents read."""
    return json.dumps({"mcpServers": {s.name: {"type": "stdio", "command": s.command,
                                               "args": s.args} for s in servers}},
                      indent=2) + "\n"
