"""radare2's MCP server, r2mcp."""

import os
import subprocess
from typing import List, Optional

from common import Server, User, as_user, find_exe

NAME = "r2"


def output(user: User, argv: List[str]) -> str:
    """argv's stdout, run as the user; empty if it fails."""
    try:
        return subprocess.run(as_user(user, argv), text=True, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, timeout=20).stdout
    except (OSError, subprocess.SubprocessError):
        return ""


def find_r2mcp(user: User, r2pm: str) -> str:
    bindir = output(user, [r2pm, "-H", "R2PM_BINDIR"]).strip() if r2pm else ""
    exe = os.path.join(bindir, "r2mcp")
    return exe if bindir and os.access(exe, os.X_OK) else ""


def detect(user: User) -> Optional[Server]:
    r2pm = find_exe("r2pm", user.home)
    if not find_r2mcp(user, r2pm):
        return None
    return Server(NAME, r2pm, ["-r", "r2mcp"], "radare2 (r2mcp): open_file the target first")
