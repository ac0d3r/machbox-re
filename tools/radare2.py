"""radare2 and r2mcp: `brew install radare2`, then, as the console user,
`r2pm -Uci r2mcp`. r2pm installs r2mcp in its own bindir, and
`r2pm -r r2mcp` is how it is meant to run."""

import os
import subprocess
from typing import Optional

from common import Server, User, as_user, find_exe

NAME = "r2"


def find_r2mcp(user: User, r2pm: str) -> str:
    """r2mcp in r2pm's bindir, as the console user's r2pm sees it."""
    if not r2pm:
        return ""
    try:
        p = subprocess.run(as_user(user, [r2pm, "-H", "R2PM_BINDIR"]), text=True,
                           stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=20)
    except (OSError, subprocess.SubprocessError):
        return ""  # a server missing is no error: the session starts without it
    bindir = p.stdout.strip()
    exe = os.path.join(bindir, "r2mcp")
    return exe if bindir and os.access(exe, os.X_OK) else ""


def detect(user: User) -> Optional[Server]:
    r2pm = find_exe("r2pm", user.home)
    if not find_r2mcp(user, r2pm):
        return None
    return Server(NAME, r2pm, ["-r", "r2mcp"], "radare2 (r2mcp): open_file the target first")
