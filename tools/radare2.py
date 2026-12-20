"""radare2's MCP server, r2mcp, run as `r2pm -r r2mcp`; with r2frida, it
opens frida:// URIs too."""

import os
import subprocess
from typing import List, Optional

from common import Server, User, as_user, find_exe

NAME = "r2"


def output(user: User, argv: List[str]) -> str:
    """argv's stdout, as the console user; empty if it fails."""
    try:
        return subprocess.run(as_user(user, argv), text=True, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, timeout=20).stdout
    except (OSError, subprocess.SubprocessError):
        return ""


def find_r2mcp(user: User, r2pm: str) -> str:
    """r2mcp in r2pm's bindir, as the console user's r2pm sees it."""
    bindir = output(user, [r2pm, "-H", "R2PM_BINDIR"]).strip() if r2pm else ""
    exe = os.path.join(bindir, "r2mcp")
    return exe if bindir and os.access(exe, os.X_OK) else ""


def has_r2frida(user: User) -> bool:
    """r2frida's io plugin among those the console user's r2 lists."""
    r2 = find_exe("r2", user.home)
    return bool(r2) and any(line.split()[1:2] == ["frida"]
                            for line in output(user, [r2, "-L"]).splitlines())


def detect(user: User, r2frida: bool) -> Optional[Server]:
    r2pm = find_exe("r2pm", user.home)
    if not find_r2mcp(user, r2pm):
        return None
    if not (r2frida and has_r2frida(user)):
        return Server(NAME, r2pm, ["-r", "r2mcp"], "radare2 (r2mcp): open_file the target first")
    # frida:// needs r2mcp's sandbox off (-g all), r2frida's commands
    # run_command (-r -p). The limits were tested with SIP off.
    return Server(NAME, r2pm, ["-r", "r2mcp", "-r", "-p", "-g", "all"],
                  "radare2 (r2mcp): open_file the target first. With r2frida: open_file "
                  "frida:///<absolute path> spawns a program, paused at entry until `:dc`; "
                  "frida://attach/local//<pid> attaches to a running one; then run_command "
                  "its `:` commands (`:i`, `:il`, `:dc`, `:?`). It injects only into arm64 "
                  "programs (hardened runtime only with SIP off), not arm64e or x86_64 under "
                  "Rosetta. A universal binary that fails with a protection failure ran its "
                  "arm64e slice: start it with `arch -arm64 <path>` and attach")
