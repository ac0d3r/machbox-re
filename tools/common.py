"""What the tools/ scripts share."""

import argparse
import json
import os
import shutil
import stat
import sys
from pathlib import Path
from typing import List, NamedTuple, Optional, Tuple, Union

MAX_READ = 256 << 20  # bytes


class Fail(Exception):
    """An error for the step's log."""


class User(NamedTuple):
    """Who the session, its agent and the MCP servers run as."""
    name: str
    uid: int
    gid: int
    home: str


class Server(NamedTuple):
    """An MCP server, run over stdio."""
    name: str
    command: str
    args: List[str]
    about: str  # for the agent's instructions


def run_main(p: argparse.ArgumentParser, argv: Optional[List[str]]) -> int:
    """Run the func that p's arguments select; the exit status."""
    a = p.parse_args(argv)
    try:
        a.func(a)
    except (Fail, OSError) as e:
        print(f"{p.prog}: {e}", file=sys.stderr)
        return 1
    return 0


def log(msg: str) -> None:
    print(msg, flush=True)


def dump_json(path: str, data: dict) -> None:
    with open(path, "w") as f:
        json.dump(data, f, indent=2)
        f.write("\n")


def installed(name: str, home: str) -> str:
    """name where installers put it for the user; else empty."""
    for d in (f"{home}/.local/bin", "/opt/homebrew/bin", "/usr/local/bin", f"{home}/.claude/local"):
        p = os.path.join(d, name)
        if os.access(p, os.X_OK):
            return p
    return ""


def find_exe(name: str, home: str) -> str:
    """name in PATH, or where installers put it for the user; else empty."""
    return shutil.which(name) or installed(name, home)


def as_user(user: User, argv: List[str]) -> List[str]:
    if os.geteuid() == user.uid:
        return argv
    return ["sudo", "-n", "-H", "-u", user.name, "--"] + argv


def write(path: Path, data: Union[str, bytes], mode: int = 0o644) -> None:
    """Write as root where the user may have planted links: never through one,
    and never readable beyond mode, not even briefly."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, mode)
    with open(fd, "wb") as f:
        if os.fstat(fd).st_nlink > 1:
            raise Fail(f"{path}: has other hard links; not written")
        os.fchmod(fd, mode)  # an existing file keeps its own mode
        f.truncate()
        f.write(data.encode() if isinstance(data, str) else data)


def read_own(path: Path, uid: int, limit: int = MAX_READ) -> Optional[Tuple[float, bytes]]:
    """(mtime, contents) of a file the user may have planted; None unless it is a
    regular one of theirs, without other links, within limit. Checked once open,
    so swapping the path changes nothing; O_NONBLOCK: a FIFO must not block."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return None
    with open(fd, "rb") as f:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != uid or st.st_nlink != 1:
            return None
        try:
            data = f.read(limit + 1)  # it may have grown since fstat
        except OSError:
            return None
    return (st.st_mtime, data) if len(data) <= limit else None


def mcp_json(servers: List[Server]) -> str:
    return json.dumps({"mcpServers": {s.name: {"type": "stdio", "command": s.command,
                                               "args": s.args} for s in servers}},
                      indent=2) + "\n"
