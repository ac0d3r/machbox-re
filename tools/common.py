"""Helpers the tools/ modules share."""

import json
import os
import shutil
import stat
from pathlib import Path
from typing import List, NamedTuple, Optional, Tuple, Union

MAX_READ = 256 << 20  # bytes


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


def write(path: Path, data: Union[str, bytes], mode: int = 0o644) -> None:
    """data in path, with mode. prep writes as root, some of it in the
    console user's home: so never through a symlink or into a file with
    other links, and never readable beyond mode, not even briefly."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, mode)
    with open(fd, "wb") as f:
        if os.fstat(fd).st_nlink > 1:
            raise Fail(f"{path}: has other hard links; not written")
        os.fchmod(fd, mode)  # an existing file keeps its own mode
        f.truncate()
        f.write(data.encode() if isinstance(data, str) else data)


def read_own(path: Path, uid: int, limit: int = MAX_READ) -> Optional[Tuple[float, bytes]]:
    """(mtime, contents) of a regular file uid owns, with no other hard link,
    of at most limit bytes; None for anything else. Root reads with it what
    the user could have planted: O_NOFOLLOW refuses a symlink, O_NONBLOCK
    keeps a FIFO from blocking, and the checks are on the open file, so
    swapping the path afterwards changes nothing."""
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
    """The usual {"mcpServers": ...} file, which most agents read."""
    return json.dumps({"mcpServers": {s.name: {"type": "stdio", "command": s.command,
                                               "args": s.args} for s in servers}},
                      indent=2) + "\n"
