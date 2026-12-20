"""Picks the target and prepares it in the workdir: the sample itself or an
app bundle's main executable, thinned to one slice if universal. The sample
is untrusted: nothing it controls may lead out of it, and nothing in it runs."""

import hashlib
import plistlib
import re
import shutil
import subprocess
from pathlib import Path
from typing import List

from common import Fail
from recon import FAT_MAGICS


def resolve_exe(sample: Path) -> Path:
    """The file to analyze: sample, or an app bundle's main executable. No
    symlink may lead out of the sample: prep, as root, copies what it finds
    where the session can read it."""
    if sample.is_symlink():
        raise Fail(f"{sample}: a symlink")
    if sample.is_file():
        return sample
    if not sample.is_dir():
        raise Fail(f"{sample}: not a regular file")

    root = sample.resolve()
    info = (sample / "Contents" / "Info.plist").resolve()
    if root not in info.parents:
        raise Fail(f"{sample}: its Info.plist leads out of the bundle")
    if not info.is_file():
        raise Fail(f"{sample}: a directory, but not an app bundle")
    try:
        with info.open("rb") as f:
            plist = plistlib.load(f)
    except Exception as e:  # plistlib raises several kinds on bad input
        raise Fail(f"{info}: unreadable ({e})") from None

    name = plist.get("CFBundleExecutable") if isinstance(plist, dict) else None
    if not isinstance(name, str) or not name or "/" in name:
        raise Fail(f"{info}: no usable CFBundleExecutable")
    exe = (sample / "Contents" / "MacOS" / name).resolve()
    if root not in exe.parents:
        raise Fail(f"{sample}: its executable {name} leads out of the bundle")
    if not exe.is_file():
        raise Fail(f"{exe}: not a regular file")
    return exe


def _stdout(argv: List[str]) -> str:
    """A tool's output, empty if it fails."""
    p = subprocess.run(argv, text=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    return p.stdout if p.returncode == 0 else ""


def archs_of(exe: Path) -> List[str]:
    """A Mach-O's architectures; none for anything else, which lipo refuses."""
    return _stdout(["lipo", "-archs", str(exe)]).split()


def is_fat(path: Path) -> bool:
    """Whether a Mach-O is universal, even with one slice."""
    with path.open("rb") as f:
        return f.read(4) in FAT_MAGICS


def file_type(path: Path) -> str:
    return _stdout(["file", "-b", str(path)]).strip() or "unknown"


def pick_arch(archs: List[str], want: str) -> str:
    if want == "auto":
        return next((a for a in ("arm64", "arm64e") if a in archs), archs[0])
    if want not in archs:
        raise Fail(f"no {want} slice (it has: {' '.join(archs)})")
    return want


def safe_name(name: str) -> str:
    """A file name safe in paths and messages."""
    return re.sub(r"[^A-Za-z0-9._-]", "_", name).lstrip(".") or "target"


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()


def build(sample: Path, want_arch: str, outdir: Path) -> dict:
    """Put the target in outdir, one slice of a Mach-O or anything else as
    it is, and return its facts. The copy is 0644: analyzed, never run.
    Absolute, no path is read as an option by lipo or file."""
    sample = sample.absolute()
    exe = resolve_exe(sample)
    archs = archs_of(exe)
    arch = ""
    if archs:
        try:
            arch = pick_arch(archs, want_arch)
        except Fail as e:
            raise Fail(f"{exe}: {e}") from None
    elif want_arch != "auto":
        raise Fail(f"{exe}: not Mach-O; --arch picks a slice of a Mach-O only")

    name = safe_name(exe.name)
    target = outdir / name
    if archs and is_fat(exe):
        subprocess.run(["lipo", "-thin", arch, "-output", str(target), str(exe)], check=True)
    else:
        shutil.copyfile(exe, target)
    target.chmod(0o644)
    return {"name": name, "target": str(target), "sample": str(sample),
            "format": file_type(target), "arch": arch, "archs": archs, "sha256": sha256(target)}
