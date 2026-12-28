"""Picks the file to analyze and copies it, or one slice of it, to the workdir.
The sample is untrusted: nothing in it may lead out of it, and nothing runs."""

import hashlib
import plistlib
import re
import shutil
import struct
from pathlib import Path
from typing import List, NamedTuple

from common import Fail
from recon import FAT_MAGICS, MACHO_MAGICS, run

# As lipo names them.
CPUS = {7: "i386", 0x01000007: "x86_64", 12: "arm", 0x0100000C: "arm64", 0x0200000C: "arm64_32",
        18: "ppc", 0x01000012: "ppc64"}
SUBCPUS = {(0x01000007, 8): "x86_64h", (0x0100000C, 2): "arm64e",
           (0x0100000C, 3): "arm64.x1", (0x0100000C, 12): "arm64e.x1", (12, 9): "armv7", (12, 11): "armv7s",
           (12, 12): "armv7k"}
MAX_SLICES = 30  # in a Java .class this field is 45 or more


class Slice(NamedTuple):
    arch: str
    offset: int
    size: int


def resolve_exe(sample: Path) -> Path:
    """sample, or an app bundle's main executable."""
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
    except Exception as e:  # plistlib raises several kinds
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


def _arch(cpu: int, sub: int) -> str:
    sub &= 0xFFFFFF  # the top byte is flags
    name = SUBCPUS.get((cpu, sub)) or CPUS.get(cpu, f"cpu{cpu:#x}")
    return f"arm64.{sub}" if name == "arm64" and sub > 1 else name  # a newer kind


def slices_of(exe: Path) -> List[Slice]:
    """A Mach-O's slices, one if it is not universal; none for anything else."""
    size = exe.stat().st_size
    with exe.open("rb") as f:
        head = f.read(8 + MAX_SLICES * 32)
    magic = head[:4]
    if magic not in MACHO_MAGICS or len(head) < 12:
        return []
    if magic not in FAT_MAGICS:
        order = ">" if magic[0] == 0xFE else "<"
        return [Slice(_arch(*struct.unpack_from(order + "II", head, 4)), 0, size)]
    n = struct.unpack_from(">I", head, 4)[0]
    entry = struct.Struct(">IIQQII" if magic[3] == 0xBF else ">IIIII")
    if n > MAX_SLICES or len(head) < 8 + n * entry.size:
        return []
    out = []
    for i in range(n):
        cpu, sub, offset, length = entry.unpack_from(head, 8 + i * entry.size)[:4]
        if offset + length > size:
            raise Fail(f"{exe}: truncated: its {_arch(cpu, sub)} slice ends beyond the file")
        out.append(Slice(_arch(cpu, sub), offset, length))
    return out


def copy_slice(exe: Path, s: Slice, to: Path) -> None:
    with exe.open("rb") as src, to.open("wb") as dst:
        src.seek(s.offset)
        left = s.size
        while left and (chunk := src.read(min(left, 1 << 20))):
            dst.write(chunk)
            left -= len(chunk)


def file_type(path: Path) -> str:
    code, out, _ = run(["file", "-b", str(path)])
    text = out.decode("utf-8", "replace").strip()
    return text if code == 0 and text else "unknown"


def pick_arch(archs: List[str], want: str) -> str:
    if want == "auto":
        return next((a for a in ("arm64", "arm64e") if a in archs), archs[0])
    if want not in archs:
        raise Fail(f"no {want} slice (it has: {' '.join(archs)})")
    return want


def safe_name(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]", "_", name).lstrip(".") or "target"


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()


def build(sample: Path, want_arch: str, outdir: Path) -> dict:
    """Put the target in outdir and return its facts."""
    sample = sample.absolute()
    exe = resolve_exe(sample)
    slices = slices_of(exe)
    archs = [s.arch for s in slices]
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
    if slices:
        copy_slice(exe, slices[archs.index(arch)], target)
    else:
        shutil.copyfile(exe, target)
    target.chmod(0o644)
    return {"name": name, "target": str(target), "sample": str(sample),
            "format": file_type(target), "arch": arch, "archs": archs, "sha256": sha256(target)}
