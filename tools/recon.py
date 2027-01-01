#!/usr/bin/python3 -I
"""The recon step: static facts about a macOS app bundle or a Mach-O. A missing tool, file or
key gives an empty result, not an error."""

import argparse
import datetime
import os
import plistlib
import re
import subprocess
import sys
import urllib.parse
from pathlib import Path
from typing import Any, Iterable, List, Optional, Tuple

sys.dont_write_bytecode = True
# -I leaves the script's directory off sys.path.
sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))

from common import Fail, dump_json, log, run_main  # noqa: E402

# 0xcafebabe is also Java's .class magic.
FAT_MAGICS = frozenset({b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf"})
MACHO_MAGICS = FAT_MAGICS | {b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe",
                             b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe"}
DYLIB_LOADS = {"LC_LOAD_DYLIB", "LC_REEXPORT_DYLIB", "LC_LOAD_UPWARD_DYLIB"}
SPARKLE_KEYS = ("SUFeedURL", "SUPublicEDKey", "SUPublicDSAKeyFile",
                "SUEnableInstallerLauncherService", "SUEnableAutomaticChecks",
                "SUScheduledCheckInterval")
CODESIGN_FLAGS = re.compile(r"flags=0x[0-9a-fA-F]+\(([^)]*)\)")
TOOL_TIMEOUT = 30  # seconds; a crafted binary can hang a tool


def run(argv: List[str], timeout: float = TOOL_TIMEOUT) -> Tuple[int, bytes, str]:
    """(returncode, stdout, stderr); 127 for a missing tool, 124 for a timeout."""
    try:
        p = subprocess.run(argv, capture_output=True, timeout=timeout)
    except OSError:
        return 127, b"", ""
    except subprocess.TimeoutExpired:
        return 124, b"", ""
    return p.returncode, p.stdout, p.stderr.decode("utf-8", "replace")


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


def _dedup(xs: Iterable[str]) -> List[str]:
    return list(dict.fromkeys(xs))


def _dicts(v: Any) -> List[dict]:
    return [x for x in v if isinstance(x, dict)] if isinstance(v, list) else []


def _strs(v: Any) -> List[str]:
    return [x for x in v if isinstance(x, str)] if isinstance(v, list) else []


def _inside(path: Path, root: Path) -> bool:
    root = os.path.realpath(root)
    return os.path.commonpath([os.path.realpath(path), root]) == root


def _rel(path: Path, bundle: Path) -> str:
    """path relative to the bundle's parent, if it is inside."""
    try:
        return str(Path(os.path.realpath(path)).relative_to(os.path.realpath(bundle.parent)))
    except ValueError:
        return str(path)


def _jsonable(v: Any) -> Any:
    """Plist values as JSON: data as hex, dates as ISO 8601."""
    if isinstance(v, dict):
        return {str(k): _jsonable(x) for k, x in v.items()}
    if isinstance(v, (list, tuple)):
        return [_jsonable(x) for x in v]
    if isinstance(v, (bytes, bytearray)):
        return v.hex()
    if isinstance(v, datetime.datetime):
        return v.isoformat()
    if isinstance(v, plistlib.UID):
        return v.data
    return v


def _plist_from(data: bytes) -> Optional[dict]:
    """The plist dict in a tool's output."""
    i = data.find(b"<?xml")
    if i < 0:
        i = data.find(b"bplist00")
    if i < 0:
        return None
    try:
        d = plistlib.loads(data[i:])
    except Exception:  # plistlib raises several kinds
        return None
    return d if isinstance(d, dict) else None


def read_plist(path: Path, root: Path) -> Optional[dict]:
    """None if missing, unreadable, or leading out of root."""
    if not _inside(path, root):
        return None
    try:
        with open(path, "rb") as f:
            d = plistlib.load(f)
    except Exception:
        return None
    return d if isinstance(d, dict) else None


def is_macho(path: Path) -> bool:
    try:
        with open(path, "rb") as f:
            return f.read(4) in MACHO_MAGICS
    except OSError:
        return False


def parse_codesign(err: str) -> dict:
    """codesign -dvvv's stderr."""
    info: dict = {"signed": True, "adhoc": False, "hardened": False,
                  "identifier": None, "team_id": None, "authorities": []}
    for line in err.splitlines():
        key, _, val = line.strip().partition("=")
        if key == "Identifier":
            info["identifier"] = val or None
        elif key == "TeamIdentifier":
            info["team_id"] = None if val in ("", "not set") else val
        elif key == "Authority":
            info["authorities"].append(val)
        elif key == "Signature" and "adhoc" in val:
            info["adhoc"] = True
        elif m := CODESIGN_FLAGS.search(line):
            info["hardened"] = "runtime" in (f.strip() for f in m.group(1).split(","))
    return info


def signing(path: Path) -> dict:
    rc, _, err = run(["codesign", "-dvvv", str(path)])
    if rc != 0:
        return {"signed": False}
    info = parse_codesign(err)
    _, out, _ = run(["codesign", "-d", "--entitlements", "-", "--xml", str(path)])
    info["entitlements"] = _plist_from(out) or {}
    return info


def parse_load_commands(text: str) -> dict:
    """otool -l's rpaths, weak dylibs, and dylibs loaded by an @-path, which a
    planted library could satisfy."""
    found: dict = {"rpaths": [], "weak_dylibs": [], "rpath_dylibs": []}
    cmd = ""
    for line in text.splitlines():
        key, _, rest = line.strip().partition(" ")
        value = rest.rsplit(" (offset", 1)[0].strip()
        if key == "cmd":
            cmd = value
        elif key == "path" and cmd == "LC_RPATH":
            found["rpaths"].append(value)
        elif key == "name" and cmd == "LC_LOAD_WEAK_DYLIB":
            found["weak_dylibs"].append(value)
        elif key == "name" and cmd in DYLIB_LOADS and value.startswith("@"):
            found["rpath_dylibs"].append(value)
    return {k: _dedup(v) for k, v in found.items()}


def load_commands(path: Path) -> dict:
    _, out, _ = run(["otool", "-l", str(path)])
    return parse_load_commands(out.decode("utf-8", "replace"))


def embedded_info_plist(path: Path) -> Optional[dict]:
    """A helper's __TEXT,__info_plist."""
    _, out, _ = run(["otool", "-P", str(path)])
    return _plist_from(out)


def macho_files(root: Path) -> List[Path]:
    """Every Mach-O under root, no symlink followed."""
    return sorted(p for dp, _, fns in os.walk(root) for p in map(Path(dp).joinpath, fns)
                  if not p.is_symlink() and is_macho(p))


def url_schemes(info: dict) -> List[str]:
    return _dedup(s for t in _dicts(info.get("CFBundleURLTypes"))
                  for s in _strs(t.get("CFBundleURLSchemes")))


def doc_types(info: dict) -> List[dict]:
    return [{"name": t.get("CFBundleTypeName"),
             "extensions": _strs(t.get("CFBundleTypeExtensions")),
             "content_types": _strs(t.get("LSItemContentTypes"))}
            for t in _dicts(info.get("CFBundleDocumentTypes"))]


def imported_types(info: dict) -> List[str]:
    return _dedup(t["UTTypeIdentifier"] for t in _dicts(info.get("UTImportedTypeDeclarations"))
                  if isinstance(t.get("UTTypeIdentifier"), str) and t["UTTypeIdentifier"])


def _sparkle(bundle: Path, info: dict) -> dict:
    fw = next(bundle.glob("**/Sparkle.framework"), None) or next(bundle.glob("**/Autoupdate"), None)
    settings = {k: info[k] for k in SPARKLE_KEYS if k in info}
    out: dict = {"present": bool(fw or settings)}
    feed = settings.get("SUFeedURL")
    if isinstance(feed, str):
        out["feed_scheme"] = urllib.parse.urlsplit(feed).scheme
    out.update(settings)
    return out


def _squirrel(bundle: Path) -> dict:
    """Squirrel.Mac, Electron's updater."""
    fw = next(bundle.glob("**/Squirrel.framework"), None)
    shipit = next(bundle.glob("**/ShipIt"), None)
    out: dict = {"present": bool(fw or shipit)}
    if fw:
        out["framework"] = _rel(fw, bundle)
    if shipit:
        out["shipit"] = _rel(shipit, bundle)
    return out


def updater(bundle: Path, info: dict) -> dict:
    return {"sparkle": _sparkle(bundle, info), "squirrel": _squirrel(bundle)}


def helpers(bundle: Path) -> List[dict]:
    """SMJobBless helpers, and the clients each authorizes."""
    d = bundle / "Contents" / "Library" / "LaunchServices"
    if not d.is_dir():
        return []
    return [{"name": p.name,
             "sm_authorized_clients": (embedded_info_plist(p) or {}).get("SMAuthorizedClients") or []}
            for p in sorted(d.iterdir())
            if p.is_file() and not p.is_symlink() and _inside(p, bundle)]


def xpc_services(bundle: Path) -> List[dict]:
    out = []
    for xpc in sorted(bundle.glob("**/*.xpc")):
        if xpc.is_symlink():
            continue
        info = read_plist(xpc / "Contents" / "Info.plist", bundle) or {}
        mach = info.get("MachServices")
        out.append({"path": _rel(xpc, bundle), "bundle_id": info.get("CFBundleIdentifier"),
                    "mach_services": list(mach) if isinstance(mach, dict) else []})
    return out


def collect(sample: Path) -> dict:
    """The facts of an app bundle or a bare Mach-O, JSON-ready."""
    bundle = sample.is_dir()
    machos = macho_files(sample) if bundle else [sample]
    data: dict = {"sample": str(sample), "bundle": bundle,
                  "binaries": [{"path": _rel(p, sample), "signing": signing(p), "load": load_commands(p)}
                               for p in machos]}
    if bundle:
        info = read_plist(sample / "Contents" / "Info.plist", sample) or {}
        data["app"] = {
            "bundle_id": info.get("CFBundleIdentifier"),
            "version": info.get("CFBundleShortVersionString") or info.get("CFBundleVersion"),
            "url_schemes": url_schemes(info),
            "doc_types": doc_types(info),
            "imported_types": imported_types(info),
            "sm_privileged_executables": info.get("SMPrivilegedExecutables") or {},
            "update": updater(sample, info),
        }
        data["xpc_services"] = xpc_services(sample)
        data["helpers"] = helpers(sample)
    return _jsonable(data)



def recon(a: argparse.Namespace) -> None:
    # target refuses a symlinked sample; recon only reads, so it follows one.
    sample = Path(os.path.realpath(a.sample))
    resolve_exe(sample)
    if not sample.is_dir() and not is_macho(sample):
        raise Fail(f"{sample}: not a macOS app bundle or Mach-O")
    data = collect(sample)
    dump_json(a.output, data)
    log(f"{len(data['binaries'])} Mach-O binary(ies) inspected")


def main(argv: Optional[List[str]] = None) -> int:
    p = argparse.ArgumentParser(prog="recon.py", description="Collect static facts about the sample.")
    p.add_argument("-o", dest="output", required=True, help="recon.json to write")
    p.add_argument("sample", help="a .app bundle or a Mach-O")
    p.set_defaults(func=recon)
    return run_main(p, argv)


if __name__ == "__main__":
    sys.exit(main())
