#!/usr/bin/env python3
"""Verify hashed lockfiles install on every CI platform (maintainer tool).

Linux freezes cannot see Windows-only conditional dependencies (e.g. pytest's
``colorama`` on win32), so a lock that installs on Linux can fail resolution on
Windows under ``--require-hashes``. This check closes that blind spot:

1. every pinned package has a compatible wheel for cp311/cp312 on Windows and
   Linux (no silent sdist-build dependency on CI runners);
2. every marker-conditional dependency (evaluated for win32/cp311 and
   win32/cp312) is itself pinned in the lock at a satisfying version.

Needs PyPI access. Run after every dependency bump; CI runs it in the
security job. Exits nonzero with a diagnostic list when coverage is broken.
"""
from __future__ import annotations

import json
import re
import sys
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LOCKFILES = [ROOT / "requirements.txt", ROOT / "requirements-dev.txt"]

PIN_RE = re.compile(r"^([A-Za-z0-9_.\-]+)==([A-Za-z0-9_.\-+!]+)")


def fetch_release(name: str, version: str) -> dict:
    url = f"https://pypi.org/pypi/{name}/{version}/json"
    last: Exception | None = None
    for _ in range(3):
        try:
            req = urllib.request.Request(
                url, headers={"User-Agent": "digital-kavach-lockcheck/1.0"})
            with urllib.request.urlopen(req, timeout=30) as resp:
                return json.load(resp)
        except Exception as exc:  # noqa: BLE001 - retry then fail loudly
            last = exc
            time.sleep(2)
    raise SystemExit(f"FAILED to fetch {name}=={version}: {last}")


def parse_pins() -> dict[str, tuple[str, str]]:
    from packaging.utils import canonicalize_name

    pins: dict[str, tuple[str, str]] = {}
    for lock in LOCKFILES:
        for line in lock.read_text(encoding="utf-8").splitlines():
            match = PIN_RE.match(line)
            if match:
                pins[canonicalize_name(match.group(1))] = (
                    match.group(1), match.group(2))
    return pins


def pytag_ok(tag: str, minor: int) -> bool | str:
    if tag in ("py3", "py2.py3", f"cp3{minor}"):
        return True
    if tag.startswith("cp3") and tag[3:].isdigit() and int(tag[3:]) <= minor:
        return "abi3"
    return False


def wheel_ok(filename: str, minor: int, platform: str) -> bool:
    if not filename.endswith(".whl"):
        return False
    parts = filename[:-4].split("-")
    if len(parts) < 5:
        return False
    pytags, abtags = parts[2].split("."), parts[3].split(".")
    plats = "-".join(parts[4:]).split(".")
    if platform != "any" and platform not in plats and "any" not in plats:
        return False
    if platform == "any" and "any" not in plats and not any(
            p.startswith("manylinux") for p in plats):
        return False
    for tag in pytags:
        verdict = pytag_ok(tag, minor)
        if verdict is True or (verdict == "abi3" and "abi3" in abtags):
            return True
    return False


def main() -> int:
    from packaging.markers import default_environment
    from packaging.requirements import Requirement
    from packaging.utils import canonicalize_name

    pins = parse_pins()
    problems: list[str] = []
    metas: dict[str, dict] = {}
    for key in sorted(pins):
        name, version = pins[key]
        data = fetch_release(name, version)
        metas[key] = data["info"]
        filenames = [f["filename"] for f in data["urls"]]
        for minor, platform in ((11, "win_amd64"), (12, "win_amd64"),
                                (11, "any"), (12, "any")):
            if platform == "any":
                ok = any(wheel_ok(f, minor, "manylinux_2_17_x86_64")
                         or wheel_ok(f, minor, "any") for f in filenames)
            else:
                ok = any(wheel_ok(f, minor, platform) for f in filenames)
            if not ok:
                plat = "linux" if platform == "any" else "win"
                problems.append(f"{name}=={version}: no wheel for {plat}-cp3{minor}")
        time.sleep(0.05)
    for minor in (11, 12):
        env = default_environment()
        env.update({"sys_platform": "win32", "platform_system": "Windows",
                    "os_name": "nt", "python_version": f"3.{minor}",
                    "python_full_version": f"3.{minor}.0"})
        for key in sorted(pins):
            name, version = pins[key]
            for dep in metas[key].get("requires_dist") or []:
                try:
                    req = Requirement(dep)
                except Exception:
                    continue
                if req.marker is None or not req.marker.evaluate(env):
                    continue
                dep_name = canonicalize_name(req.name)
                if dep_name not in pins:
                    problems.append(
                        f"{name}=={version} needs {dep} on win32-cp3{minor}: "
                        "not pinned in the lock")
                elif (req.specifier
                      and not req.specifier.contains(pins[dep_name][1],
                                                     prereleases=True)):
                    problems.append(
                        f"{name}=={version} needs {dep} on win32-cp3{minor}: "
                        f"lock has {pins[dep_name][1]}")
    if problems:
        print("lock platform coverage BROKEN:")
        for problem in problems:
            print(f"  - {problem}")
        return 1
    print(f"lock platform coverage OK ({len(pins)} pins checked)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
