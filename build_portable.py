"""Build the portable Windows package in one step.

Runs PyInstaller with NCore.spec, adds README-USE.txt to the output
folder, and creates dist/NCore-portable.zip.
"""

from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import sys
import time
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SPEC = ROOT / "NCore.spec"
DIST = ROOT / "dist" / "NCore"
ZIP = ROOT / "dist" / "NCore-portable.zip"
README = ROOT / "packaging" / "README-USE.txt"
EXE = DIST / "NCore.exe"


def running_from_dist() -> bool:
    if sys.platform != "win32":
        return False
    command = (
        "Get-Process NCore,xray -ErrorAction SilentlyContinue | "
        "ForEach-Object { $_.Path }"
    )
    try:
        result = subprocess.run(
            ["powershell", "-NoProfile", "-Command", command],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
    except OSError:
        return False
    target = str(DIST.resolve()).lower() + os.sep
    exe = str(EXE.resolve()).lower()
    for line in (result.stdout or "").splitlines():
        path = line.strip().lower()
        if path and (path == exe or path.startswith(target)):
            return True
    return False


def build() -> None:
    print("[1/2] Building with PyInstaller ...")
    result = subprocess.run(
        [
            sys.executable,
            "-X",
            "utf8",
            "-m",
            "PyInstaller",
            "--noconfirm",
            "--log-level",
            "WARN",
            str(SPEC),
        ],
        cwd=ROOT,
    )
    if result.returncode != 0:
        raise SystemExit(f"PyInstaller failed (exit {result.returncode})")
    if not EXE.is_file():
        raise SystemExit(f"build output missing: {EXE}")


def readme_text() -> str:
    body = README.read_text(encoding="utf-8").rstrip()
    stamp = time.strftime("%Y-%m-%d %H:%M")
    return f"{body}\n\nنسخهٔ پرتابل — بیلد {stamp}\n"


def sanitize() -> None:
    """Drop generated runtime configs that may contain server credentials."""
    for stale in (
        DIST / "core" / "runtime.json",
        DIST / "_internal" / "core" / "runtime.json",
    ):
        stale.unlink(missing_ok=True)

    # Ensure every distributed copy carries the license notices.
    notices = DIST / "licenses"
    notices.mkdir(parents=True, exist_ok=True)
    for source in sorted((ROOT / "licenses").glob("*")):
        if source.is_file():
            shutil.copy2(source, notices / source.name)
    for name in ("LICENSE", "THIRD_PARTY_NOTICES.md"):
        source = ROOT / name
        if source.is_file():
            shutil.copy2(source, DIST / name)


def package() -> None:
    print("[2/2] Packaging portable ZIP ...")
    (DIST / "README-USE.txt").write_text(readme_text(), encoding="utf-8")

    tmp = ZIP.with_name(ZIP.name + ".tmp")
    if tmp.exists():
        tmp.unlink()
    with zipfile.ZipFile(tmp, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as archive:
        for path in sorted(DIST.rglob("*")):
            if path.is_file():
                name = Path("NCore") / path.relative_to(DIST)
                if name.as_posix().endswith("/core/runtime.json"):
                    raise SystemExit(f"refusing to package sensitive file: {path}")
                archive.write(path, name)
    try:
        os.replace(tmp, ZIP)
    except OSError as e:
        raise SystemExit(
            f"cannot replace {ZIP} (close it if it is open in another program): {e}"
        ) from e


def summary() -> None:
    size_mb = ZIP.stat().st_size / 1024 / 1024
    digest = hashlib.sha256(ZIP.read_bytes()).hexdigest()
    print("\nDone.")
    print(f"  folder : {DIST}")
    print(f"  zip    : {ZIP}  ({size_mb:.1f} MB)")
    print(f"  sha256 : {digest}")


def main() -> None:
    if not SPEC.is_file():
        raise SystemExit(f"spec not found: {SPEC}")
    if not README.is_file():
        raise SystemExit(f"readme template not found: {README}")
    if running_from_dist():
        raise SystemExit(
            "NCore or its xray is running from dist\\NCore — "
            "close the app, then build again."
        )
    build()
    sanitize()
    package()
    summary()


if __name__ == "__main__":
    main()
