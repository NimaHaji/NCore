# -*- mode: python ; coding: utf-8 -*-
from pathlib import Path

from PyInstaller.utils.hooks import collect_data_files

# Only bundle the known core files; never copy core/runtime.json (it can
# contain the last connected server's credentials) or stray local files.
ROOT = Path(globals().get("SPECPATH") or Path.cwd())
CORE_DIR = ROOT / "core"
CORE_FILES = ("xray.exe", "geoip.dat", "geosite.dat")

datas = [
    (str(CORE_DIR / name), "core")
    for name in CORE_FILES
    if (CORE_DIR / name).is_file()
]
# npvt source modules are frozen into the executable; only its data files
# need to be copied. Copying the whole package also copied __pycache__.
datas += [
    ("npvt/assets", "npvt/assets"),
    ("tables.json", "."),
    ("assets", "assets"),
    ("licenses", "licenses"),
    ("LICENSE", "."),
    ("THIRD_PARTY_NOTICES.md", "."),
]
datas += collect_data_files("flet")


a = Analysis(
    ['npv_app.py'],
    pathex=[],
    binaries=[],
    datas=datas,
    hiddenimports=[],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
    optimize=0,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name='NCore',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)
coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=True,
    upx_exclude=[],
    name='NCore',
)
