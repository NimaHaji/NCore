#!/usr/bin/env python3
"""Launcher for the NPV → VLESS desktop app.

Usage:
    python npv_app.py                 # desktop window (Windows)
    python npv_app.py --web           # open in browser (debugging)
    python npv_app.py --file x.npvt   # preload an .npvt file on startup
"""

from __future__ import annotations

import argparse
import sys
import os
from pathlib import Path

# --- اصلاح جدید: تنظیم مسیر اجرای برنامه ---
# اگر برنامه بسته‌بندی شده باشد (PyInstaller)، پوشه _MEIPASS را به عنوان مسیر فعلی تنظیم می‌کند
# اگر از سورس اجرا شود، پوشه فعلی را تنظیم می‌کند
if getattr(sys, 'frozen', False) and hasattr(sys, '_MEIPASS'):
    os.chdir(sys._MEIPASS)
else:
    os.chdir(Path(__file__).resolve().parent)

# اضافه کردن مسیر به sys.path برای ایمپورت‌های داخلی
sys.path.insert(0, str(Path(__file__).resolve().parent))


def main() -> None:
    parser = argparse.ArgumentParser(description="NPV → VLESS desktop app")
    parser.add_argument("--web", action="store_true", help="run in the browser instead of a desktop window")
    parser.add_argument("--file", help="preload an .npvt file on startup")
    parser.add_argument("--port", type=int, default=8555, help="web mode port (default 8555)")
    args = parser.parse_args()

    from gui import main as gui_main

    gui_main.run(web=args.web, preload=Path(args.file) if args.file else None, port=args.port)


if __name__ == "__main__":
    main()