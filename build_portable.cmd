@echo off
cd /d "%~dp0"
python -X utf8 build_portable.py %*
if errorlevel 1 pause
