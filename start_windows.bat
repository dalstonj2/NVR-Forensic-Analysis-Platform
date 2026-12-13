@echo off
setlocal
cd /d "%~dp0"
set PYTHONPATH=%CD%\backend
"%CD%\.venv\Scripts\python.exe" -m uvicorn app.main:app --app-dir backend --host 127.0.0.1 --port 8000
