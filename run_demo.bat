@echo off
rem ---------------------------------------------------------------------------
rem run_demo.bat - 60-second zero-feed demo of the Aegis Console.
rem Starts the read-only console on 127.0.0.1:5010 against the bundled demo
rem receipts in examples/demo/ (no live feeds, no credentials, writes nothing).
rem Deep Probe (/api/probe) additionally needs a local Ollama with a model:
rem   ollama pull mistral
rem ---------------------------------------------------------------------------
setlocal
set "CONSOLE_PORT=5010"
set "OUTPUT_AUDIT_DIR=%~dp0examples\demo"
set "RECEIPTS_FILE=%~dp0examples\demo\decision_receipts.jsonl"
set "COLLECTOR_STATUS_FILE=%~dp0examples\demo\collector_status.json"
set "WATCHDOG_LOG=%~dp0examples\demo\keep_system_alive.log"
if exist "%~dp0venv\Scripts\activate.bat" call "%~dp0venv\Scripts\activate.bat"
python aegis_console.py
