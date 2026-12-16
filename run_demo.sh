#!/bin/sh
# 60-second zero-feed demo of the Aegis Console (read-only, writes nothing).
# Deep Probe needs a local Ollama with a model:  ollama pull mistral
cd "$(dirname "$0")"
export CONSOLE_PORT=5010
export OUTPUT_AUDIT_DIR="$(pwd)/examples/demo"
export RECEIPTS_FILE="$OUTPUT_AUDIT_DIR/decision_receipts.jsonl"
export COLLECTOR_STATUS_FILE="$OUTPUT_AUDIT_DIR/collector_status.json"
export WATCHDOG_LOG="$OUTPUT_AUDIT_DIR/keep_system_alive.log"
[ -f venv/bin/activate ] && . venv/bin/activate
exec python aegis_console.py
