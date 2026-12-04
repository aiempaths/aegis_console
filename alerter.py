"""Post-audit ACT alerter — fires only on records that NEWLY enter ACT.

Reads decision_receipts.jsonl, dedups against alert_state.json, then:
  - shows a Windows toast via notify_toast.ps1 (disable with ALERT_TOAST_ENABLED=0)
  - optionally POSTs to ALERT_WEBHOOK_URL if set
Never blocks the audit cycle; all errors are warnings.
"""
import json
import os
import subprocess
import sys
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent
VAULT_DATA = Path(os.getenv("VAULT_DATA_DIR", r"C:\Users\KawaiiToy\Desktop\private_audit_vault\data"))
RECEIPTS_FILE = Path(os.getenv("RECEIPTS_FILE", str(VAULT_DATA / "audit_results" / "decision_receipts.jsonl")))
STATE_FILE = Path(os.getenv("ALERT_STATE_FILE", str(VAULT_DATA / "audit_results" / "alert_state.json")))
TOAST_PS1 = ROOT / "notify_toast.ps1"
WEBHOOK = os.getenv("ALERT_WEBHOOK_URL", "").strip()
TOAST_ENABLED = os.getenv("ALERT_TOAST_ENABLED", "1").strip().lower() not in {"0", "false", "no", "off"}


def load_state():
    try:
        state = json.loads(STATE_FILE.read_text(encoding="utf-8"))
        return state if isinstance(state, dict) else {"alerted": {}}
    except Exception:
        return {"alerted": {}}


def save_state(state):
    STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
    temporary = STATE_FILE.with_suffix(STATE_FILE.suffix + ".tmp")
    temporary.write_text(json.dumps(state, indent=1, sort_keys=True), encoding="utf-8")
    temporary.replace(STATE_FILE)


def fire_toast(title, message):
    if not TOAST_ENABLED or not TOAST_PS1.exists():
        return
    try:
        subprocess.run(
            ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(TOAST_PS1),
             "-Title", title, "-Message", message],
            capture_output=True, timeout=20,
        )
    except Exception as error:
        print(f"[alerter] toast failed: {error}", file=sys.stderr)


def fire_webhook(payload):
    if not WEBHOOK:
        return
    try:
        body = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(WEBHOOK, data=body, headers={"Content-Type": "application/json"})
        urllib.request.urlopen(req, timeout=10)
    except Exception as error:
        print(f"[alerter] webhook failed: {error}", file=sys.stderr)


def main():
    if not RECEIPTS_FILE.exists():
        print("[alerter] no receipts file yet; nothing to do")
        return 0
    state = load_state()
    alerted = state.setdefault("alerted", {})
    fired = 0
    for line in RECEIPTS_FILE.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = line.strip().lstrip("﻿")
        if not line:
            continue
        try:
            receipt = json.loads(line)
        except Exception:
            continue
        if str(receipt.get("operational_action", "")).upper() != "ACT":
            continue
        receipt_id = receipt.get("receipt_id")
        if not receipt_id or receipt_id in alerted:
            continue
        gte = receipt.get("gte") or {}
        title = f"ACT | {receipt.get('source')} | {receipt.get('severity')}"
        message = (
            f"{receipt.get('timestamp')} | anomaly={receipt.get('anomaly')} "
            f"class={receipt.get('classification')} gte={gte.get('verdict') or 'none'} | {receipt_id}"
        )
        fire_toast(title, message)
        fire_webhook({"event": "ACT", "receipt": receipt})
        alerted[receipt_id] = datetime.now(timezone.utc).isoformat()
        fired += 1
        print(f"[alerter] ACT alert fired: {title} | {message}")
    lifecycle_path = VAULT_DATA / "audit_results" / "audit_lifecycle_state.json"
    try:
        lifecycle = json.loads(lifecycle_path.read_text(encoding="utf-8"))
        external = lifecycle.get("EXTERNAL") or {}
        if str(external.get("action", "")).upper() == "ACT" and "EXTERNAL" not in alerted:
            per = external.get("per_source") or {}
            title = "ACT | EXTERNAL EVENT"
            message = f"fused external state ACT | driven by: {external.get('reason', '')} | per-source: {per}"
            fire_toast(title, message)
            fire_webhook({"event": "EXTERNAL_ACT", "external": external})
            alerted["EXTERNAL"] = datetime.now(timezone.utc).isoformat()
            fired += 1
            print(f"[alerter] EXTERNAL ACT alert fired: {message}")
    except Exception as error:
        print(f"[alerter] external-state check skipped: {error}", file=sys.stderr)
    if fired:
        save_state(state)
    print(f"[alerter] done; new ACT alerts fired: {fired}; total tracked: {len(alerted)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
