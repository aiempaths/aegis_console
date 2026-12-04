import json
import math
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, List, Optional


DEFAULT_LIFECYCLE_PROFILES = {
    "default": {
        "watch_severities": ["ELEVATED", "HIGH"],
        "act_severities": ["HIGH"],
        "clear_classifications": ["sensor_or_processing_artifact", "normal_but_unusual"],
        "act_classifications": ["real_event"],
        "min_windows_for_act": 2,
        "max_watch_windows": 6,
        "expire_after_s": 3600,
        "immediate_act_on_strong_high": True,
        "strong_evidence_qualities": ["strong"],
    },
    "sources": {
        "f107": {"min_windows_for_act": 1},
        "geomag_kp": {"min_windows_for_act": 2, "max_watch_windows": 8},
        "coops_tide": {"min_windows_for_act": 2, "max_watch_windows": 8},
        "ndbc": {"min_windows_for_act": 2},
        "solar_wind": {"min_windows_for_act": 2},
        "geomag_dst": {"min_windows_for_act": 2},
        "usgs_stream": {"min_windows_for_act": 2},
    },
}

LIFECYCLE_STATE_FILE = "audit_lifecycle_state.json"
LIFECYCLE_PROFILES_PATH = Path(__file__).resolve().parents[2] / "config" / "audit_lifecycle_profiles.json"

EXTERNAL_STATE_KEY = "EXTERNAL"
EXTERNAL_SOURCES = ("geomag_dst", "geomag_kp", "ndbc")


def evaluate_external_state(
    states: Dict[str, Dict[str, Any]],
    sources: tuple = EXTERNAL_SOURCES,
    now: Optional[Any] = None,
) -> Dict[str, Any]:
    """Fuse the per-source lifecycle states into one external-event state.

    ACT if any source is ACT, else WATCH if any source is WATCH, else HOLD.
    """
    current_time = _parse_time(now) or datetime.now(timezone.utc)
    per_source = {}
    for source in sources:
        state = states.get(source) if isinstance(states, dict) else None
        per_source[str(source)] = (state or {}).get("action") or (state or {}).get("state") or "unknown"
    order = {"LOW": 0, "MODERATE": 1, "ELEVATED": 2, "HIGH": 3}
    severities = [(states.get(s) or {}).get("severity", "LOW") for s in sources if isinstance(states, dict)]
    severity = max(severities, key=lambda s: order.get(str(s), 0)) if severities else "LOW"
    if "ACT" in per_source.values():
        action = "ACT"
        reason = "external ACT driven by: " + ", ".join(s for s, a in per_source.items() if a == "ACT")
    elif "WATCH" in per_source.values():
        action = "WATCH"
        reason = "external WATCH driven by: " + ", ".join(s for s, a in per_source.items() if a == "WATCH")
    else:
        action = "HOLD"
        reason = "all external sources are HOLD"
    return {
        "source": EXTERNAL_STATE_KEY,
        "state_key": EXTERNAL_STATE_KEY,
        "state": action,
        "action": action,
        "reason": reason,
        "per_source": per_source,
        "severity": str(severity),
        "classification": "real_event" if action == "ACT" else "uncertain",
        "consecutive_flagged": 0,
        "window_started_at": current_time.isoformat(),
        "evaluated_at": current_time.isoformat(),
        "gap_seconds": None,
        "regime_shift": any(bool((states.get(s) or {}).get("regime_shift")) for s in sources) if isinstance(states, dict) else False,
        "coupled_streams": [],
        "gte_verdict": "",
        "policy": "external_fused",
    }


def _parse_time(value: Any) -> Optional[datetime]:
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        return None


def _safe_int(value: Any, default: int, minimum: int = 1) -> int:
    try:
        number = int(value)
    except (TypeError, ValueError):
        return default
    return max(minimum, number)


@lru_cache(maxsize=8)
def _load_profiles_cached(path: str) -> Dict[str, Any]:
    config_path = Path(path)
    if not config_path.exists():
        return json.loads(json.dumps(DEFAULT_LIFECYCLE_PROFILES))
    try:
        config = json.loads(config_path.read_text(encoding="utf-8"))
    except (OSError, TypeError, json.JSONDecodeError):
        return json.loads(json.dumps(DEFAULT_LIFECYCLE_PROFILES))
    if not isinstance(config, dict):
        return json.loads(json.dumps(DEFAULT_LIFECYCLE_PROFILES))
    default = config.get("default") if isinstance(config.get("default"), dict) else {}
    sources = config.get("sources") if isinstance(config.get("sources"), dict) else {}
    return {"default": dict(default), "sources": dict(sources)}


def load_lifecycle_profiles(path: Optional[Path] = None) -> Dict[str, Any]:
    return _load_profiles_cached(str(path or LIFECYCLE_PROFILES_PATH))


def profiles_for_source(
    source: Optional[str] = None,
    config: Optional[Dict[str, Any]] = None,
) -> tuple:
    profiles = config or load_lifecycle_profiles()
    merged = dict(DEFAULT_LIFECYCLE_PROFILES["default"])
    for key, value in (profiles.get("default") or {}).items():
        if key in merged:
            merged[key] = value
    policy = "default"
    if source:
        source_config = (profiles.get("sources") or {}).get(str(source))
        if isinstance(source_config, dict):
            policy = "source"
            for key, value in source_config.items():
                if key in merged:
                    merged[key] = value
    merged["min_windows_for_act"] = _safe_int(merged["min_windows_for_act"], 2)
    merged["max_watch_windows"] = _safe_int(merged["max_watch_windows"], 6)
    merged["expire_after_s"] = _safe_int(merged["expire_after_s"], 3600)
    return merged, policy


def _gte_fold(decision: Dict[str, Any], common: Dict[str, Any], gte: Dict[str, Any]) -> Dict[str, Any]:
    """Fold the geometry API's two-sided GTE router verdict into HOLD/WATCH/ACT.

    - "alert" with allow_alert=true escalates to ACT.
    - "route_to_human" forces at least WATCH (overrides a HOLD, never lowers ACT/WATCH).
    - "trust", "insufficient_history", or a missing block are neutral.
    - allow_alert=false blocks only the gte-driven ACT, not corroboration-driven ACT.
    """
    verdict = str(gte.get("verdict") or "")
    allow_alert = bool(gte.get("allow_alert", False))
    if verdict == "alert" and allow_alert and decision["action"] != "ACT":
        return {
            **common,
            "state": "ACT",
            "action": "ACT",
            "reason": "gte router alert (allow_alert=true) from the two-sided /gte/score verdict",
        }
    if verdict == "route_to_human" and decision["action"] == "HOLD":
        return {
            **common,
            "state": "WATCH",
            "action": "WATCH",
            "reason": "gte router verdict route_to_human requires human review",
        }
    return decision


def evaluate_lifecycle(
    previous_state: Optional[Dict[str, Any]],
    source: str,
    severity: str,
    anomaly: float,
    classification: str = "uncertain",
    evidence_quality: str = "unknown",
    regime_shift: bool = False,
    coupled_streams: Optional[List[str]] = None,
    config: Optional[Dict[str, Any]] = None,
    now: Optional[Any] = None,
    state_key: Optional[str] = None,
    gte: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    profile, policy = profiles_for_source(source, config)
    current_time = _parse_time(now) or datetime.now(timezone.utc)
    previous = previous_state if isinstance(previous_state, dict) else {}
    expected_key = str(state_key or source)
    if previous.get("state_key") and str(previous["state_key"]) != expected_key:
        previous = {}
    last_seen = _parse_time(previous.get("last_seen_at"))
    gap_seconds = (current_time - last_seen).total_seconds() if last_seen else None
    expired = gap_seconds is None or gap_seconds > profile["expire_after_s"]
    consecutive = 0 if expired else _safe_int(previous.get("consecutive_flagged", 0), 0, minimum=0)
    window_started = current_time if expired else (_parse_time(previous.get("window_started_at")) or current_time)

    flagged = (
        severity in profile["watch_severities"]
        and classification in {"real_event", "uncertain"}
    )
    consecutive = consecutive + 1 if flagged else 0

    common = {
        "source": str(source),
        "state_key": str(state_key or source),
        "policy": policy,
        "severity": severity,
        "classification": classification,
        "anomaly": round(float(anomaly), 4) if math.isfinite(float(anomaly)) else 0.0,
        "consecutive_flagged": consecutive,
        "window_started_at": window_started.isoformat(),
        "evaluated_at": current_time.isoformat(),
        "gap_seconds": None if gap_seconds is None else round(gap_seconds, 1),
        "regime_shift": bool(regime_shift),
        "coupled_streams": list(coupled_streams or []),
        "gte_verdict": str(gte.get("verdict") or "") if isinstance(gte, dict) else "",
    }

    if classification in profile["clear_classifications"] or severity == "LOW":
        decision = {
            **common,
            "state": "HOLD",
            "action": "HOLD",
            "reason": "classification or severity is below the active-watch threshold",
        }
    elif severity in profile["act_severities"] and classification in profile["act_classifications"]:
        strong_signal = (
            bool(profile["immediate_act_on_strong_high"])
            and bool(regime_shift)
            and evidence_quality in profile["strong_evidence_qualities"]
        )
        if consecutive >= profile["min_windows_for_act"] or strong_signal:
            decision = {
                **common,
                "state": "ACT",
                "action": "ACT",
                "reason": "high-severity real event met source corroboration policy"
                if not strong_signal
                else "high-severity real event had regime shift and strong evidence",
            }
        else:
            decision = {
                **common,
                "state": "WATCH",
                "action": "WATCH",
                "reason": "elevated or high severity requires corroboration before activation",
            }
    elif severity in profile["watch_severities"]:
        if consecutive >= profile["max_watch_windows"] and severity == "HIGH":
            decision = {
                **common,
                "state": "ACT",
                "action": "ACT",
                "reason": "watch window saturated without resolution; activate operational alert",
            }
        else:
            decision = {
                **common,
                "state": "WATCH",
                "action": "WATCH",
                "reason": "elevated or high severity requires corroboration before activation",
            }
    else:
        decision = {
            **common,
            "state": "HOLD",
            "action": "HOLD",
            "reason": "no lifecycle rule triggered an active watch or alert",
        }

    if isinstance(gte, dict) and gte:
        decision = _gte_fold(decision, common, gte)
    return decision


def update_lifecycle_state(
    states: Dict[str, Dict[str, Any]],
    evaluation: Dict[str, Any],
    evidence_hash: Optional[str] = None,
) -> Dict[str, Dict[str, Any]]:
    updated = dict(states)
    state_key = evaluation.get("state_key") or evaluation["source"]
    updated[state_key] = {
        "source": evaluation["source"],
        "state_key": state_key,
        "state": evaluation["state"],
        "action": evaluation["action"],
        "reason": evaluation["reason"],
        "severity": evaluation["severity"],
        "classification": evaluation["classification"],
        "consecutive_flagged": evaluation["consecutive_flagged"],
        "window_started_at": evaluation["window_started_at"],
        "last_seen_at": evaluation["evaluated_at"],
        "policy": evaluation["policy"],
        "evidence_sha256": evidence_hash,
    }
    return updated


def load_lifecycle_state(path: Path) -> Dict[str, Dict[str, Any]]:
    if not path.exists():
        return {}
    try:
        state = json.loads(path.read_text(encoding="utf-8"))
        return state if isinstance(state, dict) else {}
    except (OSError, TypeError, json.JSONDecodeError):
        return {}


def save_lifecycle_state(states: Dict[str, Dict[str, Any]], path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(json.dumps(states, indent=2, sort_keys=True), encoding="utf-8")
    temporary.replace(path)
