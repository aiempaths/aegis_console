import json
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, Optional, Tuple


DEFAULT_GUARDRAILS = {
    "default": {
        "max_unsupported_real_event_anomaly": 0.6,
        "strong_evidence_can_bypass": True,
        "coupling_can_bypass": True,
    },
    "sources": {
        "f107": {"max_unsupported_real_event_anomaly": 0.9, "strong_evidence_can_bypass": True},
        "geomag_dst": {"max_unsupported_real_event_anomaly": 0.6, "strong_evidence_can_bypass": True},
        "geomag_kp": {"max_unsupported_real_event_anomaly": 0.4, "strong_evidence_can_bypass": False, "coupling_can_bypass": False},
        "coops_tide": {"max_unsupported_real_event_anomaly": 0.4, "strong_evidence_can_bypass": False, "coupling_can_bypass": False},
        "ndbc": {"max_unsupported_real_event_anomaly": 0.9, "strong_evidence_can_bypass": True},
        "solar_wind": {"max_unsupported_real_event_anomaly": 0.6, "strong_evidence_can_bypass": True},
        "usgs_stream": {"max_unsupported_real_event_anomaly": 0.9, "strong_evidence_can_bypass": False},
        "mlo_co2": {"max_unsupported_real_event_anomaly": 0.9, "strong_evidence_can_bypass": False},
        "cosmic_oulu": {"max_unsupported_real_event_anomaly": 0.9, "strong_evidence_can_bypass": False},
        "eu_grid_freq": {"max_unsupported_real_event_anomaly": 0.9, "strong_evidence_can_bypass": False},
        "enso_oni": {"max_unsupported_real_event_anomaly": 0.9, "strong_evidence_can_bypass": False},
    },
}

GUARDRAILS_PATH = Path(__file__).resolve().parents[2] / "config" / "classification_guardrails.json"


def _ratio(value: float) -> float:
    return value if value <= 1.0 else value / 100.0


@lru_cache(maxsize=8)
def _load_guardrails_cached(path: str) -> Dict[str, Any]:
    config_path = Path(path)
    if not config_path.exists():
        return json.loads(json.dumps(DEFAULT_GUARDRAILS))
    try:
        config = json.loads(config_path.read_text(encoding="utf-8"))
    except (OSError, TypeError, json.JSONDecodeError):
        return json.loads(json.dumps(DEFAULT_GUARDRAILS))
    if not isinstance(config, dict):
        return json.loads(json.dumps(DEFAULT_GUARDRAILS))
    default = config.get("default") if isinstance(config.get("default"), dict) else {}
    sources = config.get("sources") if isinstance(config.get("sources"), dict) else {}
    return {"default": dict(default), "sources": dict(sources)}


def load_guardrails(path: Optional[Path] = None) -> Dict[str, Any]:
    return _load_guardrails_cached(str(path or GUARDRAILS_PATH))


def guardrails_for_source(
    source: Optional[str] = None,
    config: Optional[Dict[str, Any]] = None,
) -> Tuple[Dict[str, Any], str]:
    guardrails = config or load_guardrails()
    merged = dict(DEFAULT_GUARDRAILS["default"])
    for key, value in (guardrails.get("default") or {}).items():
        if key in merged:
            merged[key] = value
    policy = "default"
    if source:
        source_config = (guardrails.get("sources") or {}).get(str(source))
        if isinstance(source_config, dict):
            policy = "source"
            for key, value in source_config.items():
                if key in merged:
                    merged[key] = value
    try:
        merged["max_unsupported_real_event_anomaly"] = _ratio(float(merged["max_unsupported_real_event_anomaly"]))
    except (TypeError, ValueError):
        merged["max_unsupported_real_event_anomaly"] = DEFAULT_GUARDRAILS["default"]["max_unsupported_real_event_anomaly"]
    merged["strong_evidence_can_bypass"] = bool(merged["strong_evidence_can_bypass"])
    merged["coupling_can_bypass"] = bool(merged.get("coupling_can_bypass", True))
    return merged, policy


def evaluate_classification_guard(
    source: Optional[str],
    classification: str,
    anomaly: float,
    severity: str,
    regime_shift: bool,
    coupled_streams_present: bool,
    evidence_quality: str,
    config: Optional[Dict[str, Any]] = None,
) -> Optional[Dict[str, Any]]:
    if classification != "real_event" or anomaly is None:
        return None
    guard, policy = guardrails_for_source(source, config)
    limit = guard["max_unsupported_real_event_anomaly"]
    strong_bypass = bool(guard["strong_evidence_can_bypass"])
    coupling_bypass = bool(guard["coupling_can_bypass"])
    corroborated = bool(
        regime_shift
        or (coupling_bypass and coupled_streams_present)
        or (strong_bypass and evidence_quality == "strong")
    )
    if corroborated or severity in {"HIGH"} and anomaly > limit:
        return None
    if anomaly <= limit and severity in {"LOW", "MODERATE", "ELEVATED"}:
        return {
            "policy": policy,
            "source": str(source or "unknown"),
            "anomaly": round(float(anomaly), 4),
            "limit": round(limit, 4),
            "warning": (
                "unsupported real event: classification real_event lacks regime shift, coupling, or allowed "
                f"strong evidence at anomaly {float(anomaly):.4f} <= {limit:.4f}; prefer normal_but_unusual "
                "or sensor_or_processing_artifact"
            ),
        }
    return None


def apply_classification_guard(result: Dict[str, Any], guard: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    if not guard or not result.get("structured"):
        return result
    corrected = dict(result)
    corrected["classification"] = "normal_but_unusual"
    note = (
        f"Deterministic guard overrode real_event for {guard['source']}: anomaly {guard['anomaly']:.4f} "
        f"<= {guard['limit']:.4f} without allowed corroboration."
    )
    existing = str(corrected.get("classification_basis") or "").strip()
    corrected["classification_basis"] = f"{existing} {note}".strip()
    return corrected
