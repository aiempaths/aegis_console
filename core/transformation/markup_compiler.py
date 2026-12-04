import json
import math
import statistics
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from xml.sax.saxutils import escape, quoteattr

import yaml

from core.ingestion.schemas import IngestedTelemetryPacket
from core.routing.classification_guardrails import guardrails_for_source


DEFAULT_THRESHOLDS = {"MODERATE": 0.2, "ELEVATED": 0.6, "HIGH": 0.8}
SOURCE_THRESHOLDS_PATH = Path(__file__).resolve().parents[2] / "config" / "source_thresholds.json"


def _ratio(value: float) -> float:
    return value if value <= 1.0 else value / 100.0


def anomaly_score(value: float) -> float:
    return round(1.0 - _ratio(value), 4)


def normalcy_band(value: float) -> str:
    ratio = _ratio(value)
    if ratio <= 0.2:
        return "LOW"
    if ratio <= 0.6:
        return "MODERATE"
    if ratio <= 0.8:
        return "ELEVATED"
    return "HIGH"


confidence_band = normalcy_band


def severity_band(value: float) -> str:
    score = _ratio(value)
    if score <= 0.2:
        return "LOW"
    if score <= 0.6:
        return "MODERATE"
    if score <= 0.8:
        return "ELEVATED"
    return "HIGH"


@lru_cache(maxsize=8)
def _load_threshold_config(path: str) -> Dict[str, Any]:
    config_path = Path(path)
    if not config_path.exists():
        return {"default": dict(DEFAULT_THRESHOLDS), "sources": {}}
    try:
        config = json.loads(config_path.read_text(encoding="utf-8"))
    except (OSError, TypeError, json.JSONDecodeError):
        return {"default": dict(DEFAULT_THRESHOLDS), "sources": {}}
    if not isinstance(config, dict):
        return {"default": dict(DEFAULT_THRESHOLDS), "sources": {}}
    return config


def load_source_thresholds(path: Optional[Path] = None) -> Dict[str, Any]:
    config = _load_threshold_config(str(path or SOURCE_THRESHOLDS_PATH))
    default_raw = config.get("default") if isinstance(config.get("default"), dict) else {}
    sources_raw = config.get("sources") if isinstance(config.get("sources"), dict) else {}
    return {"default": dict(default_raw), "sources": dict(sources_raw)}


def thresholds_for_source(
    source: Optional[str] = None,
    thresholds: Optional[Dict[str, Any]] = None,
) -> Tuple[Dict[str, float], str]:
    config = thresholds or load_source_thresholds()
    merged = dict(DEFAULT_THRESHOLDS)
    for key, value in (config.get("default") or {}).items():
        if key in merged:
            try:
                merged[key] = _ratio(float(value))
            except (TypeError, ValueError):
                pass
    policy = "default"
    if source:
        source_config = (config.get("sources") or {}).get(source)
        if isinstance(source_config, dict):
            policy = "source"
            for key, value in source_config.items():
                if key in merged:
                    try:
                        merged[key] = _ratio(float(value))
                    except (TypeError, ValueError):
                        pass
    if not (0.0 < merged["MODERATE"] <= merged["ELEVATED"] <= merged["HIGH"] <= 1.0):
        merged = dict(DEFAULT_THRESHOLDS)
        policy = "default"
    return merged, policy


def severity_band_for_source(
    value: float,
    source: Optional[str] = None,
    thresholds: Optional[Dict[str, Any]] = None,
) -> str:
    score = _ratio(value)
    limits, _ = thresholds_for_source(source, thresholds)
    if score > limits["HIGH"]:
        return "HIGH"
    if score > limits["ELEVATED"]:
        return "ELEVATED"
    if score > limits["MODERATE"]:
        return "MODERATE"
    return "LOW"


def _fmt(value: float, digits: int = 4) -> str:
    if not math.isfinite(float(value)):
        return "unknown"
    text = f"{float(value):.{digits}f}"
    return "0.0000" if text == "-0.0000" else text


def _finite_values(values: List[float]) -> List[float]:
    result = []
    for value in values:
        try:
            number = float(value)
        except (TypeError, ValueError):
            continue
        if math.isfinite(number):
            result.append(number)
    return result


def build_evidence_card(
    packet: IngestedTelemetryPacket,
    trust_tier: str,
    brain_context: Optional[List[str]] = None,
    lifecycle: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    confidence_value = _ratio(packet.confidence)
    anomaly_value = anomaly_score(packet.confidence)
    source_limits, severity_policy = thresholds_for_source(str(packet.source_domain))
    severity = severity_band_for_source(anomaly_value, str(packet.source_domain), {"default": source_limits, "sources": {}})

    values = _finite_values(packet.core_window_vector)
    baseline = float(packet.baseline_mean)
    window_std = float(packet.geometry.std_dev)
    if window_std <= 0.0 and len(values) > 1:
        window_std = statistics.pstdev(values)

    peak = max(values) if values else 0.0
    trough = min(values) if values else 0.0
    latest = values[-1] if values else 0.0
    first = values[0] if values else 0.0
    window_mean = statistics.fmean(values) if values else 0.0
    window_range = peak - trough if values else 0.0

    scale = max(abs(baseline) * 0.01, window_std * 0.5, 1e-9)
    trend_delta = latest - first
    if trend_delta > scale:
        trend = "rising"
    elif trend_delta < -scale:
        trend = "falling"
    else:
        trend = "flat"

    denominator = window_std if window_std > 1e-12 else max(abs(baseline) * 1e-6, 1e-9)
    peak_z = (peak - baseline) / denominator
    latest_z = (latest - baseline) / denominator
    baseline_delta = peak - baseline
    baseline_delta_pct = (baseline_delta / abs(baseline) * 100.0) if abs(baseline) > 1e-12 else 0.0
    percent_meaningful = abs(baseline) > 1e-12 and abs(baseline_delta_pct) <= 200.0
    if percent_meaningful:
        percent_note = "usable"
    elif abs(baseline) <= 1e-12:
        percent_note = "unstable_near_zero_baseline"
    else:
        percent_note = "exceeds_200pct_use_abs_delta"
    saturated = confidence_value <= 0.1001
    tail_values = values[-12:]

    memory_text = " | ".join(str(item) for item in (brain_context or [])[:3]).strip()
    if memory_text:
        memory_text = " ".join(memory_text.split())[:600]
    else:
        memory_text = "none"

    coupled = ", ".join(str(item) for item in packet.coupled_streams) or "none"
    guardrail, guardrail_policy = guardrails_for_source(str(packet.source_domain))
    guardrail_text = (
        f"classification_guard: policy={guardrail_policy} "
        f"unsupported_real_event_max_anomaly={_fmt(guardrail['max_unsupported_real_event_anomaly'], 2)} "
        f"strong_evidence_bypass={str(guardrail['strong_evidence_can_bypass']).lower()}"
    )
    lifecycle_value = lifecycle or {}
    lifecycle_text = (
        f"provisional_lifecycle: state={lifecycle_value.get('state', 'pending')} "
        f"action={lifecycle_value.get('action', 'pending')} "
        f"consecutive_flagged={lifecycle_value.get('consecutive_flagged', 0)} "
        f"policy={lifecycle_value.get('policy', 'default')} "
        "note=final_action_is_computed_after_classification"
    )

    facts = [
        ("E1", f"engine_scores: normalcy={_fmt(confidence_value)} normalcy_band={normalcy_band(packet.confidence)} anomaly={_fmt(anomaly_value)} severity_band={severity} severity_policy={severity_policy} thresholds=MODERATE:{_fmt(source_limits['MODERATE'], 2)},ELEVATED:{_fmt(source_limits['ELEVATED'], 2)},HIGH:{_fmt(source_limits['HIGH'], 2)}"),
        ("E2", f"transition_state: regime_shift={'true' if packet.regime_shift else 'false'} prediction_state={packet.prediction}"),
        ("E3", f"score_limit: saturated={'true' if saturated else 'false'} note={'anomaly capped at engine floor; relative severity unresolved' if saturated else 'score within engine range'}"),
        ("E4", f"coupled_streams: {coupled}"),
        ("E5", f"raw_window: samples={len(values)} first={_fmt(first)} latest={_fmt(latest)} trend={trend}"),
        ("E6", f"baseline_relation: baseline_mean={_fmt(baseline)} window_mean={_fmt(window_mean)} peak={_fmt(peak)} peak_minus_baseline={_fmt(baseline_delta)} peak_delta_pct={_fmt(baseline_delta_pct, 2)} pct_note={percent_note}"),
        ("E7", f"normalized_extremes: peak_z={_fmt(peak_z, 2)} latest_z={_fmt(latest_z, 2)} trough={_fmt(trough)} window_range={_fmt(window_range)}"),
        ("E8", f"engine_geometry: mean={_fmt(packet.geometry.mean)} std_dev={_fmt(packet.geometry.std_dev)} skewness={_fmt(packet.geometry.skewness)} kurtosis={_fmt(packet.geometry.kurtosis)} lag1={_fmt(packet.geometry.lag1)} range={_fmt(packet.geometry.range)}"),
        ("E9", f"raw_window_shape: std_dev={_fmt(window_std)} samples_used={len(values)}"),
        ("E10", f"central_intelligence_memory: {memory_text}"),
        ("E13", lifecycle_text),
        ("E14", guardrail_text),
        ("E12", f"source_identity: source_domain={packet.source_domain}; use this exact token in physical_assessment, primary_hypothesis, drift_summary, and verdict"),
        ("E11", "tail_values: " + ", ".join(_fmt(value, 3) for value in tail_values)),
    ]

    return {
        "source": str(packet.source_domain),
        "file": str(packet.file_processed),
        "timeline": str(packet.timeline_marker),
        "tier": str(trust_tier),
        "normalcy": confidence_value,
        "anomaly": anomaly_value,
        "severity": severity,
        "severity_policy": severity_policy,
        "severity_thresholds": source_limits,
        "saturation": saturated,
        "pct_note": percent_note,
        "lifecycle": lifecycle_value,
        "guardrail": guardrail,
        "evidence_ids": [item[0] for item in facts],
        "facts": facts,
    }


def render_evidence_xml(card: Dict[str, Any]) -> str:
    lines = [
        "<evidence_card "
        f"source={quoteattr(card['source'])} "
        f"file={quoteattr(card['file'])} "
        f"timeline={quoteattr(card['timeline'])} "
        f"tier={quoteattr(card['tier'])} "
        f"normalcy={quoteattr(_fmt(card['normalcy']))} "
        f"anomaly={quoteattr(_fmt(card['anomaly']))} "
        f"severity_band={quoteattr(card['severity'])} "
        f"operational_action={quoteattr(str((card.get('lifecycle') or {}).get('action', 'pending')))} "
        f"saturation={quoteattr('true' if card['saturation'] else 'false')}>",
        "  <facts>",
    ]
    for evidence_id, text in card["facts"]:
        lines.append(f'    <fact id="{evidence_id}">{escape(text)}</fact>')
    lines.extend(["  </facts>", "</evidence_card>"])
    return "\n".join(lines)


class PromptMarkupCompiler:
    def __init__(self, config_path: Optional[Path] = None):
        if config_path is None:
            config_path = Path(__file__).resolve().parents[2] / "config" / "system_prompts.yaml"
        self.config_path = config_path
        self._load_templates()

    def _load_templates(self):
        if not self.config_path.exists():
            raise FileNotFoundError(f"[!] Compiler Exception: Missing config at {self.config_path}")
        with open(self.config_path, "r", encoding="utf-8") as stream:
            config_data = yaml.safe_load(stream)
        analyzer_cfg = config_data.get("telemetry_analyzer", {})
        self.system_instruction = analyzer_cfg.get("system_instruction", "")
        self.payload_template = analyzer_cfg.get("payload_template", "")

    def compile_payload(
        self,
        packet: IngestedTelemetryPacket,
        trust_tier: str,
        brain_context: Optional[List[str]] = None,
        lifecycle: Optional[Dict[str, Any]] = None,
    ) -> Tuple[str, str]:
        evidence_card = build_evidence_card(packet, trust_tier, brain_context, lifecycle)
        payload_markup = self.payload_template.format(evidence_xml=render_evidence_xml(evidence_card))
        return self.system_instruction, payload_markup
