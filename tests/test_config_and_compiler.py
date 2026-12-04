import json
from pathlib import Path

from core.ingestion.schemas import GeometryProfile
from core.routing.math_evaluator import DEFAULT_RULES, SignalValidator
from core.transformation.markup_compiler import (
    PromptMarkupCompiler,
    build_evidence_card,
    load_source_thresholds,
    severity_band_for_source,
)


RULES_PATH = Path(__file__).resolve().parents[1] / "config" / "threshold_rules.json"
ROUTING_PATH = Path(__file__).resolve().parents[1] / "config" / "routing_rules.json"
SOURCE_THRESHOLDS_PATH = Path(__file__).resolve().parents[1] / "config" / "source_thresholds.json"


def test_rules_are_single_sourced():
    rules = json.loads(RULES_PATH.read_text(encoding="utf-8"))
    routing = json.loads(ROUTING_PATH.read_text(encoding="utf-8"))
    assert "chaotic_drift_confidence" in rules["default"]
    assert "chaotic_bypass_confidence" in routing
    assert DEFAULT_RULES["chaotic_drift_confidence"] == rules["default"]["chaotic_drift_confidence"]


def test_validator_uses_domain_override(packet_factory):
    validator = SignalValidator()
    packet = packet_factory(
        source_domain="solar_wind",
        geometry=GeometryProfile(
            Mean=0.0,
            StdDev=0.005,
            Skewness=0.0,
            Kurtosis=0.0,
            Lag1=0.0,
            Range=0.05,
        ),
    )
    assert validator.assess_signal_tier(packet) == "CRITICAL_SYSTEM_FLATLINE"


def test_compiler_populates_evidence_card(packet_factory):
    _, payload = PromptMarkupCompiler().compile_payload(packet_factory(), "VERIFIED_VOLATILE_ANOMALY")
    assert 'tier="VERIFIED_VOLATILE_ANOMALY"' in payload
    assert '<fact id="E1">engine_scores:' in payload
    assert '<fact id="E11">tail_values:' in payload
    assert "saturation=\"false\"" in payload


def test_compiler_separates_normalcy_from_severity(packet_factory):
    _, low_payload = PromptMarkupCompiler().compile_payload(packet_factory(confidence=0.1), "TIER")
    assert "normalcy=0.1000" in low_payload
    assert "anomaly=0.9000" in low_payload
    assert "severity_band=HIGH" in low_payload

    _, high_payload = PromptMarkupCompiler().compile_payload(packet_factory(confidence=0.99), "TIER")
    assert "normalcy=0.9900" in high_payload
    assert "anomaly=0.0100" in high_payload
    assert "severity_band=LOW" in high_payload


def test_compiler_passes_regime_signals(packet_factory):
    packet = packet_factory(regime_shift=True, coupled_streams=["solar_wind"])
    _, payload = PromptMarkupCompiler().compile_payload(packet, "TIER")
    assert "regime_shift=true" in payload
    assert "coupled_streams: solar_wind" in payload


def test_compiler_includes_provisional_lifecycle(packet_factory):
    lifecycle = {"state": "WATCH", "action": "WATCH", "consecutive_flagged": 1, "policy": "source"}
    _, payload = PromptMarkupCompiler().compile_payload(packet_factory(), "TIER", lifecycle=lifecycle)
    assert 'operational_action="WATCH"' in payload
    assert '<fact id="E13">provisional_lifecycle:' in payload
    assert "state=WATCH" in payload
    assert "consecutive_flagged=1" in payload


def test_compiler_escapes_xml(packet_factory):
    packet = packet_factory(file_processed="a&b.csv", source_domain="x<y")
    _, payload = PromptMarkupCompiler().compile_payload(packet, "TIER")
    assert "a&amp;b.csv" in payload
    assert "x&lt;y" in payload


def test_evidence_card_flags_saturation(packet_factory):
    card = build_evidence_card(packet_factory(confidence=0.05), "TIER")
    assert card["saturation"] is True
    assert "E3" in card["evidence_ids"]
    assert "anomaly capped at engine floor" in dict(card["facts"])["E3"]


def test_source_thresholds_default_to_current_policy():
    config = json.loads(SOURCE_THRESHOLDS_PATH.read_text(encoding="utf-8"))
    assert config["default"] == {"MODERATE": 0.2, "ELEVATED": 0.6, "HIGH": 0.8}
    assert config["sources"]["f107"] == config["default"]
    assert config["sources"]["geomag_kp"] == config["default"]


def test_severity_band_for_source_uses_source_policy(tmp_path):
    config_path = tmp_path / "source_thresholds.json"
    config_path.write_text(
        json.dumps({
            "default": {"MODERATE": 0.2, "ELEVATED": 0.6, "HIGH": 0.8},
            "sources": {"f107": {"MODERATE": 0.2, "ELEVATED": 0.7, "HIGH": 0.8}},
        }),
        encoding="utf-8",
    )
    config = load_source_thresholds(config_path)
    assert severity_band_for_source(0.65, "f107", config) == "MODERATE"
    assert severity_band_for_source(0.65, "other_source", config) == "ELEVATED"
