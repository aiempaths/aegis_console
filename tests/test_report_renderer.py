from core.transformation.report_renderer import (
    build_digest,
    parse_provenance,
    parse_structured_analysis,
    render_event,
    validate_analysis,
)


def test_parse_structured_analysis():
    result = parse_structured_analysis(
        '{"severity":"HIGH","classification":"real_event","evidence_quality":"strong","evidence_refs":["E1","E3"],"primary_hypothesis":"A real surge","alternative_explanations":["sensor gain change"],"disconfirming_evidence":["return to baseline"],"verdict":"Escalate for confirmation","recommended_actions":["check upstream sensor"],"cautions":["score at engine floor"],"uncertainty":{"level":"moderate","reasons":["single window"]}}'
    )
    assert result["structured"] is True
    assert result["severity"] == "HIGH"
    assert result["classification"] == "real_event"
    assert result["evidence_quality"] == "strong"
    assert result["evidence_refs"] == ["E1", "E3"]
    assert result["primary_hypothesis"] == "A real surge"
    assert result["alternative_explanations"] == ["sensor gain change"]
    assert result["disconfirming_evidence"] == ["return to baseline"]
    assert result["verdict"] == "Escalate for confirmation"
    assert result["recommended_actions"] == ["check upstream sensor"]
    assert result["uncertainty_level"] == "moderate"

    legacy = parse_structured_analysis("plain model prose")
    assert legacy["structured"] is False
    assert legacy["severity"] == "UNKNOWN"
    assert legacy["classification"] == "uncertain"


def test_validate_analysis_flags_semantic_errors():
    result = parse_structured_analysis('{"severity":"MODERATE","evidence_quality":"limited","verdict":"high confidence critical insufficient evidence"}')
    warnings = validate_analysis(result, "HIGH", True, "high confidence critical insufficient evidence")
    joined = " ".join(warnings)
    assert "disagrees" in joined
    assert "high-confidence language" in joined
    assert "regime_shift=true" in joined
    assert "primary hypothesis" in joined
    assert "disconfirming evidence" in joined


def test_validate_analysis_flags_classification_errors():
    result = parse_structured_analysis(
        '{"severity":"MODERATE","classification":"normal_but_unusual","evidence_quality":"adequate","evidence_refs":["E1"],"primary_hypothesis":"coops_tide is routine","alternative_explanations":["sensor fault"],"disconfirming_evidence":["persistent step"],"drift_summary":"bounded tide motion","verdict":"coops_tide remains routine","cautions":["single station"],"uncertainty":{"level":"moderate","reasons":["one window"]}}'
    )
    warnings = validate_analysis(
        result,
        "MODERATE",
        False,
        "",
        ["E1"],
        False,
        "coops_tide",
        "usable",
        False,
        "sensor_or_processing_artifact",
    )
    joined = " ".join(warnings)
    assert "classification normal_but_unusual disagrees with expected sensor_or_processing_artifact" in joined


def test_validate_analysis_flags_ungrounded_and_duplicate_output():
    result = parse_structured_analysis(
        '{"severity":"MODERATE","evidence_quality":"adequate","evidence_refs":["E99"],"primary_hypothesis":"Surge","alternative_explanations":["noise"],"disconfirming_evidence":["flatline"],"drift_summary":"Signal is elevated above baseline","verdict":"Signal is elevated above baseline","cautions":["monitor closely"],"uncertainty":{"level":"low","reasons":["clear evidence"]}}'
    )
    warnings = validate_analysis(result, "MODERATE", False, "", ["E1", "E2"], False)
    joined = " ".join(warnings)
    assert "unknown evidence IDs" in joined
    assert "duplicates drift_summary" in joined
    assert "cautions are generic" in joined


def test_render_event_contains_deterministic_header_and_computed_severity():
    result = parse_structured_analysis(
        '{"severity":"LOW","classification":"sensor_or_processing_artifact","evidence_quality":"strong","evidence_refs":["E1"],"primary_hypothesis":"Sensor gain shift","alternative_explanations":["real surge"],"disconfirming_evidence":["independent sensor agrees"],"drift_summary":"Novel pattern","verdict":"Do not escalate yet","cautions":["single station"],"uncertainty":{"level":"moderate","reasons":["one window"]}}'
    )
    rendered = render_event(
        {
            "line": 3,
            "source": "f107",
            "tier": "VERIFIED_VOLATILE_ANOMALY",
            "normalcy": 0.1,
            "anomaly": 0.9,
            "severity": "HIGH",
            "regime_shift": True,
            "operational_action": "WATCH",
            "lifecycle": {"state": "WATCH", "action": "WATCH", "consecutive_flagged": 1, "reason": "needs corroboration"},
            "provenance": {"mode": "live", "model": "mistral:latest", "config_sha256": "abc123"},
        },
        result,
        [],
    )
    assert "Normalcy: 0.1000 | Anomaly: 0.9000 | Severity: HIGH | RegimeShift: true" in rendered
    assert "Source Domain: f107" in rendered
    assert "\nSeverity: HIGH\n" in rendered
    assert "\nSeverity: LOW\n" not in rendered
    assert "Classification: sensor_or_processing_artifact" in rendered
    assert "Evidence Refs: E1" in rendered
    assert "Primary Hypothesis: Sensor gain shift" in rendered
    assert "Verdict: Do not escalate yet" in rendered
    assert "Uncertainty: moderate" in rendered
    assert "Operational Action: WATCH" in rendered
    assert "Lifecycle State: WATCH | Consecutive: 1" in rendered
    parsed = parse_provenance(rendered)
    assert parsed["mode"] == "live"
    assert parsed["model"] == "mistral:latest"
    assert parsed["config_sha256"] == "abc123"


def test_build_digest_reads_report_headers(tmp_path):
    report = tmp_path / "audit_report_f107_analysis_history.txt"
    report.write_text(
        "[LINE 1] AI AUDIT EVENT | Tier: TIER | Normalcy: 0.1000 | Anomaly: 0.9000 | Severity: HIGH | RegimeShift: true\n"
        "Severity: HIGH\n"
        "Classification: real_event\n"
        "Operational Action: ACT\n"
        "Lifecycle State: ACT | Consecutive: 2 | Reason: corroborated\n"
        "Provenance: mode=live model=mistral:latest config_sha256=abc123\n"
        "Verdict: Severe drift detected\n"
        "QUALITY WARNING: test warning\n"
        + "-" * 80 + "\n",
        encoding="utf-8",
    )
    digest = build_digest(tmp_path)
    text = digest.read_text(encoding="utf-8")
    assert "HIGH: 1" in text
    assert "Structured events: 1" in text
    assert "Legacy events: 0" in text
    assert "Regime shifts flagged: 1" in text
    assert "real_event: 1" in text
    assert "Severe drift detected" in text
    assert "ACT: 1" in text
    assert "Events with provenance: 1/1" in text
    assert "mode live: 1" in text
    assert "model mistral:latest: 1" in text
    assert "config_sha256 abc123" in text
