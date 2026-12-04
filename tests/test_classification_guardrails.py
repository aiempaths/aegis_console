from core.routing.classification_guardrails import (
    apply_classification_guard,
    evaluate_classification_guard,
    guardrails_for_source,
)
from core.transformation.report_renderer import parse_structured_analysis, validate_analysis


def test_guardrail_blocks_low_anomaly_real_event_without_corroboration():
    guard = evaluate_classification_guard(
        "geomag_kp",
        "real_event",
        0.30,
        "MODERATE",
        regime_shift=False,
        coupled_streams_present=False,
        evidence_quality="strong",
    )
    assert guard is not None
    assert "unsupported real event" in guard["warning"]
    assert guard["policy"] == "source"


def test_guardrail_allows_strong_source_when_policy_permits():
    guard = evaluate_classification_guard(
        "geomag_dst",
        "real_event",
        0.31,
        "MODERATE",
        regime_shift=False,
        coupled_streams_present=False,
        evidence_quality="strong",
    )
    assert guard is None


def test_guardrail_allows_regime_shift_real_event():
    guard = evaluate_classification_guard(
        "coops_tide",
        "real_event",
        0.72,
        "ELEVATED",
        regime_shift=True,
        coupled_streams_present=False,
        evidence_quality="adequate",
    )
    assert guard is None


def test_guardrail_for_source_uses_config_limit():
    profile, policy = guardrails_for_source("geomag_kp")
    assert policy == "source"
    assert profile["max_unsupported_real_event_anomaly"] == 0.4
    assert profile["strong_evidence_can_bypass"] is False


def test_validate_analysis_requires_exact_source_token_everywhere():
    result = parse_structured_analysis(
        '{"severity":"MODERATE","classification":"normal_but_unusual","classification_basis":"quiet kp range","evidence_quality":"adequate","evidence_refs":["E1"],"physical_assessment":"geomag_kp stays quiet","primary_hypothesis":"geomag_kp routine fluctuation","drift_summary":"geomagnetic values drift within quiet range","verdict":"geomag_kp is normal but unusual","alternative_explanations":["sensor fault"],"disconfirming_evidence":["later storm-level reading"],"uncertainty":{"level":"low","reasons":["stable window"]}}'
    )
    warnings = validate_analysis(result, "MODERATE", False, "", ["E1"], False, "geomag_kp")
    joined = " ".join(warnings)
    assert "did not name source domain geomag_kp exactly" in joined
    assert "drift_summary" in joined


def test_validate_analysis_flags_missing_classification_basis_and_unsupported_real_event():
    result = parse_structured_analysis(
        '{"severity":"MODERATE","classification":"real_event","evidence_quality":"strong","evidence_refs":["E1"],"physical_assessment":"coops_tide is rising","primary_hypothesis":"coops_tide physical surge","drift_summary":"coops_tide rising","verdict":"coops_tide real surge","alternative_explanations":["processing artifact"],"disconfirming_evidence":["return to tide baseline"],"uncertainty":{"level":"moderate","reasons":["one window"]}}'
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
        anomaly=0.30,
    )
    joined = " ".join(warnings)
    assert "no classification basis" in joined
    assert "unsupported real event" in joined


def test_guardrail_blocks_coupled_low_anomaly_for_normal_prone_source():
    guard = evaluate_classification_guard(
        "coops_tide",
        "real_event",
        0.25,
        "MODERATE",
        regime_shift=False,
        coupled_streams_present=True,
        evidence_quality="strong",
    )
    assert guard is not None
    assert guard["limit"] == 0.4


def test_apply_classification_guard_overrides_real_event():
    result = {
        "structured": True,
        "classification": "real_event",
        "classification_basis": "routine tide window",
    }
    guard = evaluate_classification_guard(
        "coops_tide",
        "real_event",
        0.25,
        "MODERATE",
        regime_shift=False,
        coupled_streams_present=True,
        evidence_quality="strong",
    )
    corrected = apply_classification_guard(result, guard)
    assert corrected["classification"] == "normal_but_unusual"
    assert "Deterministic guard overrode real_event" in corrected["classification_basis"]
