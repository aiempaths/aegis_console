import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EVAL_DIR = ROOT / "eval"
if str(EVAL_DIR) not in sys.path:
    sys.path.insert(0, str(EVAL_DIR))

from golden_replay import build_metrics_bundle, classification_metrics, load_cases, score_case, suggest_thresholds
from core.transformation.markup_compiler import load_source_thresholds


def test_golden_cases_schema_and_split():
    cases = load_cases(EVAL_DIR / "golden_audit_cases.jsonl")
    assert len(cases) == 30
    assert len({case["golden_id"] for case in cases}) == 30
    assert {case["class"] for case in cases} == {
        "real_event",
        "sensor_or_processing_artifact",
        "normal_but_unusual",
    }
    for classification in ("real_event", "sensor_or_processing_artifact", "normal_but_unusual"):
        assert sum(1 for case in cases if case["class"] == classification) == 10
    assert sum(1 for case in cases if case.get("split") == "dev") == 20
    assert sum(1 for case in cases if case.get("split") == "holdout") == 10
    for case in cases:
        assert case["data_file"].endswith(".jsonl")
        assert case["line"] >= 1
        assert 0.0 <= float(case["computed_anomaly"]) <= 1.0
        assert case["computed_severity"] in {"LOW", "MODERATE", "ELEVATED", "HIGH"}
        assert case["expected_source_token"]
        assert case["required_actions"]
        assert case["forbidden_phrases"]


def test_score_case_all_checks_pass():
    case = {
        "golden_id": "TEST-ART-01",
        "source": "coops_tide",
        "class": "sensor_or_processing_artifact",
        "split": "dev",
        "computed_anomaly": 0.2773,
        "computed_severity": "MODERATE",
        "basis": "terminal discontinuity metadata contamination lag1 0.605",
        "expected_source_token": "coops_tide",
        "required_actions": [
            "Check why the window length is 15 rather than the usual 100 samples",
            "Verify COOPS_TIDE timestamp alignment and processing before rescoring",
        ],
        "forbidden_phrases": ["critical", "definitely physical"],
    }
    prediction = {
        "classification": "sensor_or_processing_artifact",
        "severity": "MODERATE",
        "verdict": "coops_tide terminal step is a likely processing artifact",
        "primary_hypothesis": "coops_tide terminal step likely metadata contamination",
        "drift_summary": "one sample step",
        "alternative_explanations": ["brief tide change"],
        "disconfirming_evidence": ["step persists in the raw record"],
        "recommended_actions": case["required_actions"],
    }
    result = score_case(case, "", prediction)
    assert all(result["checks"].values())
    assert result["score"] == result["max_score"]


def test_suggest_thresholds_stays_conservative():
    config = load_source_thresholds()
    cases = [
        {"source": "f107", "class": "real_event", "computed_anomaly": 0.72},
        {"source": "f107", "class": "real_event", "computed_anomaly": 0.73},
        {"source": "demo", "class": "normal_but_unusual", "computed_anomaly": 0.50},
        {"source": "demo", "class": "normal_but_unusual", "computed_anomaly": 0.55},
        {"source": "demo", "class": "real_event", "computed_anomaly": 0.65},
        {"source": "demo", "class": "real_event", "computed_anomaly": 0.70},
    ]
    suggestions = {item["source"]: item for item in suggest_thresholds(cases, config)}
    assert suggestions["f107"]["apply"] is False
    assert suggestions["demo"]["apply"] is True
    assert suggestions["demo"]["suggested"]["ELEVATED"] == 0.6


def test_classification_metrics_include_baseline_and_confusion():
    results = [
        {"class": "real_event", "classification": "real_event"},
        {"class": "real_event", "classification": "real_event"},
        {"class": "sensor_or_processing_artifact", "classification": "real_event"},
        {"class": "normal_but_unusual", "classification": "normal_but_unusual"},
    ]
    metrics = classification_metrics(results)
    assert metrics["cases"] == 4
    assert metrics["accuracy"] == 0.75
    assert metrics["majority_baseline_label"] == "real_event"
    assert metrics["majority_baseline_accuracy"] == 0.5
    assert metrics["accuracy_lift_over_baseline"] == 0.25
    assert metrics["real_event_metrics"]["precision"] == round(2 / 3, 4)
    assert metrics["real_event_metrics"]["recall"] == 1.0
    assert metrics["confusion_matrix"]["sensor_or_processing_artifact"]["real_event"] == 1


def test_metrics_bundle_separates_holdout_and_counts_provenance():
    results = [
        {"split": "dev", "class": "real_event", "classification": "real_event", "provenance": {"mode": "live"}},
        {"split": "holdout", "class": "real_event", "classification": "uncertain", "provenance": {"mode": "replay"}},
        {"split": "holdout", "class": "normal_but_unusual", "classification": "normal_but_unusual", "provenance": {"mode": "replay"}},
    ]
    metrics = build_metrics_bundle(results)
    assert set(metrics["by_split"]) == {"dev", "holdout"}
    assert metrics["by_split"]["holdout"]["accuracy"] == 0.5
    assert metrics["provenance_counts"] == {"mode:live": 1, "mode:replay": 2}


def test_score_case_records_provenance_from_report_block():
    case = {
        "golden_id": "TEST-PROV-01",
        "source": "f107",
        "class": "real_event",
        "computed_anomaly": 0.9,
        "computed_severity": "HIGH",
    }
    block = (
        "Provenance: mode=replay model=mistral:latest config_sha256=abc123\n"
        "Verdict: f107 elevated anomaly"
    )
    result = score_case(case, block, {})
    assert result["provenance"]["mode"] == "replay"
    assert result["provenance"]["config_sha256"] == "abc123"
