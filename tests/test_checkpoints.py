import importlib
import json
import sys


def build_line(record_id):
    vector = [1.0, 1.1, 1.2, 1.3, 1.4, 1.5]
    passport = (
        "[IDENTITY] TIMELINE_MARKER: 2026-11-25T00:00:00 | SOURCE: eccc_hydro\n"
        f"[PRE-ENGINE DETECTED] Core Window Vector: {vector} (Length: {len(vector)}) | Baseline Mean: 1.0\n"
        "Geometry Profile: Mean=1.0, StdDev=1.0, Skewness=0.0, Kurtosis=0.0, Lag1=0.0, Range=1.0\n"
    )
    return json.dumps({
        "record_id": record_id,
        "timestamp": "2026-11-25T00:00:00",
        "file_processed": "sample.csv",
        "prediction": 0,
        "confidence": 0.5,
        "passport": passport,
    })


def load_main(monkeypatch, tmp_path):
    analyzed = tmp_path / "analyzed"
    audit = tmp_path / "audit"
    analyzed.mkdir()
    audit.mkdir()
    monkeypatch.setenv("TARGET_DATA_DIR", str(analyzed))
    monkeypatch.setenv("OUTPUT_AUDIT_DIR", str(audit))
    monkeypatch.setenv("AUDIT_CHECKPOINT_FILE", str(audit / "audit_checkpoints.json"))
    sys.modules.pop("main", None)
    module = importlib.import_module("main")
    importlib.reload(module)
    return module, analyzed, audit


class FakeDispatcher:
    escalation_enabled = False
    model_name = "mistral:latest"

    def dispatch_agentic_audit(self, system_instruction, populated_payload, **kwargs):
        return {
            "status": "SUCCESS",
            "analysis": json.dumps({
                "severity": "MODERATE",
                "evidence_quality": "adequate",
                "evidence_refs": ["E1"],
                "physical_assessment": "Values remain near baseline.",
                "structural_assessment": "Window shape is stable.",
                "primary_hypothesis": "No material state change.",
                "alternative_explanations": ["Processing artifact"],
                "disconfirming_evidence": ["Independent sensor deviation"],
                "drift_summary": "No material drift.",
                "verdict": "No escalation required.",
                "recommended_actions": ["Continue routine sampling"],
                "cautions": ["Single window evidence"],
                "uncertainty": {"level": "low", "reasons": ["Values near baseline"]},
            }),
        }


def test_record_identity_prefers_stable_id(monkeypatch, tmp_path):
    module, _, _ = load_main(monkeypatch, tmp_path)
    assert module.record_identity("a.jsonl", 9, "{}", {"record_id": "abc"}) == "a.jsonl:abc"
    fallback = module.record_identity("a.jsonl", 9, "{}", None)
    assert fallback.startswith("a.jsonl:9:")


def test_migrate_legacy_marker_seeds_checkpoints(monkeypatch, tmp_path):
    module, analyzed, audit = load_main(monkeypatch, tmp_path)
    source = analyzed / "eccc_hydro_analysis_history.jsonl"
    source.write_text(build_line("legacy-1") + "\n", encoding="utf-8")
    marker = audit / ".eccc_hydro_analysis_history.jsonl.done"
    marker.touch()
    checkpoints = module.load_checkpoints()
    module.migrate_legacy_checkpoint(source.name, source.read_text(encoding="utf-8").splitlines(True), checkpoints)
    assert "eccc_hydro_analysis_history.jsonl:legacy-1" in checkpoints
    assert not marker.exists()


def test_appended_line_is_audited_without_reprocessing(monkeypatch, tmp_path):
    module, analyzed, audit = load_main(monkeypatch, tmp_path)
    monkeypatch.setattr(module, "LLMRequestDispatcher", FakeDispatcher)
    monkeypatch.setattr(module, "query_brain", lambda *args, **kwargs: [])

    source = analyzed / "eccc_hydro_analysis_history.jsonl"
    source.write_text(build_line("record-1") + "\n", encoding="utf-8")

    module.execute_event_driven_pipeline()
    first = json.loads((audit / "run_summary.json").read_text(encoding="utf-8"))
    assert first["newly_inspected"] == 1
    assert first["dispatched_to_ollama"] == 1
    assert first["run_mode"] == "live"
    assert first["model"] == "mistral:latest"
    assert first["config_sha256"]
    assert first["operational_actions"] == {"HOLD": 1}

    checkpoints = json.loads((audit / "audit_checkpoints.json").read_text(encoding="utf-8"))
    entry = checkpoints["eccc_hydro_analysis_history.jsonl:record-1"]
    assert entry["status"] == "ai_audited"
    assert entry["evidence_sha256"]
    assert entry["config_sha256"] == first["config_sha256"]
    assert entry["operational_action"] == "HOLD"

    with open(source, "a", encoding="utf-8") as stream:
        stream.write(build_line("record-2") + "\n")

    module.execute_event_driven_pipeline()
    second = json.loads((audit / "run_summary.json").read_text(encoding="utf-8"))
    assert second["skipped_by_checkpoint"] == 1
    assert second["newly_inspected"] == 1
    assert second["dispatched_to_ollama"] == 1

    report = (audit / "audit_report_eccc_hydro_analysis_history.txt").read_text(encoding="utf-8")
    assert report.count("AI AUDIT EVENT") == 2
    assert "Operational Action: HOLD" in report
    assert "Provenance: " in report
    assert "config_sha256=" in report
    assert "mode=live" in report
