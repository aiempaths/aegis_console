from core.routing.audit_lifecycle import (
    evaluate_lifecycle,
    load_lifecycle_profiles,
    load_lifecycle_state,
    save_lifecycle_state,
    update_lifecycle_state,
)


def test_high_real_event_waits_for_corroboration_by_default():
    config = load_lifecycle_profiles()
    evaluation = evaluate_lifecycle(
        {},
        "solar_wind",
        "HIGH",
        0.9,
        classification="real_event",
        evidence_quality="adequate",
        config=config,
    )
    assert evaluation["state"] == "WATCH"
    assert evaluation["action"] == "WATCH"
    assert evaluation["consecutive_flagged"] == 1


def test_strong_high_real_event_can_act_immediately():
    config = load_lifecycle_profiles()
    evaluation = evaluate_lifecycle(
        {},
        "solar_wind",
        "HIGH",
        0.9,
        classification="real_event",
        evidence_quality="strong",
        regime_shift=True,
        config=config,
    )
    assert evaluation["state"] == "ACT"
    assert "strong evidence" in evaluation["reason"]


def test_source_profile_can_lower_corroboration_threshold():
    config = load_lifecycle_profiles()
    evaluation = evaluate_lifecycle(
        {},
        "f107",
        "HIGH",
        0.9,
        classification="real_event",
        evidence_quality="adequate",
        config=config,
    )
    assert evaluation["action"] == "ACT"
    assert evaluation["policy"] == "source"


def test_artifact_and_low_severity_hold():
    config = load_lifecycle_profiles()
    artifact = evaluate_lifecycle(
        {},
        "coops_tide",
        "HIGH",
        0.9,
        classification="sensor_or_processing_artifact",
        evidence_quality="strong",
        regime_shift=True,
        config=config,
    )
    low = evaluate_lifecycle({}, "ndbc", "LOW", 0.1, classification="uncertain", config=config)
    assert artifact["action"] == "HOLD"
    assert low["action"] == "HOLD"


def test_state_persists_and_advances_consecutive_windows(tmp_path):
    config = load_lifecycle_profiles()
    first = evaluate_lifecycle(
        {},
        "geomag_kp",
        "ELEVATED",
        0.7,
        classification="real_event",
        config=config,
    )
    states = update_lifecycle_state({}, first, "hash-one")
    path = tmp_path / "audit_lifecycle_state.json"
    save_lifecycle_state(states, path)
    loaded = load_lifecycle_state(path)
    second = evaluate_lifecycle(
        loaded.get("geomag_kp"),
        "geomag_kp",
        "ELEVATED",
        0.7,
        classification="real_event",
        config=config,
    )
    assert second["action"] == "WATCH"
    assert second["consecutive_flagged"] == 2
