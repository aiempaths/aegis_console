import json

from core.ingestion.parser import TelemetryParser


def build_line(vector, profile="Geometry Profile: Mean=1.0, StdDev=1.0, Skewness=0.0, Kurtosis=0.0, Lag1=0.0, Range=1.0", prediction=0, confidence=0.5):
    passport = (
        f"[IDENTITY] TIMELINE_MARKER: 2026-11-24T00:00:00 | SOURCE: eccc_hydro\n"
        f"[PRE-ENGINE DETECTED] Core Window Vector: {vector} (Length: {len(vector)}) | Baseline Mean: 1.0\n"
        f"[POST-ENGINE SHAPE] {profile}\n"
    )
    return json.dumps({
        "timestamp": "2026-11-24T00:00:00",
        "file_processed": "sample.csv",
        "prediction": prediction,
        "confidence": confidence,
        "passport": passport,
    })


def test_full_vector_roundtrip():
    vector = [float(value) for value in range(100)]
    packet = TelemetryParser().parse_line(build_line(vector))
    assert packet is not None
    assert packet.vector_length == 100
    assert len(packet.core_window_vector) == 100
    assert packet.geometry.std_dev == 1.0


def test_legacy_truncated_vector_is_parsed_without_error():
    packet = TelemetryParser().parse_line(build_line([1.0, 2.0, 3.0, 4.0, 5.0, 6.0]))
    assert packet is not None
    assert len(packet.core_window_vector) == 6


def test_alternate_profile_label():
    line = build_line([1.0] * 10, profile="Profile: Mean=2.0, StdDev=3.0, Skewness=0.1, Kurtosis=0.2, Lag1=0.3, Range=4.0")
    packet = TelemetryParser().parse_line(line)
    assert packet.geometry.std_dev == 3.0
    assert packet.geometry.range == 4.0


def test_malformed_line_returns_none():
    assert TelemetryParser().parse_line("not json") is None
