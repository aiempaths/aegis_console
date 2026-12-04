import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from core.ingestion.schemas import GeometryProfile, IngestedTelemetryPacket


@pytest.fixture
def packet_factory():
    def build(**overrides):
        payload = {
            "timestamp": "2026-11-24T00:00:00",
            "file_processed": "sample.csv",
            "prediction": 0,
            "confidence": 0.5,
            "source_domain": "eccc_hydro",
            "timeline_marker": "2026-11-24T00:00:00",
            "core_window_vector": [1.0] * 100,
            "vector_length": 100,
            "baseline_mean": 1.0,
            "geometry": GeometryProfile(
                Mean=1.0,
                StdDev=1.0,
                Skewness=0.0,
                Kurtosis=0.0,
                Lag1=0.0,
                Range=1.0,
            ),
            "raw_passport": "",
        }
        payload.update(overrides)
        return IngestedTelemetryPacket(**payload)
    return build
