from core.ingestion.schemas import GeometryProfile
from core.routing.cop_router import ClassificationCopRouter


ROUTER = ClassificationCopRouter()


def geometry(std_dev=1.0, range_value=1.0, skewness=0.0):
    return GeometryProfile(
        Mean=1.0,
        StdDev=std_dev,
        Skewness=skewness,
        Kurtosis=0.0,
        Lag1=0.0,
        Range=range_value,
    )


def test_structural_flatline_bypasses(packet_factory):
    packet = packet_factory(geometry=geometry(std_dev=0.0, range_value=0.0))
    assert ROUTER.determine_route(packet) == ("BYPASS_TO_ALERT_BUS", "CRITICAL_SYSTEM_FLATLINE")


def test_volatile_anomaly_goes_to_agent(packet_factory):
    packet = packet_factory(geometry=geometry(std_dev=6.0), prediction=0)
    assert ROUTER.determine_route(packet) == ("PROCEED_TO_AI_AGENT", "VERIFIED_VOLATILE_ANOMALY")


def test_stable_signal_is_limit_cycle(packet_factory):
    packet = packet_factory(geometry=geometry(skewness=0.9))
    assert ROUTER.determine_route(packet) == ("PROCEED_TO_AI_AGENT", "VERIFIED_LIMIT_CYCLE")


def test_high_confidence_chaotic_drift_bypasses(packet_factory):
    packet = packet_factory(prediction=1, confidence=0.8)
    assert ROUTER.determine_route(packet) == ("BYPASS_TO_ALERT_BUS", "CHAOTIC_HYPERBOLIC_DRIFT")


def test_low_confidence_chaotic_drift_goes_to_agent(packet_factory):
    packet = packet_factory(prediction=1, confidence=0.6)
    assert ROUTER.determine_route(packet) == ("PROCEED_TO_AI_AGENT", "UNSTABLE_STATE_TRANSITION")
