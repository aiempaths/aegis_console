import json
from pathlib import Path
from typing import Optional  # <-- This explicitly resolves your NameError constraint
from core.ingestion.schemas import IngestedTelemetryPacket

DEFAULT_RULES = {
    "min_range_threshold": 0.001,
    "flatline_max_std_dev": 0.0001,
    "chaotic_drift_confidence": 0.65,
}

class SignalValidator:
    """Performs stateless geometric evaluations on shape profiles to extract
    precise signal health categorizations.
    """

    def __init__(self, rules_path: Optional[Path] = None):
        if rules_path is None:
            # Safely resolve path boundaries relative to this directory
            rules_path = Path(__file__).resolve().parents[2] / "config" / "threshold_rules.json"
        self.rules_path = rules_path
        self._load_rules()

    def _load_rules(self):
        if not self.rules_path.exists():
            self.rules = {"default": dict(DEFAULT_RULES)}
            return
        with open(self.rules_path, 'r', encoding='utf-8') as f:
            self.rules = json.load(f)

    def assess_signal_tier(self, packet: IngestedTelemetryPacket) -> str:
        """Determines the exact epistemic status string of a packet."""
        domain_rules = {**DEFAULT_RULES, **self.rules.get("default", {})}
        domain_rules.update(self.rules.get(packet.source_domain, {}))
        
        # Test Constraint 1: Check for explicit system flatlining / dropouts
        if (packet.geometry.std_dev <= domain_rules["flatline_max_std_dev"] and 
            packet.geometry.range <= domain_rules["min_range_threshold"]):
            return "CRITICAL_SYSTEM_FLATLINE"

        # Test Constraint 2: Differentiate structured volatility vs chaotic drift
        if packet.prediction == 0:
            if packet.geometry.std_dev > 5.0 or abs(packet.geometry.skewness) > 1.0:
                return "VERIFIED_VOLATILE_ANOMALY"
            return "VERIFIED_LIMIT_CYCLE"
            
        # Test Constraint 3: Handle active escape trajectories
        if packet.prediction == 1:
            if packet.confidence >= domain_rules["chaotic_drift_confidence"]:
                return "CHAOTIC_HYPERBOLIC_DRIFT"
            return "UNSTABLE_STATE_TRANSITION"
            
        return "UNKNOWN_SIGNAL_TRACT"
