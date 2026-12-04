import json
from pathlib import Path
from typing import Tuple

from core.ingestion.schemas import IngestedTelemetryPacket
from core.routing.math_evaluator import SignalValidator

class ClassificationCopRouter:
    """Autonomous traffic router that evaluates signal categories statelessly
    to select whether code paths bypass or hit inference channels.
    """

    def __init__(self, rules_path: Path = None):
        self.validator = SignalValidator()
        self.rules = {"chaotic_bypass_confidence": 0.70}
        if rules_path is None:
            rules_path = Path(__file__).resolve().parents[2] / "config" / "routing_rules.json"
        if rules_path.exists():
            with open(rules_path, "r", encoding="utf-8") as stream:
                self.rules.update(json.load(stream))

    def determine_route(self, packet: IngestedTelemetryPacket) -> Tuple[str, str]:
        """Evaluates operational tokens on a packet to dictate immediate routing.

        Returns:
            Tuple[route_action, assigned_trust_tier]
        """
        trust_tier = self.validator.assess_signal_tier(packet)
        
        # Intercept Rule: Structural flatlines completely bypass LLM pipelines
        if trust_tier == "CRITICAL_SYSTEM_FLATLINE":
            return "BYPASS_TO_ALERT_BUS", trust_tier
            
        # Intercept Rule: High confidence chaotic signals are routed directly to log alerts
        if trust_tier == "CHAOTIC_HYPERBOLIC_DRIFT" and packet.confidence >= self.rules["chaotic_bypass_confidence"]:
            return "BYPASS_TO_ALERT_BUS", trust_tier
            
        # Standard Processing Track
        return "PROCEED_TO_AI_AGENT", trust_tier

