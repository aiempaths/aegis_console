from pydantic import BaseModel, ConfigDict, Field
from typing import Any, Dict, List, Optional

class GeometryProfile(BaseModel):
    """Stateless representation of the trust engine's mathematical shape profile."""
    mean: float = Field(..., alias="Mean")
    std_dev: float = Field(..., alias="StdDev")
    skewness: float = Field(..., alias="Skewness")
    kurtosis: float = Field(..., alias="Kurtosis")
    lag1: float = Field(..., alias="Lag1")
    range: float = Field(..., alias="Range")

class IngestedTelemetryPacket(BaseModel):
    """The master data container passed across all middleware modules."""
    timestamp: str
    file_processed: str
    prediction: int
    confidence: float
    
    # Parsed fields pulled out from your passport blocks
    source_domain: str                 # e.g., "coops_tide", "solar_wind", "eccc_hydro"
    timeline_marker: str
    core_window_vector: List[float]    # The raw parsed metric array
    vector_length: int
    baseline_mean: float
    
    # Structured geometry profile metrics
    geometry: GeometryProfile
    regime_shift: bool = False
    coupled_streams: List[str] = Field(default_factory=list)

    raw_passport: str

    # Two-sided GTE router block emitted by the ingestion pipeline (verdict,
    # anomaly_score, closeness_normal, closeness_anomaly, allow_alert, alert_ratio)
    gte: Optional[Dict[str, Any]] = None

    model_config = ConfigDict(populate_by_name=True)