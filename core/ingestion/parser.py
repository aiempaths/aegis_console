import json
import re
from typing import Optional
from core.ingestion.schemas import IngestedTelemetryPacket, GeometryProfile

class TelemetryParser:
    """Stateless text parser optimized for processing multi-domain audit scripts."""
    
    def __init__(self):
        # RegEx blocks matching your specific log patterns
        self.marker_pattern = re.compile(r"TIMELINE_MARKER:\s*([^\s|]+)")
        self.source_pattern = re.compile(r"SOURCE:\s*([^\s\n]+)")
        self.vector_pattern = re.compile(r"Core Window Vector:\s*(\[[^\]]+\])")
        self.len_pattern = re.compile(r"\(Length:\s*(\d+)\)")
        self.base_mean_pattern = re.compile(r"Baseline Mean:\s*([0-9.-]+)")
        
        # Pulls out key=value tokens from the profile blocks dynamically
        self.profile_pattern = re.compile(r"Geometry Profile:\s*([^\n]+)")

    def parse_line(self, raw_line: str) -> Optional[IngestedTelemetryPacket]:
        """Slices a raw script line into a validated data packet configuration."""
        try:
            # Step 1: Ingest the base JSON structure wrapping the line
            base_data = json.loads(raw_line)
            passport_text = base_data.get("passport", "")
            
            # Step 2: Unpack Passport Lineage Tokens via RegEx
            source_match = self.source_pattern.search(passport_text)
            marker_match = self.marker_pattern.search(passport_text)
            vector_match = self.vector_pattern.search(passport_text)
            len_match = self.len_pattern.search(passport_text)
            base_mean_match = self.base_mean_pattern.search(passport_text)
            
            source_domain = source_match.group(1) if source_match else "unknown"
            timeline_marker = marker_match.group(1) if marker_match else base_data.get("timestamp", "unknown")
            
            # Extract and convert raw float telemetry arrays cleanly
            core_vector = []
            if vector_match:
                vector_str = vector_match.group(1)
                core_vector = [float(x) for x in json.loads(vector_str)]
                
            vector_length = int(len_match.group(1)) if len_match else len(core_vector)
            baseline_mean = float(base_mean_match.group(1)) if base_mean_match else 0.0

            # Step 3: Unpack Geometry Profile Statistics
            profile_match = self.profile_pattern.search(passport_text)
            profile_metrics = {}
            
            if profile_match:
                # Splitting out tokens like "Mean=0.0000, StdDev=0.0000"
                kv_pairs = profile_match.group(1).split(",")
                for pair in kv_pairs:
                    if "=" in pair:
                        k, v = pair.split("=")
                        profile_metrics[k.strip()] = float(v.strip())
            else:
                # Support alternative log key labels ("Profile:")
                alt_match = re.search(r"Profile:\s*([^\n]+)", passport_text)
                if alt_match:
                    kv_pairs = alt_match.group(1).split(",")
                    for pair in kv_pairs:
                        if "=" in pair:
                            k, v = pair.split("=")
                            profile_metrics[k.strip()] = float(v.strip())

            # Fallback values if shape profiling was caught clean on initialization
            geometry_obj = GeometryProfile(
                Mean=profile_metrics.get("Mean", 0.0),
                StdDev=profile_metrics.get("StdDev", 0.0),
                Skewness=profile_metrics.get("Skewness", 0.0),
                Kurtosis=profile_metrics.get("Kurtosis", 0.0),
                Lag1=profile_metrics.get("Lag1", 0.0),
                Range=profile_metrics.get("Range", 0.0)
            )

            # Step 4: Insert into strict verified master payload
            return IngestedTelemetryPacket(
                timestamp=base_data.get("timestamp"),
                file_processed=base_data.get("file_processed"),
                prediction=base_data.get("prediction"),
                confidence=base_data.get("confidence"),
                source_domain=source_domain,
                timeline_marker=timeline_marker,
                core_window_vector=core_vector,
                vector_length=vector_length,
                baseline_mean=baseline_mean,
                geometry=geometry_obj,
                regime_shift=bool(base_data.get("regime_shift", False)),
                coupled_streams=list(base_data.get("coupled_streams") or []),
                raw_passport=passport_text,
                gte=base_data.get("gte"),
            )
            
        except Exception as e:
            # Stateless fault safety: Log corrupt lines without stopping the stream runtime
            return None