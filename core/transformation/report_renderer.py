import json
import re
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from core.routing.classification_guardrails import evaluate_classification_guard
from core.transformation.markup_compiler import anomaly_score, severity_band


VALID_SEVERITIES = {"LOW", "MODERATE", "ELEVATED", "HIGH"}
VALID_EVIDENCE_QUALITY = {"limited", "adequate", "strong"}
VALID_UNCERTAINTY = {"low", "moderate", "high"}
VALID_CLASSIFICATIONS = {
    "real_event",
    "sensor_or_processing_artifact",
    "normal_but_unusual",
    "uncertain",
}
HEADER_NEW = re.compile(
    r"\[LINE (\d+)\] AI AUDIT EVENT \| Tier: (.+?) \| Normalcy: ([0-9.]+) \| Anomaly: ([0-9.]+) \| Severity: ([A-Z]+) \| RegimeShift: (true|false)"
)
HEADER_OLD = re.compile(
    r"\[LINE (\d+)\] AI AUDIT EVENT \| Tier: (.+?) \| Conf: ([0-9.]+) \| Band: ([A-Z]+)"
)
VERDICT_RE = re.compile(r"^\s*Verdict:\s*(.+)$", re.IGNORECASE | re.MULTILINE)
LEGACY_VERDICT_RE = re.compile(r"VERDICT:\s*([^*\n]{3,})", re.IGNORECASE)
QUALITY_RE = re.compile(r"QUALITY WARNING:")
CLASSIFICATION_RE = re.compile(r"^\s*Classification:\s*([A-Za-z_]+)\s*$", re.IGNORECASE | re.MULTILINE)
PROVENANCE_RE = re.compile(r"^\s*Provenance:\s*(.+?)\s*$", re.IGNORECASE | re.MULTILINE)
OPERATIONAL_ACTION_RE = re.compile(r"^\s*Operational Action:\s*([A-Z]+)\s*$", re.IGNORECASE | re.MULTILINE)
LIFECYCLE_STATE_RE = re.compile(r"^\s*Lifecycle State:\s*([A-Z]+)\s*\|", re.IGNORECASE | re.MULTILINE)
UNSTRUCTURED_MARKER = "RAW MODEL OUTPUT:"


def _clean_text(value: Any, limit: int = None) -> str:
    text = value if isinstance(value, str) else str(value)
    text = " ".join(text.split()).strip("* ")
    if limit and len(text) > limit:
        return text[:limit].rstrip() + "..."
    return text


def _as_list(value: Any) -> List[str]:
    if isinstance(value, list):
        return [_clean_text(item) for item in value if str(item).strip()]
    if isinstance(value, str) and value.strip():
        return [_clean_text(value)]
    return []


def _as_dict(value: Any) -> Dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _normalized(text: str) -> str:
    return re.sub(r"[^a-z0-9 ]", "", (text or "").lower()).strip()


def _is_duplicate(first: str, second: str) -> bool:
    left, right = _normalized(first), _normalized(second)
    if not left or not right:
        return False
    if left == right:
        return True
    shorter, longer = (left, right) if len(left) <= len(right) else (right, left)
    return len(shorter) >= 30 and shorter in longer


def parse_provenance(block: str) -> Dict[str, str]:
    match = PROVENANCE_RE.search(block or "")
    if not match:
        return {}
    result = {}
    for part in match.group(1).split():
        if "=" not in part:
            continue
        key, value = part.split("=", 1)
        result[key.strip().lower()] = value.strip()
    return result


def parse_operational_action(block: str) -> str:
    match = OPERATIONAL_ACTION_RE.search(block or "")
    return match.group(1).upper() if match else "unknown"


def parse_structured_analysis(analysis: str) -> Dict[str, Any]:
    raw = analysis or ""
    parsed = None
    try:
        parsed = json.loads(raw)
    except (TypeError, json.JSONDecodeError):
        start = raw.find("{")
        end = raw.rfind("}")
        if start >= 0 and end > start:
            try:
                parsed = json.loads(raw[start:end + 1])
            except json.JSONDecodeError:
                parsed = None

    if not isinstance(parsed, dict):
        return {
            "structured": False,
            "severity": "UNKNOWN",
            "classification": "uncertain",
            "classification_basis": "",
            "evidence_quality": "unknown",
            "evidence_refs": [],
            "physical_assessment": "",
            "structural_assessment": "",
            "primary_hypothesis": "",
            "alternative_explanations": [],
            "disconfirming_evidence": [],
            "drift_summary": _clean_text(raw, 180),
            "verdict": _clean_text(raw, 180),
            "recommended_actions": [],
            "cautions": [],
            "uncertainty_level": "unknown",
            "uncertainty_reasons": [],
            "raw": raw,
        }

    severity = str(parsed.get("severity", "")).upper()
    if severity not in VALID_SEVERITIES:
        severity = "UNKNOWN"
    classification = _clean_text(parsed.get("classification", "uncertain")).lower()
    if classification not in VALID_CLASSIFICATIONS:
        classification = "uncertain"
    evidence_quality = _clean_text(parsed.get("evidence_quality", "unknown")).lower()
    if evidence_quality not in VALID_EVIDENCE_QUALITY:
        evidence_quality = "unknown"
    uncertainty = _as_dict(parsed.get("uncertainty"))
    uncertainty_level = _clean_text(uncertainty.get("level", "unknown")).lower()
    if uncertainty_level not in VALID_UNCERTAINTY:
        uncertainty_level = "unknown"

    return {
        "structured": True,
        "severity": severity,
        "classification": classification,
        "classification_basis": _clean_text(parsed.get("classification_basis", "")),
        "evidence_quality": evidence_quality,
        "evidence_refs": _as_list(parsed.get("evidence_refs")),
        "physical_assessment": _clean_text(parsed.get("physical_assessment", "")),
        "structural_assessment": _clean_text(parsed.get("structural_assessment", "")),
        "primary_hypothesis": _clean_text(parsed.get("primary_hypothesis", "")),
        "alternative_explanations": _as_list(parsed.get("alternative_explanations")),
        "disconfirming_evidence": _as_list(parsed.get("disconfirming_evidence")),
        "drift_summary": _clean_text(parsed.get("drift_summary", "")),
        "verdict": _clean_text(parsed.get("verdict", "")),
        "recommended_actions": _as_list(parsed.get("recommended_actions")),
        "cautions": _as_list(parsed.get("cautions")),
        "uncertainty_level": uncertainty_level,
        "uncertainty_reasons": _as_list(uncertainty.get("reasons")),
        "raw": raw,
    }


def validate_analysis(
    result: Dict[str, Any],
    expected_severity: str,
    regime_shift: bool,
    raw_analysis: str,
    evidence_ids: Optional[List[str]] = None,
    saturation: bool = False,
    source: Optional[str] = None,
    pct_note: Optional[str] = None,
    coupled_streams_present: Optional[bool] = None,
    expected_class: Optional[str] = None,
    anomaly: Optional[float] = None,
) -> List[str]:
    warnings = []
    text = (raw_analysis or "").lower()

    if not result.get("structured"):
        warnings.append("model did not return valid JSON; rendered as unstructured prose")
    if result.get("severity") != expected_severity:
        warnings.append(f"model severity {result.get('severity')} disagrees with computed severity {expected_severity}")
    if re.search(r"high(?: level of)? confidence", text):
        warnings.append("model used ambiguous high-confidence language; use evidence or severity wording")
    if re.search(r"\b(definitely|clearly|certainly)\b", text):
        warnings.append("model used absolute certainty language; state uncertainty explicitly")
    if expected_severity == "LOW" and re.search(r"\b(critical|severe)\b", text):
        warnings.append("model used critical language despite severity=LOW")
    if expected_severity in {"LOW", "MODERATE"} and re.search(r"\bsignificant\b", text):
        warnings.append("model used significant language despite severity below ELEVATED")
    if expected_severity in {"ELEVATED", "HIGH"} and re.search(
        r"\b(mild|near baseline|slight(?:ly)?)\s+(deviation|anomaly|drift|increase|surge|state|change)\b|"
        r"(?:deviation|anomaly|drift|surge|change)\b.{0,30}\b(mild|slight)\b",
        text,
    ):
        warnings.append("model downgraded elevated severity with mild language")
    if re.search(r"\b(elevated normalcy|high normalcy)\b", text):
        warnings.append("model inverted normalcy semantics; high anomaly means low normalcy")
    if "strong evidence" in text and "limited evidence" in text:
        warnings.append("model asserted strong evidence and limited evidence in the same output")
    if re.search(r"\b\d{3,}(?:\.\d+)?%", text):
        warnings.append("model quoted an implausible percent delta; use absolute delta or z-score")
    if pct_note == "usable" and "near-zero baseline" in text:
        warnings.append("model claimed a near-zero baseline despite a usable baseline in evidence")
    if coupled_streams_present is False and "coupled stream" in text:
        warnings.append("model claimed coupling despite no coupled streams in evidence")
    if regime_shift and "insufficient evidence" in text and result.get("evidence_quality") in {"limited", "unknown"}:
        warnings.append("regime_shift=true; low normalcy must not be treated as insufficient evidence")
    if expected_severity == "HIGH" and "insufficient evidence" in text and result.get("evidence_quality") != "limited":
        warnings.append("model used insufficient-evidence language despite severity=HIGH")

    if evidence_ids is not None:
        refs = result.get("evidence_refs") or []
        if not refs:
            warnings.append("model supplied no evidence_refs; interpretation is not grounded")
        else:
            unknown_refs = [ref for ref in refs if ref not in evidence_ids]
            if unknown_refs:
                warnings.append(f"model cited unknown evidence IDs: {', '.join(unknown_refs)}")

    if result.get("structured"):
        if result.get("classification") == "uncertain":
            warnings.append("model supplied no valid classification")
        if expected_class and result.get("classification") != expected_class:
            warnings.append(f"model classification {result.get('classification')} disagrees with expected {expected_class}")
        if not result.get("classification_basis"):
            warnings.append("model supplied no classification basis")
        if anomaly is not None:
            guard = evaluate_classification_guard(
                source,
                result.get("classification", "uncertain"),
                float(anomaly),
                expected_severity,
                bool(regime_shift),
                bool(coupled_streams_present),
                result.get("evidence_quality", "unknown"),
            )
            if guard:
                warnings.append(guard["warning"])
        if source:
            source_fields = {
                "physical_assessment": result.get("physical_assessment", ""),
                "primary_hypothesis": result.get("primary_hypothesis", ""),
                "drift_summary": result.get("drift_summary", ""),
                "verdict": result.get("verdict", ""),
            }
            missing_source_fields = [
                name for name, value in source_fields.items() if str(source).lower() not in str(value).lower()
            ]
            if missing_source_fields:
                warnings.append(
                    f"model did not name source domain {source} exactly in {', '.join(missing_source_fields)}"
                )
        if not result.get("primary_hypothesis"):
            warnings.append("model supplied no primary hypothesis")
        if not result.get("alternative_explanations"):
            warnings.append("model supplied no alternative explanations")
        if not result.get("disconfirming_evidence"):
            warnings.append("model supplied no disconfirming evidence")
        if _is_duplicate(result.get("drift_summary", ""), result.get("verdict", "")):
            warnings.append("model verdict duplicates drift_summary; verdict must state operational meaning")
        if result.get("uncertainty_level") == "unknown":
            warnings.append("model supplied no valid uncertainty level")
        cautions = result.get("cautions") or []
        generic_terms = ("monitor", "investigate further", "ensure safety", "follow up")
        if cautions and all(any(term in caution.lower() for term in generic_terms) for caution in cautions):
            warnings.append("model cautions are generic; tie cautions to evidence, saturation, coupling, or domain")

    if saturation:
        combined = " ".join([
            result.get("drift_summary", ""),
            result.get("verdict", ""),
            " ".join(result.get("cautions") or []),
            " ".join(result.get("uncertainty_reasons") or []),
        ]).lower()
        if not any(token in combined for token in ("floor", "cap", "capped", "saturat", "unresolved")):
            warnings.append("anomaly score is at engine floor; model did not state that relative severity is unresolved")

    return warnings


def render_event(metadata: Dict[str, Any], result: Dict[str, Any], warnings: List[str]) -> str:
    computed_severity = metadata["severity"]
    lines = [
        "[LINE {line}] AI AUDIT EVENT | Tier: {tier} | Normalcy: {normalcy:.4f} | Anomaly: {anomaly:.4f} | Severity: {severity} | RegimeShift: {regime_shift}".format(
            line=metadata["line"],
            tier=metadata["tier"],
            normalcy=metadata["normalcy"],
            anomaly=metadata["anomaly"],
            severity=computed_severity,
            regime_shift="true" if metadata["regime_shift"] else "false",
        ),
    ]
    if metadata.get("source"):
        lines.append(f"Source Domain: {metadata['source']}")
    lines.extend([
        f"Severity: {computed_severity}",
        f"Classification: {result.get('classification', 'uncertain')}",
        f"Classification Basis: {result.get('classification_basis') or 'not provided'}",
        f"Operational Action: {metadata.get('operational_action', 'HOLD')}",
    ])
    lifecycle = metadata.get("lifecycle") or {}
    if lifecycle:
        lines.append(
            "Lifecycle State: {state} | Consecutive: {count} | Reason: {reason}".format(
                state=lifecycle.get("state", "HOLD"),
                count=lifecycle.get("consecutive_flagged", 0),
                reason=lifecycle.get("reason", "not provided"),
            )
        )
    provenance = metadata.get("provenance") or {}
    if provenance:
        lines.append("Provenance: " + " ".join(
            f"{key}={value}" for key, value in sorted(provenance.items()) if value not in (None, "")
        ))
    lines.extend([
        f"Evidence Quality: {result['evidence_quality']}",
        f"Evidence Refs: {', '.join(result['evidence_refs']) or 'none'}",
        f"Physical Assessment: {result['physical_assessment'] or 'not provided'}",
        f"Structural Assessment: {result['structural_assessment'] or 'not provided'}",
        f"Primary Hypothesis: {result['primary_hypothesis'] or 'not provided'}",
    ])

    if result["alternative_explanations"]:
        lines.append("Alternative Explanations:")
        lines.extend(f"  - {item}" for item in result["alternative_explanations"])

    if result["disconfirming_evidence"]:
        lines.append("Disconfirming Evidence:")
        lines.extend(f"  - {item}" for item in result["disconfirming_evidence"])

    lines.extend([
        f"Drift Summary: {result['drift_summary'] or 'not provided'}",
        f"Verdict: {result['verdict'] or 'not provided'}",
        f"Uncertainty: {result['uncertainty_level'] or 'unknown'}",
    ])

    if result["uncertainty_reasons"]:
        lines.append("Uncertainty Reasons:")
        lines.extend(f"  - {item}" for item in result["uncertainty_reasons"])

    if result["recommended_actions"]:
        lines.append("Recommended Actions:")
        lines.extend(f"  - {item}" for item in result["recommended_actions"])

    if result["cautions"]:
        lines.append("Cautions:")
        lines.extend(f"  - {item}" for item in result["cautions"])

    for warning in warnings:
        lines.append(f"QUALITY WARNING: {warning}")

    if not result["structured"]:
        lines.append(UNSTRUCTURED_MARKER)
        lines.append(_clean_text(result["raw"], 1200))

    lines.append("-" * 80)
    return "\n".join(lines) + "\n"


def build_digest(report_dir: Path) -> Path:
    events = []
    for report_path in sorted(report_dir.glob("audit_report_*.txt")):
        text = report_path.read_text(encoding="utf-8", errors="ignore")
        source = report_path.name.replace("audit_report_", "").replace("_analysis_history.txt", "").replace(".txt", "")
        matches = []
        for regex, kind in ((HEADER_NEW, "new"), (HEADER_OLD, "old")):
            for match in regex.finditer(text):
                matches.append((match.start(), match.end(), match, kind))
        matches.sort(key=lambda item: item[0])

        for index, (start, end, match, kind) in enumerate(matches):
            stop = matches[index + 1][0] if index + 1 < len(matches) else len(text)
            block = text[start:stop]
            if kind == "new":
                severity = match.group(5)
                anomaly = float(match.group(4))
                regime_shift = match.group(6) == "true"
                structured = UNSTRUCTURED_MARKER not in block
            else:
                confidence = float(match.group(3))
                severity = severity_band(anomaly_score(confidence))
                anomaly = anomaly_score(confidence)
                regime_shift = False
                structured = False

            verdict_match = VERDICT_RE.search(block)
            if verdict_match:
                verdict = _clean_text(verdict_match.group(1), 180)
            else:
                legacy_match = LEGACY_VERDICT_RE.search(block)
                verdict = _clean_text(legacy_match.group(1), 180) if legacy_match else "not provided"

            if len(verdict) < 3 or verdict.lower() == "not provided":
                verdict = "not provided"

            classification_match = CLASSIFICATION_RE.search(block)
            classification = _clean_text(classification_match.group(1), 64).lower() if classification_match else "uncertain"
            if classification not in VALID_CLASSIFICATIONS:
                classification = "uncertain"

            events.append({
                "source": source,
                "line": int(match.group(1)),
                "kind": "structured" if structured else "legacy",
                "severity": severity,
                "classification": classification,
                "operational_action": parse_operational_action(block),
                "lifecycle_state": (LIFECYCLE_STATE_RE.search(block).group(1).upper() if LIFECYCLE_STATE_RE.search(block) else "unknown"),
                "provenance": parse_provenance(block),
                "anomaly": anomaly,
                "regime_shift": regime_shift,
                "verdict": verdict,
                "warnings": len(QUALITY_RE.findall(block)),
            })

    structured_events = [event for event in events if event["kind"] == "structured"]
    legacy_events = [event for event in events if event["kind"] == "legacy"]
    severity_counts = Counter(event["severity"] for event in events)
    classification_counts = Counter(event["classification"] for event in events)
    action_counts = Counter(event["operational_action"] for event in events)
    lifecycle_counts = Counter(event["lifecycle_state"] for event in events)
    mode_counts = Counter(event["provenance"].get("mode", "unknown") for event in events)
    model_counts = Counter(event["provenance"].get("model", "unknown") for event in events)
    config_hashes = {event["provenance"]["config_sha256"] for event in events if event["provenance"].get("config_sha256")}
    provenance_events = sum(1 for event in events if event["provenance"])
    verdict_counts = Counter(event["verdict"] for event in events if event["verdict"] != "not provided")
    source_events = defaultdict(list)
    for event in events:
        source_events[event["source"]].append(event)

    lines = [
        "# Telemetry Audit Digest",
        "",
        f"Generated: {datetime.now(timezone.utc).isoformat()}",
        f"Reports: {len(list(report_dir.glob('audit_report_*.txt')))}",
        f"AI audit events: {len(events)}",
        f"Structured events: {len(structured_events)}",
        f"Legacy events: {len(legacy_events)}",
        "",
        "## Severity counts",
    ]
    for severity in ("LOW", "MODERATE", "ELEVATED", "HIGH", "UNKNOWN"):
        if severity_counts.get(severity):
            lines.append(f"- {severity}: {severity_counts[severity]}")

    lines.extend(["", "## Classification counts"])
    for classification in ("real_event", "sensor_or_processing_artifact", "normal_but_unusual", "uncertain"):
        if classification_counts.get(classification):
            lines.append(f"- {classification}: {classification_counts[classification]}")

    lines.extend(["", "## Operational action counts"])
    for action in ("HOLD", "WATCH", "ACT", "unknown"):
        if action_counts.get(action):
            lines.append(f"- {action}: {action_counts[action]}")

    lines.extend(["", "## Lifecycle state counts"])
    for state in ("HOLD", "WATCH", "ACT", "unknown"):
        if lifecycle_counts.get(state):
            lines.append(f"- {state}: {lifecycle_counts[state]}")

    lines.extend(["", "## Provenance coverage", f"- Events with provenance: {provenance_events}/{len(events)}"])
    for mode, count in sorted(mode_counts.items()):
        lines.append(f"- mode {mode}: {count}")
    for model, count in sorted(model_counts.items()):
        lines.append(f"- model {model}: {count}")
    for config_hash in sorted(config_hashes):
        lines.append(f"- config_sha256 {config_hash}")

    lines.extend([
        "",
        f"Regime shifts flagged: {sum(1 for event in events if event['regime_shift'])}",
        f"Quality warnings: {sum(event['warnings'] for event in events)}",
        f"Quality warnings in structured events: {sum(event['warnings'] for event in structured_events)}",
        "",
        "## Per-source summary",
        "| Source | Events | Latest severity | Latest classification | Regime shifts | Latest verdict |",
        "|---|---:|---|---|---:|---|",
    ])

    for source in sorted(source_events):
        source_items = source_events[source]
        latest = source_items[-1]
        lines.append(
            f"| {source} | {len(source_items)} | {latest['severity']} | {latest['classification']} | {sum(1 for item in source_items if item['regime_shift'])} | {latest['verdict']} |"
        )

    lines.extend(["", "## Most repeated verdicts"])
    if verdict_counts:
        for verdict, count in verdict_counts.most_common(10):
            lines.append(f"- {count}x {verdict}")
    else:
        lines.append("- none")

    lines.extend(["", "## Recent events"])
    recent_pool = structured_events or events
    for event in recent_pool[-20:]:
        lines.append(
            f"- {event['source']} line {event['line']}: {event['severity']}/{event['classification']} anomaly={event['anomaly']:.2f} — {event['verdict']}"
        )

    digest_path = report_dir / "audit_digest.md"
    digest_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return digest_path
