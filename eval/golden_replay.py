import argparse
import json
import os
import re
import statistics
import sys
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.transformation.markup_compiler import load_source_thresholds, severity_band_for_source, thresholds_for_source
from core.transformation.report_renderer import (
    CLASSIFICATION_RE,
    HEADER_NEW,
    HEADER_OLD,
    VALID_CLASSIFICATIONS,
    parse_provenance,
)

DEFAULT_CASES = ROOT / "eval" / "golden_audit_cases.jsonl"
DEFAULT_REPORT_DIR = Path(os.getenv("AUDIT_REPORT_DIR", str(ROOT / "examples" / "reports")))
DEFAULT_OUTPUT_DIR = ROOT / "eval"

REQUIRED_FIELDS = (
    "golden_id",
    "source",
    "class",
    "data_file",
    "line",
    "computed_anomaly",
    "computed_severity",
)


def load_cases(path: Path, split: Optional[str] = None, limit: Optional[int] = None) -> List[Dict[str, Any]]:
    cases = []
    for line_number, raw_line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not raw_line.strip():
            continue
        case = json.loads(raw_line)
        missing = [field for field in REQUIRED_FIELDS if field not in case]
        if missing:
            raise ValueError(f"{path}:{line_number}: missing fields: {', '.join(missing)}")
        if case["class"] not in VALID_CLASSIFICATIONS:
            raise ValueError(f"{path}:{line_number}: invalid class {case['class']}")
        if split and case.get("split") != split:
            continue
        cases.append(case)
        if limit is not None and len(cases) >= limit:
            break
    return cases


def load_predictions(path: Optional[Path]) -> Dict[str, Dict[str, Any]]:
    if not path:
        return {}
    predictions = {}
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        if not raw_line.strip():
            continue
        item = json.loads(raw_line)
        golden_id = item.get("golden_id")
        if golden_id:
            predictions[golden_id] = item
    return predictions


def report_path_for_case(case: Dict[str, Any], report_dir: Path) -> Path:
    stem = Path(case["data_file"]).stem.replace("_analysis_history", "")
    return report_dir / f"audit_report_{stem}_analysis_history.txt"


def extract_report_block(case: Dict[str, Any], report_dir: Path) -> str:
    path = report_path_for_case(case, report_dir)
    if not path.exists():
        return ""
    text = path.read_text(encoding="utf-8", errors="ignore")
    matches = []
    for regex in (HEADER_NEW, HEADER_OLD):
        for match in regex.finditer(text):
            if int(match.group(1)) == int(case["line"]):
                matches.append((match.start(), match.end()))
    if not matches:
        return ""
    start, end = matches[-1]
    next_headers = [regex.search(text, end) for regex in (HEADER_NEW, HEADER_OLD)]
    next_starts = [item.start() for item in next_headers if item]
    stop = min(next_starts) if next_starts else len(text)
    return text[start:stop]


def _field(block: str, name: str) -> str:
    match = re.search(rf"^\s*{re.escape(name)}:\s*(.+?)\s*$", block, re.IGNORECASE | re.MULTILINE)
    return match.group(1).strip() if match else ""


def _list_field(block: str, name: str) -> List[str]:
    match = re.search(
        rf"^\s*{re.escape(name)}:\s*\n((?:\s+- .+(?:\n|$))+)",
        block,
        re.IGNORECASE | re.MULTILINE,
    )
    if not match:
        return []
    return [item.strip()[2:].strip() for item in match.group(1).splitlines() if item.strip().startswith("- ")]


def _normalized(text: str) -> str:
    return re.sub(r"[^a-z0-9 ]", " ", (text or "").lower()).strip()


def _tokens(text: str) -> set:
    return {token for token in _normalized(text).split() if len(token) >= 4}


def _classification_from_block(block: str) -> str:
    match = CLASSIFICATION_RE.search(block or "")
    if not match:
        return ""
    value = _normalized(match.group(1)).replace(" ", "_")
    return value if value in VALID_CLASSIFICATIONS else ""


def score_case(
    case: Dict[str, Any],
    block: str = "",
    prediction: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    prediction = prediction or {}
    verdict = str(prediction.get("verdict") or _field(block, "Verdict"))
    hypothesis = str(prediction.get("primary_hypothesis") or _field(block, "Primary Hypothesis"))
    drift = str(prediction.get("drift_summary") or _field(block, "Drift Summary"))
    actions = prediction.get("recommended_actions")
    if not isinstance(actions, list):
        actions = _list_field(block, "Recommended Actions")
    alternatives = prediction.get("alternative_explanations")
    if not isinstance(alternatives, list):
        alternatives = _list_field(block, "Alternative Explanations")
    disconfirming = prediction.get("disconfirming_evidence")
    if not isinstance(disconfirming, list):
        disconfirming = _list_field(block, "Disconfirming Evidence")
    classification = str(prediction.get("classification") or _classification_from_block(block)).lower()
    classification_basis = str(prediction.get("classification_basis") or "")
    combined = " ".join([verdict, hypothesis, classification_basis, drift, " ".join(str(item) for item in actions)])
    combined_tokens = _tokens(combined)

    expected_tokens = _tokens(case.get("expected_source_token") or case["source"])
    reported_source_tokens = _tokens(_field(block, "Source Domain"))
    source_named = bool(expected_tokens) and (
        all(token in combined_tokens for token in expected_tokens)
        or (bool(reported_source_tokens) and reported_source_tokens == expected_tokens)
    )

    forbidden = [phrase for phrase in case.get("forbidden_phrases", []) if phrase.lower() in combined.lower()]
    forbidden_absent = not forbidden

    severity = case["computed_severity"]
    severity_terms = {
        "LOW": ("critical", "severe", "significant"),
        "MODERATE": ("critical", "severe", "significant"),
        "ELEVATED": ("mild", "slight", "near baseline"),
        "HIGH": ("mild", "slight", "near baseline"),
    }.get(severity, ())
    severity_language = not any(term in combined.lower() for term in severity_terms)
    severity_present = severity.lower() in (block or "").lower() or str(prediction.get("severity", "")).upper() == severity
    severity_language = severity_language and severity_present

    basis_tokens = _tokens(case.get("basis", ""))
    explanation_quality = bool(
        source_named
        and hypothesis
        and verdict
        and not forbidden
        and len(basis_tokens.intersection(combined_tokens)) >= 2
        and _normalized(hypothesis) != _normalized(drift)
    )

    alternative_quality = len(alternatives) >= 1 and len(disconfirming) >= 1

    utility_hits = 0
    for expected_action in case.get("required_actions", []):
        expected_tokens = _tokens(expected_action)
        if not expected_tokens:
            continue
        overlap = len(expected_tokens.intersection(combined_tokens))
        if overlap >= min(2, len(expected_tokens)):
            utility_hits += 1
    action_utility = bool(case.get("required_actions")) and utility_hits == len(case["required_actions"])

    classification_correct = classification == case["class"]
    checks = {
        "source_named": source_named,
        "explanation_quality": explanation_quality,
        "alternative_quality": alternative_quality,
        "severity_language": severity_language,
        "action_utility": action_utility,
        "classification_correct": classification_correct,
        "forbidden_phrases_absent": forbidden_absent,
    }
    score = sum(1 for value in checks.values() if value)
    return {
        "golden_id": case["golden_id"],
        "source": case["source"],
        "class": case["class"],
        "split": case.get("split", "dev"),
        "classification": classification or "missing",
        "provenance": parse_provenance(block),
        "checks": checks,
        "score": score,
        "max_score": len(checks),
        "forbidden_found": forbidden,
        "has_report_block": bool(block),
    }


def classification_metrics(results: List[Dict[str, Any]]) -> Dict[str, Any]:
    labels = sorted(set(VALID_CLASSIFICATIONS) | {"missing"})
    total = len(results)
    actual_counts = Counter(result["class"] for result in results)
    predicted_counts = Counter(result["classification"] for result in results)
    confusion = {
        actual: {predicted: 0 for predicted in labels}
        for actual in labels
    }
    per_class = {}

    for result in results:
        actual = result["class"]
        predicted = result["classification"]
        if actual in confusion and predicted in confusion[actual]:
            confusion[actual][predicted] += 1

    for label in labels:
        true_positive = confusion[label][label]
        false_positive = sum(confusion[actual][label] for actual in labels if actual != label)
        false_negative = sum(confusion[label][predicted] for predicted in labels if predicted != label)
        true_negative = total - true_positive - false_positive - false_negative
        precision = true_positive / (true_positive + false_positive) if true_positive + false_positive else 0.0
        recall = true_positive / (true_positive + false_negative) if true_positive + false_negative else 0.0
        f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
        support = actual_counts.get(label, 0)
        per_class[label] = {
            "support": support,
            "predicted": predicted_counts.get(label, 0),
            "true_positive": true_positive,
            "false_positive": false_positive,
            "false_negative": false_negative,
            "true_negative": true_negative,
            "precision": round(precision, 4),
            "recall": round(recall, 4),
            "f1": round(f1, 4),
        }

    accuracy = sum(confusion[label][label] for label in labels) / total if total else 0.0
    majority_label, majority_count = actual_counts.most_common(1)[0] if actual_counts else ("", 0)
    majority_accuracy = majority_count / total if total else 0.0
    macro_f1 = statistics.fmean(item["f1"] for item in per_class.values()) if per_class else 0.0
    weighted_f1 = (
        sum(item["f1"] * item["support"] for item in per_class.values()) / total if total else 0.0
    )

    return {
        "cases": total,
        "accuracy": round(accuracy, 4),
        "majority_baseline_label": majority_label,
        "majority_baseline_accuracy": round(majority_accuracy, 4),
        "accuracy_lift_over_baseline": round(accuracy - majority_accuracy, 4),
        "macro_f1": round(macro_f1, 4),
        "weighted_f1": round(weighted_f1, 4),
        "real_event_metrics": per_class["real_event"],
        "per_class": per_class,
        "confusion_matrix": confusion,
    }


def build_metrics_bundle(results: List[Dict[str, Any]]) -> Dict[str, Any]:
    by_split: Dict[str, List[Dict[str, Any]]] = {}
    for result in results:
        by_split.setdefault(result.get("split", "dev"), []).append(result)
    provenance_counter: Counter = Counter()
    for result in results:
        for key, value in (result.get("provenance") or {}).items():
            provenance_counter[f"{key}:{value}"] += 1
    return {
        "overall": classification_metrics(results),
        "by_split": {
            split: classification_metrics(split_results)
            for split, split_results in sorted(by_split.items())
        },
        "provenance_counts": dict(sorted(provenance_counter.items())),
    }


def write_metrics(metrics: Dict[str, Any], output_dir: Path) -> Path:
    output_dir.mkdir(parents=True, exist_ok=True)
    path = output_dir / "golden_metrics.json"
    path.write_text(json.dumps(metrics, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return path


def suggest_thresholds(cases: List[Dict[str, Any]], config: Dict[str, Any]) -> List[Dict[str, Any]]:
    grouped: Dict[str, Dict[str, List[float]]] = {}
    for case in cases:
        grouped.setdefault(case["source"], {}).setdefault(case["class"], []).append(float(case["computed_anomaly"]))

    suggestions = []
    for source in sorted(grouped):
        limits, policy = thresholds_for_source(source, config)
        current = {key: round(limits[key], 4) for key in ("MODERATE", "ELEVATED", "HIGH")}
        proposed = dict(current)
        groups = grouped[source]
        normal = groups.get("normal_but_unusual", [])
        real = groups.get("real_event", [])
        artifact = groups.get("sensor_or_processing_artifact", [])
        reason = "insufficient class coverage; keep current thresholds"
        apply = False
        if len(normal) >= 2 and len(real) >= 2:
            normal_max = max(normal)
            real_min = min(real)
            if normal_max < real_min:
                midpoint = round((normal_max + real_min) / 2.0, 2)
                if abs(midpoint - current["ELEVATED"]) <= 0.1:
                    proposed["ELEVATED"] = midpoint
                    apply = True
                    reason = f"normal_but_unusual max {normal_max:.4f} separates from real_event min {real_min:.4f}"
                else:
                    reason = f"clean boundary at {midpoint:.2f} is outside the conservative tuning band around {current['ELEVATED']:.2f}"
            else:
                reason = "normal_but_unusual and real_event anomaly ranges overlap; keep current thresholds"
        suggestions.append({
            "source": source,
            "policy": policy,
            "case_count": sum(len(values) for values in groups.values()),
            "class_counts": {key: len(values) for key, values in sorted(groups.items())},
            "normal_max": round(max(normal), 4) if normal else None,
            "real_min": round(min(real), 4) if real else None,
            "artifact_min": round(min(artifact), 4) if artifact else None,
            "artifact_max": round(max(artifact), 4) if artifact else None,
            "current": current,
            "suggested": proposed,
            "apply": apply,
            "reason": reason,
        })
    return suggestions


def write_report(
    cases: List[Dict[str, Any]],
    results: List[Dict[str, Any]],
    suggestions: List[Dict[str, Any]],
    output_dir: Path,
    metrics: Optional[Dict[str, Any]] = None,
) -> Tuple[Path, Path]:
    output_dir.mkdir(parents=True, exist_ok=True)
    report_path = output_dir / "golden_replay_report.md"
    suggestions_path = output_dir / "golden_threshold_suggestions.json"
    metrics = metrics or build_metrics_bundle(results)

    check_names = list(results[0]["checks"].keys()) if results else []
    lines = [
        "# Golden Audit Replay",
        "",
        f"Cases: {len(cases)}",
        "",
        "## Check totals",
    ]
    for name in check_names:
        passed = sum(1 for result in results if result["checks"].get(name))
        lines.append(f"- {name}: {passed}/{len(results)}")
    if results:
        average = statistics.fmean(result["score"] for result in results)
        maximum = results[0]["max_score"]
        lines.append(f"- Average score: {average:.2f}/{maximum}")

    headline = metrics["by_split"].get("holdout") or metrics["overall"]
    headline_name = "holdout" if "holdout" in metrics["by_split"] else "overall"
    overall = metrics["overall"]
    lines.extend([
        "",
        f"## Headline ({headline_name})",
        f"- Classification accuracy: {headline['accuracy']:.2%}",
        f"- Majority baseline: {headline['majority_baseline_accuracy']:.2%} ({headline['majority_baseline_label'] or 'none'})",
        f"- Accuracy lift: {headline['accuracy_lift_over_baseline']:+.2%}",
        f"- Macro F1: {headline['macro_f1']:.4f}",
        f"- Weighted F1: {headline['weighted_f1']:.4f}",
        "",
        "## Baseline-aware classification (overall)",
        f"- Accuracy: {overall['accuracy']:.2%}",
        f"- Majority baseline: {overall['majority_baseline_accuracy']:.2%} ({overall['majority_baseline_label'] or 'none'})",
        f"- Accuracy lift: {overall['accuracy_lift_over_baseline']:+.2%}",
        f"- Macro F1: {overall['macro_f1']:.4f}",
        f"- Weighted F1: {overall['weighted_f1']:.4f}",
        f"- real_event precision/recall/F1: {overall['real_event_metrics']['precision']:.4f}/{overall['real_event_metrics']['recall']:.4f}/{overall['real_event_metrics']['f1']:.4f}",
        "",
        "## Confusion matrix (actual rows, predicted columns)",
    ])
    labels = sorted(set(VALID_CLASSIFICATIONS) | {"missing"})
    lines.append("| actual \\ predicted | " + " | ".join(labels) + " |")
    lines.append("|---|" + "---:|" * len(labels))
    for actual in labels:
        counts = [overall["confusion_matrix"][actual][predicted] for predicted in labels]
        lines.append(f"| {actual} | " + " | ".join(str(value) for value in counts) + " |")

    lines.extend(["", "## Provenance coverage"])
    if metrics["provenance_counts"]:
        for key, count in sorted(metrics["provenance_counts"].items()):
            lines.append(f"- {key}: {count}")
    else:
        lines.append("- none")

    lines.extend(["", "## Per-case results", "| ID | Source | Class | Predicted | Score | Checks |", "|---|---|---|---|---:|---|"])
    for result in results:
        failures = [name for name, passed in result["checks"].items() if not passed]
        check_text = "ok" if not failures else ", ".join(failures)
        lines.append(
            f"| {result['golden_id']} | {result['source']} | {result['class']} | {result['classification']} | {result['score']}/{result['max_score']} | {check_text} |"
        )

    lines.extend(["", "## Threshold suggestions", "| Source | Apply | Current | Suggested | Reason |", "|---|---|---|---|---|"])
    for item in suggestions:
        current = ",".join(f"{key}={value}" for key, value in item["current"].items())
        proposed = ",".join(f"{key}={value}" for key, value in item["suggested"].items())
        lines.append(f"| {item['source']} | {str(item['apply']).lower()} | {current} | {proposed} | {item['reason']} |")

    report_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    suggestions_path.write_text(json.dumps(suggestions, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return report_path, suggestions_path


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Replay curated golden audit cases and suggest source thresholds")
    parser.add_argument("--cases", type=Path, default=DEFAULT_CASES)
    parser.add_argument("--report-dir", type=Path, default=DEFAULT_REPORT_DIR)
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT_DIR)
    parser.add_argument("--split", choices=("dev", "holdout"), default=None)
    parser.add_argument("--limit", type=int, default=None)
    parser.add_argument("--predictions", type=Path, default=None)
    args = parser.parse_args(argv)

    cases = load_cases(args.cases, split=args.split, limit=args.limit)
    predictions = load_predictions(args.predictions)
    config = load_source_thresholds()
    results = []
    for case in cases:
        normalized_anomaly = float(case["computed_anomaly"])
        case_severity = severity_band_for_source(normalized_anomaly, case["source"], config)
        if case_severity != case["computed_severity"]:
            case = dict(case)
            case["computed_severity"] = case_severity
        block = extract_report_block(case, args.report_dir)
        results.append(score_case(case, block, predictions.get(case["golden_id"])))

    suggestions = suggest_thresholds(cases, config)
    metrics = build_metrics_bundle(results)
    report_path, suggestions_path = write_report(cases, results, suggestions, args.output_dir, metrics)
    metrics_path = write_metrics(metrics, args.output_dir)
    print(f"[OK] Golden replay: {len(results)} cases")
    print(f"[OK] Report: {report_path}")
    print(f"[OK] Threshold suggestions: {suggestions_path}")
    print(f"[OK] Metrics: {metrics_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
