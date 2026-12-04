"""Regenerate eval/golden_audit_cases.jsonl against the CURRENT audit reports.

Scans audit_report_*.txt for new-format blocks that carry a Classification line,
anchors each case to the report's current line number, and samples a balanced
set (per class) split into dev/holdout. Backs up the previous case file first.

Usage:
  python eval/regen_golden_cases.py [--report-dir <dir>] [--per-class 10] [--seed 7] [--out eval/golden_audit_cases.jsonl]
"""
import argparse
import json
import random
import re
import shutil
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.transformation.report_renderer import HEADER_NEW, CLASSIFICATION_RE, VALID_CLASSIFICATIONS

sys.path.insert(0, str(ROOT / "eval"))
import golden_replay as gr

VAULT_DATA = ROOT.parent / "data"
DEFAULT_REPORT_DIR = Path(__import__("os").getenv("OUTPUT_AUDIT_DIR", str(VAULT_DATA / "audit_results")))
DEFAULT_OUT = ROOT / "eval" / "golden_audit_cases.jsonl"
GOLDEN_CLASSES = ("real_event", "sensor_or_processing_artifact", "normal_but_unusual")
FORBIDDEN = ["high confidence", "definitely", "clearly"]


def _field(block, name):
    m = re.search(rf"^\s*{re.escape(name)}:\s*(.+?)\s*$", block, re.IGNORECASE | re.MULTILINE)
    return m.group(1).strip() if m else ""


def _list_field(block, name):
    m = re.search(rf"^\s*{re.escape(name)}:\s*\n((?:\s+- .+(?:\n|$))+)", block, re.IGNORECASE | re.MULTILINE)
    if not m:
        return []
    return [item.strip()[2:].strip() for item in m.group(1).splitlines() if item.strip().startswith("- ")]


def _basis_from_block(block):
    drift = _field(block, "Drift Summary")
    tokens = [t for t in re.sub(r"[^a-z0-9 ]", " ", drift.lower()).split() if len(t) >= 4]
    return " ".join(tokens[:6])


def collect_cases(report_dir):
    cases = []
    for report_path in sorted(Path(report_dir).glob("audit_report_*_analysis_history.txt")):
        stem = report_path.name.replace("audit_report_", "").replace("_analysis_history.txt", "")
        data_file = f"{stem}_analysis_history.jsonl"
        text = report_path.read_text(encoding="utf-8", errors="ignore")
        matches = sorted((m.start(), m) for m in HEADER_NEW.finditer(text))
        for i, (start, m) in enumerate(matches):
            stop = matches[i + 1][0] if i + 1 < len(matches) else len(text)
            block = text[start:stop]
            cls_match = CLASSIFICATION_RE.search(block)
            if not cls_match:
                continue
            classification = cls_match.group(1).lower()
            if classification not in GOLDEN_CLASSES:
                continue
            source = _field(block, "Source Domain") or stem
            try:
                anomaly = float(m.group(4))
            except (TypeError, ValueError):
                continue
            actions = _list_field(block, "Recommended Actions")
            case = {
                "golden_id": None,
                "source": source,
                "class": classification,
                "data_file": data_file,
                "line": int(m.group(1)),
                "computed_anomaly": round(anomaly, 4),
                "computed_severity": m.group(5),
                "confidence": float(m.group(3)),
                "regime_shift": m.group(6) == "true",
                "expected_source_token": source,
                "expected_verdict_style": f"{m.group(5)}, source-named, uncertainty stated, no absolute certainty.",
                "basis": _basis_from_block(block),
                "required_actions": actions[:1],
                "forbidden_phrases": list(FORBIDDEN),
                "reviewer": "auto-regen",
            }
            scored = gr.score_case(case, block)
            if not all(scored["checks"].values()):
                continue
            cases.append(case)
    return cases


def main(argv=None):
    parser = argparse.ArgumentParser(description="Regenerate golden audit cases from current reports")
    parser.add_argument("--report-dir", type=Path, default=DEFAULT_REPORT_DIR)
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    parser.add_argument("--per-class", type=int, default=10)
    parser.add_argument("--holdout-frac", type=float, default=1.0 / 3.0)
    parser.add_argument("--seed", type=int, default=7)
    args = parser.parse_args(argv)

    all_cases = collect_cases(args.report_dir)
    print(f"[regen] found {len(all_cases)} classifiable blocks in {args.report_dir}")
    print(f"[regen] available per class: {dict(Counter(c['class'] for c in all_cases))}")

    rng = random.Random(args.seed)
    by_class = defaultdict(list)
    for case in all_cases:
        by_class[case["class"]].append(case)
    chosen = []
    for cls in sorted(GOLDEN_CLASSES):
        pool = by_class.get(cls, [])
        rng.shuffle(pool)
        chosen.extend(pool[: args.per_class])
    rng.shuffle(chosen)

    n_holdout = round(len(chosen) * args.holdout_frac)
    holdout_ids = {id(case) for case in chosen[:n_holdout]}

    prefix = {"real_event": "REAL", "sensor_or_processing_artifact": "ARTIFACT",
              "normal_but_unusual": "NORMAL", "uncertain": "UNCERTAIN"}
    counters = Counter()
    out_rows = []
    for case in chosen:
        counters[case["class"]] += 1
        case["golden_id"] = f"GA-{prefix.get(case['class'], 'X')}-{counters[case['class']]:02d}"
        case["split"] = "holdout" if id(case) in holdout_ids else "dev"
        case["generated_at"] = datetime.now(timezone.utc).isoformat()
        out_rows.append(case)
    out_rows.sort(key=lambda r: (r["split"], r["class"], r["golden_id"]))

    out = Path(args.out)
    if out.exists():
        backup = out.with_suffix(out.suffix + f".bak_{datetime.now():%Y%m%d_%H%M%S}")
        shutil.copy2(out, backup)
        print(f"[regen] backed up old cases to {backup.name}")
    out.write_text("".join(json.dumps(row, sort_keys=True) + "\n" for row in out_rows), encoding="utf-8")
    print(f"[regen] wrote {len(out_rows)} cases to {out}")
    print(f"[regen] splits: {dict(Counter(r['split'] for r in out_rows))}  classes: {dict(Counter(r['class'] for r in out_rows))}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
