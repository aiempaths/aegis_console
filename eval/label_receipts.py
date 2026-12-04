"""Human-in-the-loop accuracy check for live audit decisions.

Usage:
  python eval/label_receipts.py sample [--n 30] [--out eval/labeling_sample.jsonl]
      Stratified sample of decision_receipts.jsonl (by source x action) with a
      "true_class" field left blank for you to fill in.
  python eval/label_receipts.py score [--labels eval/labeling_sample.jsonl]
      Joins your labels back to the receipts and prints accuracy + confusion
      of the pipeline's classification vs your labels, plus action agreement.
"""
import argparse
import json
import random
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

VAULT_DATA = Path(__file__).resolve().parents[2] / "data"
RECEIPTS = Path(__file__).resolve().parent / "labeling_receipts.jsonl"
DEFAULT_RECEIPTS = Path(
    __import__("os").getenv("RECEIPTS_FILE", str(VAULT_DATA / "audit_results" / "decision_receipts.jsonl"))
)
DEFAULT_LABELS = ROOT / "eval" / "labeling_sample.jsonl"
CLASSES = ("real_event", "sensor_or_processing_artifact", "normal_but_unusual", "uncertain")


def load_receipts(path):
    rows = []
    for line in Path(path).read_text(encoding="utf-8", errors="ignore").splitlines():
        line = line.strip().lstrip("﻿")
        if line:
            try:
                rows.append(json.loads(line))
            except Exception:
                continue
    return rows


def cmd_sample(args):
    rows = load_receipts(args.receipts)
    rng = random.Random(args.seed)
    groups = {}
    for row in rows:
        groups.setdefault((row.get("source"), row.get("operational_action")), []).append(row)
    per = max(1, args.n // max(1, len(groups)))
    sample = []
    for key in sorted(groups):
        sample.extend(rng.sample(groups[key], min(per, len(groups[key]))))
    rng.shuffle(sample)
    sample = sample[: args.n]
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    with open(out, "w", encoding="utf-8") as fh:
        for row in sample:
            g = row.get("gte") or {}
            fh.write(json.dumps({
                "receipt_id": row.get("receipt_id"),
                "source": row.get("source"),
                "timestamp": row.get("timestamp"),
                "operational_action": row.get("operational_action"),
                "severity": row.get("severity"),
                "anomaly": row.get("anomaly"),
                "pipeline_classification": row.get("classification"),
                "gte_verdict": g.get("verdict"),
                "waveform_head": (row.get("waveform") or [])[:12],
                "ai_verdict_text": (row.get("model_parsed") or {}).get("verdict"),
                "true_class": "",
            }, sort_keys=True) + "\n")
    print(f"[sample] wrote {len(sample)} cases to {out}")
    print("         fill in true_class with one of: " + ", ".join(CLASSES))
    print("         then run: python eval/label_receipts.py score --labels", out)


def cmd_score(args):
    labels = {}
    for line in Path(args.labels).read_text(encoding="utf-8", errors="ignore").splitlines():
        line = line.strip().lstrip("﻿")
        if not line:
            continue
        row = json.loads(line)
        if row.get("true_class"):
            labels[row["receipt_id"]] = row["true_class"]
    if not labels:
        print("[score] no labeled rows yet — fill true_class in", args.labels)
        return 1
    receipts = {r.get("receipt_id"): r for r in load_receipts(args.receipts)}
    pairs = [(rid, labels[rid], receipts[rid]) for rid in labels if rid in receipts]
    correct = sum(1 for rid, true, rec in pairs if (rec.get("classification") or "") == true)
    confusion = Counter()
    for rid, true, rec in pairs:
        confusion[(true, rec.get("classification") or "missing")] += 1
    print(f"[score] labeled {len(pairs)} / {len(labels)} receipts")
    print(f"[score] classification accuracy vs your labels: {correct}/{len(pairs)} = {correct/len(pairs):.3f}")
    print("[score] confusion (true -> predicted):")
    for (true, pred), n in sorted(confusion.items()):
        print(f"        {true:32s} -> {pred:32s} x{n}")
    baseline = Counter(true for _, true, _ in pairs).most_common(1)[0]
    print(f"[score] majority baseline: {baseline[0]} = {baseline[1]/len(pairs):.3f}")
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description="Label and score live decision receipts")
    sub = parser.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("sample")
    s.add_argument("--receipts", default=str(DEFAULT_RECEIPTS))
    s.add_argument("--out", default=str(DEFAULT_LABELS))
    s.add_argument("--n", type=int, default=30)
    s.add_argument("--seed", type=int, default=7)
    s.set_defaults(fn=cmd_sample)
    c = sub.add_parser("score")
    c.add_argument("--receipts", default=str(DEFAULT_RECEIPTS))
    c.add_argument("--labels", default=str(DEFAULT_LABELS))
    c.set_defaults(fn=cmd_score)
    args = parser.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    raise SystemExit(main())
