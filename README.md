# Agentic Trust Middleware

Trust infrastructure for telemetry-driven decisions — a sanitized public showcase of the
architecture and its measured performance. No local setup, mock server, or credentials needed
to read this; everything below describes the system as deployed.

## 60-second quickstart (zero feeds)

```bat
git clone https://github.com/aiempaths/aegis_console.git
cd aegis_console
python -m venv venv
venv\Scripts\pip install -r requirements.txt   :: venv/bin/pip on unix
run_demo.bat                                   :: ./run_demo.sh on unix
:: open http://127.0.0.1:5010
```

`run_demo` starts the **read-only** console against bundled demo receipts in `examples/demo/` —
no live feeds, no credentials, writes nothing. You get the service health pills (the engine /
brain / local-AI pills show Offline until the full stack runs), the fused **EXTERNAL** state
banner, the ACT / WATCH / HOLD triage queue, and the per-event X-ray. The read-only **Deep Probe**
(`POST /api/probe`) additionally needs a local Ollama with a model pulled: `ollama pull mistral`.

## Live benchmarks (hash-locked, results-only repos)

- **Geomagnetic GTE** → https://github.com/aiempaths/geomag-gte-eval — SHA-256-locked holdout +
  external-event results for space-weather / ocean feeds (NOAA SWPC Dst/Kp, NDBC buoys)
- **Industrial PM GTE** → https://github.com/aiempaths/industrial-pm-gte-eval — SHA-256-locked
  holdout results on public machine-health datasets (UCI hydraulic system condition monitoring,
  NASA IMS run-to-failure bearings)

## What it does

- Ingests normalized telemetry from free public feeds (space weather, ocean buoys, weather).
- Routes low-risk records away from the LLM; treats LLM output as untrusted and validates it.
- Enforces deterministic severity, classification rules, provenance, and lifecycle state.
- Fuses multiple external sensors into **one unified external-event state** (HOLD / WATCH / ACT).
- Renders auditable reports plus a read-only "mission control" web console.
- Scores itself against real historical events (benchmarks below).

## Architecture

```mermaid
flowchart LR
    subgraph FEEDS[Public data feeds]
        SWPC[NOAA SWPC<br/>Dst / Kp / F10.7 / solar wind]
        NDBC[NDBC ocean buoys]
        WX[Weather / other feeds]
    end

    COL["Collector loop<br/>(per-source cadence)"] --> RAW[("raw JSON files")]
    FEEDS --> COL

    RAW --> GEO
    subgraph GEO_BOX["Geometry Engine — 127.0.0.1:5002 (black box)"]
        GEO["POST /predict — per-stream anomaly score<br/>POST /external/score — unified external-event verdict<br/>POST /gte/score — per-window two-sided check"]
    end
    GEO -->|"verdict + score only"| ANA[("analyzed history<br/>(passport records)")]
    GEO -->|"stream readings"| BRAIN
    BRAIN["Central Intelligence — :5005<br/>vector memory (ChromaDB)<br/>POST /brain/query"]

    ANA --> MW
    BRAIN -->|"similar past events"| MW
    MW["Middleware audit loop<br/>deterministic classifier + rules own the decision<br/>LLM (local Ollama :11434) only explains<br/>fuses per-source states into one EXTERNAL state"]

    MW --> RPT[("audit reports · decision receipts · digest")]
    MW --> CON["Aegis Console — :5010<br/>read-only dark dashboard"]
    MW --> ALERT["ACT alerts<br/>desktop toast / webhook"]
    MW --> WD["watchdog (5-min loop)<br/>keeps all services alive"]
```

**Control principle:** the LLM proposes interpretations. Deterministic code owns severity,
source identity, validity checks, provenance, and the final HOLD / WATCH / ACT lifecycle.
The geometry engine is consumed strictly as a black-box HTTP interface — callers send raw
windows and receive a verdict and score; no internal scoring math or tuned thresholds are
part of the public contract.

## Console

The Aegis Console (`127.0.0.1:5010`) is a strictly read-only, single-page dashboard:
service health pills, a fused **EXTERNAL** state banner, an ACT/WATCH/HOLD triage queue with
signal barcodes, and a per-event "X-ray" view (waveform, router gauges, evidence card,
AI summary vs. rule-check ledger, collapsible raw telemetry, read-only deep-probe box).

<!-- Real captures from the live deployment (queue shot from the running system; X-ray with a
     Deep Probe answer from local Ollama; ACT shot from the bundled demo fixture) -->

![Console — triage queue and health bar](docs/screenshots/console-queue.png)
*Triage queue (ACT/WATCH/HOLD cards with signal bars and router gauges) + health pills + fused EXTERNAL banner*

![Console — event X-ray drawer](docs/screenshots/console-event-detail.png)
*Per-event X-ray: decision table, plain-English AI summary vs rule checks, waveform, router gauges, evidence card, and a Deep Probe answer from the local LLM*

![Console — ACT alert state](docs/screenshots/console-act.png)
*Inverted ACT state (matches the desktop toast alert) — from the bundled demo fixture in `examples/demo/`*

## External-event benchmarks

Real historical events vs. quiet periods, using only our own raw archive. Event labels come
from standard **domain criteria** (SWPC G1+ storm rules for geomagnetic data; storm-seas wave
height for the buoy) — not from the pipeline's own scores. Every window was scored identically
by three methods: the pipeline's unified router, a naive fixed threshold (engine anomaly > 0.7),
and a raw LLM prompt with no rules.

| source | windows (real events) | event label rule | pipeline F1 (P / R, AUC) | fixed threshold F1 | raw LLM F1 |
|---|---|---|---|---|---|
| geomag_dst | 300 (180) | min Dst ≤ −50 nT (SWPC G1+) | **0.787** (0.70 / 0.89, AUC 0.58) | 0.000 | 1.000 |
| geomag_kp | 128 (8) | max estimated Kp ≥ 5 (G1+) | **0.933** (1.00 / 0.88, AUC 1.00) | 0.000 | 0.356 |
| ndbc (buoy) | 44 (2) | max wave height ≥ 5.0 m | **0.667** (1.00 / 0.50, AUC 1.00) | 0.000 | 0.400 |

**Plain-English takeaways**

- The pipeline's learned router beats both baselines on every source tested.
- The naive fixed threshold (anomaly > 0.7) **never fires** on any source — the raw engine
  score ranks well (Dst AUC 0.95), but a fixed cutoff is miscalibrated; learned thresholds matter.
- On Kp the pipeline is clearly best (F1 0.93, zero false alarms); the raw LLM over-alarmed
  29 quiet windows (F1 0.36). Rules beat vibes.
- On Dst the raw LLM scores perfectly — honest caveat: the Dst event label is directly visible
  in the raw numbers, so any method that can read them aces it. The pipeline is more
  conservative there by design (it also requires similarity to past anomalies).
- NDBC had only 2 storm windows in the sample, so treat that row as directional.
- Labels use the same sensor family the pipeline reads (domain criteria, not human ground
  truth), so treat these as domain-rule consistency checks; human-labeled sampling is the
  next accuracy layer.

Raw per-window metrics: `geometry api/eval/external_events_metrics_<source>.json`.

## Public boundary

Included: middleware code, sanitized configs, tests, replay scorer, synthetic cases,
architecture notes, benchmark aggregates.

Not included: `.env`, real telemetry, checkpoints, live reports, holdout labels, logs,
virtual environments, service credentials, tuned threshold values, or internal scoring math.

## Safety note

This system recommends; it does not act autonomously. Coupled-stream context is geometric
similarity, not causal proof. ACT alerts require human-confirmed labels before they are
allowed to fire.
