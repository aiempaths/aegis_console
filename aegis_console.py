"""Aegis Console — read-only local mission-control dashboard on 127.0.0.1:5010.

Serves a single dark-mode page plus JSON APIs over the existing vault files and
service ports. It never writes to any vault file, checkpoint, or vector store.

Endpoints:
  GET  /                 single-page UI
  GET  /api/status       heartbeat: collector, geometry :5002, brain :5005, ollama :11434, run_summary, watchdog log tail
  GET  /api/events       tail of decision_receipts.jsonl (?limit=&action=ACT|WATCH|HOLD|ALL)
  GET  /api/receipt?id=  full decision receipt by receipt_id
  GET  /api/digest       raw audit_digest.md text
  POST /api/probe        {id, question} read-only Deep Probe -> asks Ollama about one receipt; writes nothing
"""
import json
import os
import time
import urllib.error
import urllib.request
from pathlib import Path

from flask import Flask, jsonify, request

ROOT = Path(__file__).resolve().parent
VAULT_DATA = Path(os.getenv("VAULT_DATA_DIR", r"C:\Users\KawaiiToy\Desktop\private_audit_vault\data"))
AUDIT_DIR = Path(os.getenv("OUTPUT_AUDIT_DIR", str(VAULT_DATA / "audit_results")))
RECEIPTS_FILE = Path(os.getenv("RECEIPTS_FILE", str(AUDIT_DIR / "decision_receipts.jsonl")))
COLLECTOR_STATUS = Path(os.getenv("COLLECTOR_STATUS_FILE", str(VAULT_DATA / "raw" / "collector_status.json")))
RUN_SUMMARY = AUDIT_DIR / "run_summary.json"
LIFECYCLE_STATE = AUDIT_DIR / "audit_lifecycle_state.json"
DIGEST_FILE = AUDIT_DIR / "audit_digest.md"
WATCHDOG_LOG = Path(os.getenv("WATCHDOG_LOG", str(ROOT / "keep_system_alive.log")))

GEOMETRY_HEALTH = os.getenv("GEOMETRY_HEALTH_URL", "http://127.0.0.1:5002/health")
BRAIN_STATS = os.getenv("BRAIN_STATS_URL", "http://127.0.0.1:5005/brain/stats")
OLLAMA_URL = os.getenv("OLLAMA_URL", "http://127.0.0.1:11434").rstrip("/")
OLLAMA_MODEL = os.getenv("LLM_MODEL_TARGET", "mistral:latest")

HOST = os.getenv("CONSOLE_HOST", "127.0.0.1")
PORT = int(os.getenv("CONSOLE_PORT", "5010"))

app = Flask(__name__)


def _http_json(url, timeout=5):
    try:
        with urllib.request.urlopen(url, timeout=timeout) as response:
            return response.status, json.loads(response.read().decode("utf-8"))
    except Exception as error:
        return None, {"error": str(error)}


def _read_json(path, default):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except Exception:
        return default


def _tail_jsonl(path, limit):
    path = Path(path)
    if not path.exists():
        return []
    lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
    rows = []
    for line in lines[-limit:]:
        line = line.strip()
        if not line:
            continue
        try:
            rows.append(json.loads(line))
        except Exception:
            continue
    return rows


def _file_age_seconds(path):
    try:
        return round(time.time() - Path(path).stat().st_mtime, 1)
    except Exception:
        return None


@app.route("/api/status")
def api_status():
    collector = _read_json(COLLECTOR_STATUS, {})
    collector_age = _file_age_seconds(COLLECTOR_STATUS)
    geo_status, geo = _http_json(GEOMETRY_HEALTH, timeout=5)
    brain_status, brain = _http_json(BRAIN_STATS, timeout=5)
    ollama_status, ollama = _http_json(f"{OLLAMA_URL}/api/tags", timeout=4)
    watchdog_tail = []
    try:
        watchdog_tail = WATCHDOG_LOG.read_text(encoding="utf-8", errors="ignore").splitlines()[-6:]
    except Exception:
        pass
    lifecycle = _read_json(LIFECYCLE_STATE, {})
    lifecycle_counts = {}
    for state in lifecycle.values():
        if isinstance(state, dict):
            action = state.get("action", "unknown")
            lifecycle_counts[action] = lifecycle_counts.get(action, 0) + 1
    return jsonify({
        "console_time": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "collector": {
            "up": collector.get("running") is True and (collector_age is not None and collector_age < 1200),
            "age_s": collector_age,
            "cycles": collector.get("cycles"),
            "ran_this_cycle": collector.get("ran_this_cycle"),
            "total_raw_files": sum(collector.get("counts", {}).values()) if isinstance(collector.get("counts"), dict) else None,
            "last_errors": collector.get("last_errors"),
        },
        "geometry": {"up": geo_status == 200, "http": geo_status, "health": geo},
        "brain": {"up": brain_status == 200, "http": brain_status, "stats": brain},
        "ollama": {"up": ollama_status == 200, "http": ollama_status, "models": len(ollama.get("models", [])) if isinstance(ollama, dict) else 0},
        "run_summary": _read_json(RUN_SUMMARY, None),
        "lifecycle_counts": lifecycle_counts,
        "external": lifecycle.get("EXTERNAL"),
        "receipts_file": {"path": str(RECEIPTS_FILE), "age_s": _file_age_seconds(RECEIPTS_FILE)},
        "watchdog_log_tail": watchdog_tail,
    })


@app.route("/api/events")
def api_events():
    limit = min(500, max(1, int(request.args.get("limit", 60))))
    action = request.args.get("action", "ALL").upper()
    rows = _tail_jsonl(RECEIPTS_FILE, limit * 4)[-limit:]
    if action != "ALL":
        rows = [row for row in rows if str(row.get("operational_action", "")).upper() == action]
    rows = rows[::-1]
    return jsonify({"count": len(rows), "events": rows})


@app.route("/api/receipt")
def api_receipt():
    receipt_id = request.args.get("id", "")
    if not receipt_id:
        return jsonify({"error": "missing id"}), 400
    path = Path(RECEIPTS_FILE)
    if not path.exists():
        return jsonify({"error": "no receipts file"}), 404
    for line in reversed(path.read_text(encoding="utf-8", errors="ignore").splitlines()):
        line = line.strip()
        if not line:
            continue
        try:
            row = json.loads(line)
        except Exception:
            continue
        if row.get("receipt_id") == receipt_id:
            return jsonify(row)
    return jsonify({"error": "receipt not found"}), 404


@app.route("/api/digest")
def api_digest():
    try:
        return DIGEST_FILE.read_text(encoding="utf-8", errors="ignore"), 200, {"Content-Type": "text/markdown; charset=utf-8"}
    except Exception as error:
        return jsonify({"error": str(error)}), 404


@app.route("/api/probe", methods=["POST"])
def api_probe():
    """Read-only Deep Probe: ask Ollama a follow-up about one receipt. Writes nothing."""
    data = request.get_json(force=True) or {}
    receipt_id = str(data.get("id", ""))
    question = str(data.get("question", "")).strip()
    if not receipt_id or not question:
        return jsonify({"error": "need id and question"}), 400

    receipt = None
    path = Path(RECEIPTS_FILE)
    if path.exists():
        for line in reversed(path.read_text(encoding="utf-8", errors="ignore").splitlines()):
            line = line.strip()
            if not line:
                continue
            try:
                row = json.loads(line)
            except Exception:
                continue
            if row.get("receipt_id") == receipt_id:
                receipt = row
                break
    if receipt is None:
        return jsonify({"error": "receipt not found"}), 404

    facts = "\n".join(f"{eid}: {text}" for eid, text in receipt.get("evidence_facts", []))
    hypothesis = receipt.get("model_parsed") or {}
    waveform = receipt.get("waveform") or []
    context = (
        f"You are reviewing an audited telemetry event. Answer the user's question using ONLY the context below.\n\n"
        f"source={receipt.get('source')} timestamp={receipt.get('timestamp')} severity={receipt.get('severity')} "
        f"classification={receipt.get('classification')} action={receipt.get('operational_action')}\n"
        f"anomaly={receipt.get('anomaly')} gte={json.dumps(receipt.get('gte'))}\n"
        f"waveform(first 20 of {len(waveform)}): {waveform[:20]}\n\n"
        f"EVIDENCE CARD:\n{facts}\n\n"
        f"MODEL HYPOTHESIS:\nprimary={hypothesis.get('primary_hypothesis')}\n"
        f"verdict={hypothesis.get('verdict')}\n"
        f"warnings={receipt.get('warnings')}\n"
    )
    body = json.dumps({
        "model": OLLAMA_MODEL,
        "stream": False,
        "options": {"temperature": 0.0, "num_predict": 500},
        "messages": [
            {"role": "system", "content": "You are a read-only analyst for the Aegis telemetry audit system. Be concise and cite evidence IDs."},
            {"role": "user", "content": context + "\n\nQUESTION: " + question},
        ],
    }).encode("utf-8")
    try:
        req = urllib.request.Request(f"{OLLAMA_URL}/api/chat", data=body, headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=120) as response:
            payload = json.loads(response.read().decode("utf-8"))
        answer = ((payload.get("message") or {}).get("content") or "").strip()
        return jsonify({"ok": True, "model": payload.get("model", OLLAMA_MODEL), "answer": answer})
    except Exception as error:
        return jsonify({"ok": False, "error": str(error)}), 502


INDEX_HTML = """<!doctype html>
<html><head><meta charset="utf-8"><title>Aegis Console</title>
<style>
:root{
 --bg:#ffffff; --panel:#ffffff; --panel2:#ffffff; --line:#000000; --lime:#000000; --lime2:#000000;
 --grey:#000000; --dim:#000000; --ink:#000000; --paper:#ffffff;
 --mono:'Courier New',Courier,monospace;
 --disp:Impact,'Arial Narrow','Helvetica Neue',sans-serif;
}
*{box-sizing:border-box}
html,body{height:100%}
body{margin:0; background:var(--bg); color:var(--ink); font:13px/1.45 var(--mono); font-weight:bold;
 display:flex; flex-direction:column; height:100vh; overflow:hidden;
 background-image:linear-gradient(#000 1px, transparent 1px), linear-gradient(90deg, #000 1px, transparent 1px);
 background-size:56px 56px;}
header{display:flex; align-items:stretch; border-bottom:4px solid var(--line); background:var(--panel); flex:0 0 auto}
.masthead{padding:14px 22px 10px; border-right:3px solid var(--line); display:flex; flex-direction:column; justify-content:space-between; gap:10px; min-width:340px}
h1{margin:0; font-family:var(--disp); font-weight:900; text-transform:uppercase; font-size:clamp(64px,10vw,150px); line-height:.8; letter-spacing:-.03em; color:#000; font-stretch:condensed}
h1 .solid{color:#000}
h1 .outline{color:transparent; -webkit-text-stroke:3px #000}
.bar-label{display:flex; align-items:center; gap:12px; color:#000; font-family:var(--mono); font-size:10px; letter-spacing:.22em; text-transform:uppercase; white-space:nowrap; font-weight:bold}
.bar-label::before,.bar-label::after{content:''; display:block; height:10px; background:#000; flex:0 0 64px}
.hstack{display:flex; flex-direction:column; justify-content:center; gap:5px; padding:10px 16px; flex:1}
.prow{display:flex; align-items:center; gap:8px; flex-wrap:wrap}
.cycleline{text-align:right; font-size:10px}
.cycleline small{font-weight:normal}
.pill{border:3px solid #000; padding:3px 10px; font-size:10px; letter-spacing:.14em; text-transform:uppercase; color:#000; background:#fff; font-weight:normal}
.pill.ok{background:#000; color:#fff; font-weight:900}
.pill.bad{background:#fff; color:#000; border-width:4px; font-weight:900}
.pill small{font-weight:normal}
#filters{margin-left:auto; display:flex; gap:6px}
button{font:inherit; font-family:var(--mono); font-weight:900; text-transform:uppercase; letter-spacing:.12em; font-size:11px; cursor:pointer;
 background:#fff; color:#000; border:3px solid #000; padding:4px 12px}
button:hover{background:#000; color:#fff}
button:active{transform:translate(2px,2px)}
button.on{background:#000; color:#fff}
main{flex:1; min-height:0; display:flex}
#events{width:44%; overflow-y:auto; border-right:4px solid #000; background:#fff; padding:10px}
#detail{flex:1; overflow-y:auto; background:#fff; padding:14px 18px}
.card{border:3px solid #000; border-left:10px solid #000; background:#fff; margin-bottom:10px; padding:8px 10px; cursor:pointer}
.card:hover{border-width:4px; border-left-width:14px}
.card:active{transform:translate(2px,2px)}
.card.sel{background:#000; color:#fff}
.card.sel .dim{color:#fff}
.card.sel .tag{background:#fff; color:#000; border-color:#fff}
.card.sel svg rect{fill:#fff}
.card.ACT{border-width:4px; border-left-width:16px}
.card.WATCH{border-left-style:double; border-left-width:12px}
.card.HOLD{border-left-style:dashed}
.card .row1{display:flex; justify-content:space-between; align-items:center}
.tag{font-weight:900; padding:1px 8px; border:2px solid #000; background:#000; color:#fff; font-size:11px; letter-spacing:.1em}
.WATCH .tag{background:#fff; color:#000}
.HOLD .tag{background:#fff; color:#000; border-style:dashed}
.dim{color:#000; font-weight:normal}
svg{display:block; shape-rendering:crispEdges}
.gauge{position:relative; height:12px; border:3px solid #000; background:#fff; margin:4px 0}
.gauge>div{position:absolute; top:0; bottom:0; background:#000}
.gauge>div.anom{background:repeating-linear-gradient(45deg, #000 0 4px, #fff 4px 8px)}
h3{margin:16px 0 8px; color:#000; font-size:12px; font-weight:900; text-transform:uppercase; letter-spacing:.28em; border-bottom:3px solid #000; padding-bottom:4px}
table{border-collapse:collapse; width:100%; border:3px solid #000}
td,th{border:1px solid #000; padding:4px 8px; text-align:left; vertical-align:top}
th{background:#000; color:#fff; text-transform:uppercase; letter-spacing:.12em; font-size:10px}
pre{background:#fff; color:#000; border:3px solid #000; padding:10px; overflow-x:auto; white-space:pre-wrap}
textarea{width:100%; background:#fff; color:#000; border:3px solid #000; font:inherit; font-weight:bold; padding:8px}
button.act{margin-top:6px}
.warn{color:#000; text-decoration:underline}
footer{flex:0 0 auto; display:flex; gap:26px; align-items:center; padding:7px 16px; border-top:4px solid #000; background:#fff; overflow:hidden}
footer .bar-label{font-size:9px; letter-spacing:.18em}
.hazard{flex:0 0 auto; height:16px; border-top:4px solid #000; border-bottom:4px solid #000;
 background:repeating-linear-gradient(45deg, #000 0 14px, #fff 14px 28px)}
.ext{flex:0 0 auto; padding:8px 16px; border-bottom:4px solid #000; font-family:var(--disp); font-weight:900;
 text-transform:uppercase; letter-spacing:-.01em; font-size:28px; line-height:1; background:#fff; color:#000}
.ext.act{background:#000; color:#fff; font-size:40px}
.ext.watch{border-bottom-width:8px; font-size:34px}
.ext small{font-family:var(--mono); font-size:10px; font-weight:normal; letter-spacing:.15em; display:block; margin-top:4px; text-transform:uppercase}
.emptystamp{height:100%; display:flex; flex-direction:column; align-items:center; justify-content:center; gap:14px;
 background:#000; color:#fff; text-align:center}
.emptystamp span{font-family:var(--disp); font-weight:900; text-transform:uppercase; font-size:64px; letter-spacing:-.02em; line-height:.85; color:transparent; -webkit-text-stroke:2px #fff}
.emptystamp em{font-family:var(--mono); font-style:normal; font-size:11px; letter-spacing:.3em; text-transform:uppercase; border:3px solid #fff; padding:4px 14px}
.microlabel{font-size:9px; letter-spacing:.25em; text-transform:uppercase; font-weight:normal; margin-top:4px}
details.raw{border:3px solid #000; margin-top:18px; background:#fff}
details.raw summary{cursor:pointer; font-weight:900; text-transform:uppercase; letter-spacing:.2em; font-size:11px; padding:8px 12px; border-bottom:3px solid #000; list-style:none}
details.raw summary::before{content:'▸ '}
details.raw[open] summary::before{content:'▾ '}
details.raw[open] summary{border-bottom:3px solid #000}
details.raw .rawbody{padding:10px 12px}
footer{flex-wrap:wrap}
.techrow{display:none; width:100%; gap:26px; align-items:center; border-top:2px solid #000; padding-top:6px; margin-top:2px}
.techrow.open{display:flex}
#techbtn{font-size:9px; padding:2px 8px}
::-webkit-scrollbar{width:12px}
::-webkit-scrollbar-track{background:#fff; border-left:2px solid #000}
::-webkit-scrollbar-thumb{background:#000; border:2px solid #fff}
::-webkit-scrollbar-thumb:hover{background:#000}
</style></head><body>
<header>
<div class="masthead">
  <h1><span class="solid">AEGIS</span><br><span class="outline">CONSOLE</span></h1>
  <div class="bar-label">telemetry audit terminal // local-only</div>
</div>
<div class="hstack">
<div class="prow">
<span class="pill" id="p-collector">collector</span>
<span class="pill" id="p-geometry">geometry</span>
<span class="pill" id="p-brain">brain</span>
<span class="pill" id="p-ollama">ollama</span>
<span id="filters">
<button data-a="ALL" class="on">ALL</button><button data-a="ACT">ACT</button><button data-a="WATCH">WATCH</button><button data-a="HOLD">HOLD</button>
</span>
</div>
<div class="cycleline"><small id="cycle-info">-</small></div>
</div>
</header>
<div class="hazard"></div>
<div id="extbanner" class="ext">EXTERNAL: CHECKING<small>unified state across geomag_dst, geomag_kp, ndbc</small></div>
<main>
<div id="events"><div class="dim">loading</div></div>
<div id="detail"><div class="emptystamp"><span>SELECT AN EVENT<br>TO INSPECT</span><em>Choose any alert from the queue on the left to view the signal breakdown, plain-English AI summary, and supporting evidence.</em></div></div>
</main>
<footer>
<span class="bar-label">status <span id="f-status">Live</span> • updated <span id="f-upd">-</span></span>
<button id="techbtn">[ Technical Details ]</button>
<span class="bar-label" style="margin-left:auto">aegis // read-only</span>
<div class="techrow" id="techrow">
<span class="bar-label">uplink 127.0.0.1:5010</span>
<span class="bar-label">mode <span id="f-mode">-</span></span>
<span class="bar-label">cfg <span id="f-cfg">-</span></span>
<span class="bar-label">mem <span id="f-mem">-</span> vec</span>
<span class="bar-label">receipts <span id="f-rec">-</span></span>
</div>
</footer>
<script>
let filter='ALL', selected=null;
const SOURCES={solar_wind:'Solar Wind Activity',ndbc:'Ocean Buoy Telemetry (NDBC)',geomag_kp:'Geomagnetic Field (Kp Index)',geomag_dst:'Geomagnetic Field (Dst Index)',f107:'Solar Radio Flux (F10.7)',coops_tide:'Tide Gauge (CO-OPS)',cosmic_oulu:'Cosmic Ray Counts (Oulu)',enso_oni:'ENSO Ocean Index',mlo_co2:'CO2 — Mauna Loa',eu_grid_freq:'EU Grid Frequency',open_meteo:'Weather (Open-Meteo)',obs_weather:'Station Weather',eccc_hydro:'River Levels (ECCC)'};
function prettySource(s){ if(!s) return 'Unknown Source'; if(SOURCES[s]) return SOURCES[s]; if(s.indexOf('usgs_stream')===0) return 'River Stream Gauge ('+s.replace('usgs_stream_','')+')'; return s.replace(/_/g,' '); }
function fmtTime(ts){ const d=new Date(ts); if(isNaN(d)) return ts||''; const M=['Jan','Feb','Mar','Apr','May','Jun','Jul','Aug','Sep','Oct','Nov','Dec']; const h=d.getHours(); return M[d.getMonth()]+' '+d.getDate()+', '+d.getFullYear()+' • '+((h+11)%12+1)+':'+String(d.getMinutes()).padStart(2,'0')+(h>=12?' PM':' AM'); }
const SEVW={LOW:'Low',MODERATE:'Moderate',ELEVATED:'Elevated',HIGH:'High'};
const CLSW={sensor_or_processing_artifact:'likely a sensor glitch',normal_but_unusual:'unusual but within normal range',real_event:'possible real event',uncertain:'cause unclear'};
const GTEW={insufficient_history:'limited baseline history available',route_to_human:'router asked a human to review',trust:'router matched normal history',alert:'router flagged an alert'};
const CONFW={strong:'High Confidence',adequate:'Medium Confidence',limited:'Low Confidence'};
function plainLine(e){ const pct=Math.round((e.anomaly||0)*100); const g=(e.gte&&GTEW[e.gte.verdict])?'; '+GTEW[e.gte.verdict]:''; return (SEVW[e.severity]||e.severity||'Unknown')+' Anomaly ('+pct+'%) — '+(CLSW[e.classification]||e.classification||'unclassified')+g+'.'; }
function spark(values,w,h,color,sw){
  if(!values||!values.length) return '';
  const min=Math.min(...values),max=Math.max(...values),r=(max-min)||1;
  const pts=values.map((v,i)=>`${(i/(values.length-1)*w).toFixed(1)},${(h-2-((v-min)/r)*(h-4)).toFixed(1)}`).join(' ');
  return `<svg width="${w}" height="${h}"><polyline points="${pts}" fill="none" stroke="${color}" stroke-width="${sw||3}" stroke-linejoin="miter"/></svg>`;
}
function bars(values,w,h){
  if(!values||!values.length) return '';
  const min=Math.min(...values),max=Math.max(...values),r=(max-min)||1,n=values.length,bw=Math.max(2,Math.floor(w/n)-1);
  const rects=values.map((v,i)=>{
    const bh=Math.max(2,((v-min)/r)*(h-2));
    return `<rect x="${(i*(w/n)).toFixed(1)}" y="${(h-bh).toFixed(1)}" width="${bw}" height="${bh.toFixed(1)}" fill="#000"/>`;
  }).join('');
  return `<svg width="${w}" height="${h}">${rects}</svg>`;
}
function gauge(label,value,cls){
  const v=Math.max(0,Math.min(100,(value||0)));
  return `<div class="dim">${label}: ${value==null?'n/a':Number(value).toFixed(3)}</div><div class="gauge"><div class="${cls}" style="left:0;width:${v}%"></div></div>`;
}
async function refreshStatus(){
  try{
    const s=await (await fetch('/api/status')).json();
    const set=(id,up,txt)=>{const e=document.getElementById(id);e.className='pill '+(up?'ok':'bad');e.innerHTML=txt;};
    const files=(s.collector.total_raw_files??0).toLocaleString();
    set('p-collector',s.collector.up,`Data Feed: ${s.collector.up?'Online':'Offline'} <small>(${files} records)</small>`);
    set('p-geometry',s.geometry.up,`Spatial Engine: ${s.geometry.up?'Online':'Offline'}`);
    set('p-brain',s.brain.up,`Analysis Engine: ${s.brain.up?'Online':'Offline'}`);
    set('p-ollama',s.ollama.up,`Local AI: ${s.ollama.up?'Ready':'Down'} <small>(${s.ollama.models} models)</small>`);
    const rs=s.run_summary||{};
    const acts=rs.operational_actions||{};
    const parts=[];
    if(acts.ACT) parts.push(acts.ACT+' Act');
    if(acts.WATCH) parts.push(acts.WATCH+' Watch');
    if(acts.HOLD) parts.push(acts.HOLD+' Normal');
    const age=s.receipts_file.age_s;
    document.getElementById('cycle-info').textContent=
      `Last scan: ${age!=null?age+'s ago':'unknown'} • ${rs.newly_inspected??0} new events flagged`+(parts.length?' ('+parts.join(', ')+')':'');
    document.getElementById('f-status').textContent = s.collector.up && s.geometry.up && s.brain.up && s.ollama.up ? 'Live' : 'Degraded';
    document.getElementById('f-upd').textContent = age!=null ? age+'s ago' : '-';
    document.getElementById('f-mode').textContent = rs.run_mode || '-';
    document.getElementById('f-cfg').textContent = rs.config_sha256 || '-';
    document.getElementById('f-mem').textContent = (s.brain.stats.total_vectors??'-');
    document.getElementById('f-rec').textContent = age!=null ? age+'s ago' : '-';
    const ext=s.external;
    const eb=document.getElementById('extbanner');
    if(ext && eb){
      const a=(ext.action||'').toLowerCase();
      eb.className='ext '+a;
      const per=ext.per_source?Object.entries(ext.per_source).map(([k,v])=>k+'='+v).join('  '):'';
      eb.innerHTML='EXTERNAL: '+ext.action+'<small>'+(ext.reason||'')+(per?'  //  '+per:'')+'</small>';
    }
    const tb=document.getElementById('techbtn');
    if(tb && !tb.dataset.wired){ tb.dataset.wired='1'; tb.onclick=()=>{ document.getElementById('techrow').classList.toggle('open'); tb.textContent=document.getElementById('techrow').classList.contains('open')?'[ Hide Technical Details ]':'[ Technical Details ]'; }; }
  }catch(e){}
}
async function refreshEvents(){
  try{
    const d=await (await fetch(`/api/events?limit=80&action=${filter}`)).json();
    const el=document.getElementById('events');
    if(!d.events.length){el.innerHTML='<div class="dim">no receipts yet — decision_receipts.jsonl appears after the next audit run</div>';return;}
    el.innerHTML=d.events.map(e=>{
      const g=e.gte||{};
      return `<div class="card ${e.operational_action||''}" data-id="${e.receipt_id}">
      <div class="row1"><span class="tag">${e.operational_action||'?'}</span><span class="dim">${fmtTime(e.timestamp)}</span></div>
      <div><b>${prettySource(e.source)}</b></div>
      <div>${plainLine(e)}</div>
      <div class="microlabel">Signal</div>
      ${bars(e.waveform,260,34)}
      ${g.closeness_normal!=null?gauge('closeness_normal',g.closeness_normal,'ok'):''}
      ${g.closeness_anomaly!=null?gauge('closeness_anomaly',g.closeness_anomaly,'anom'):''}
      <div class="dim">${(e.warnings||[]).length} Rule Warnings • ${CONFW[e.evidence_quality]||'Unknown Confidence'}</div></div>`;
    }).join('');
    el.querySelectorAll('.card').forEach(c=>c.onclick=()=>loadReceipt(c.dataset.id));
  }catch(e){document.getElementById('events').innerHTML='<div class="dim">error loading events</div>';}
}
async function loadReceipt(id){
  selected=id;
  document.querySelectorAll('.card.sel').forEach(c=>c.classList.remove('sel'));
  const el=document.querySelector('.card[data-id="'+id+'"]');
  if(el) el.classList.add('sel');
  const r=await (await fetch('/api/receipt?id='+encodeURIComponent(id))).json();
  if(r.error){document.getElementById('detail').innerHTML='<div class="dim">'+r.error+'</div>';return;}
  const g=r.gte||{}, mp=r.model_parsed||{};
  const gteSentence = g.verdict ? (GTEW[g.verdict]||('router verdict: '+g.verdict)) : 'no router verdict on this record';
  document.getElementById('detail').innerHTML=`
  <h3>${prettySource(r.source)} — ${r.operational_action||''}</h3>
  <table><tr><th>When</th><td>${fmtTime(r.timestamp)}</td><th>Decision</th><td class="tag ${r.operational_action}">${r.operational_action}</td></tr>
  <tr><th>Anomaly</th><td>${plainLine(r)}</td><th>Confidence</th><td>${CONFW[r.evidence_quality]||'Unknown'}</td></tr>
  <tr><th>Rule warnings</th><td>${(r.warnings||[]).length}</td><th>Router</th><td>${gteSentence}</td></tr></table>

  <h3>AI Summary (plain English)</h3>
  <div><b>What it thinks:</b> ${mp.primary_hypothesis||'not provided'}</div>
  <div><b>Verdict:</b> ${mp.verdict||'not provided'}</div>
  <div><b>Why:</b> ${mp.classification_basis||r.classification_basis||'not provided'}</div>
  <div class="dim">Physical read: ${mp.physical_assessment||'not provided'}</div>

  <h3>Signal</h3>${spark(r.waveform,700,90,'#000000',3.5)}
  ${g.closeness_normal!=null?gauge('How close to NORMAL history',g.closeness_normal,'ok'):''}
  ${g.closeness_anomaly!=null?gauge('How close to PAST ANOMALIES',g.closeness_anomaly,'anom'):''}
  <div class="dim">Lower bar = closer match. Router alerts when the anomaly bar is low and the score passes the tuned threshold (alert only if human-confirmed labels allow it).</div>

  <h3>Rule Checks</h3>
  <pre>${(r.warnings||[]).map(w=>'- '+w).join('\\n')||'no warnings — all checks passed'}</pre>

  <details class="raw"><summary>Raw Telemetry (evidence, model JSON, provenance)</summary><div class="rawbody">
  <h3>Evidence Card (E1–E15)</h3><table>${(r.evidence_facts||[]).map(f=>`<tr><td class="dim">${f[0]}</td><td>${f[1]}</td></tr>`).join('')}</table>
  <h3>Similar Past Events (memory)</h3><pre>${(r.brain_context||[]).join('\\n---\\n')||'none'}</pre>
  <h3>Raw Model Output (${r.explanation_source})</h3><pre>${r.model_raw||'none'}</pre>
  <h3>Parsed Model JSON</h3><pre>${JSON.stringify(mp,null,1)}</pre>
  <h3>Lifecycle State</h3><pre>${JSON.stringify(r.lifecycle,null,1)}</pre>
  <h3>Provenance</h3><pre>${JSON.stringify(r.provenance,null,1)}</pre>
  <h3>Receipt</h3><pre>${r.receipt_id} | record ${r.record_id} | evidence_sha256 ${r.evidence_sha256}</pre>
  </div></details>

  <h3>Ask the AI about this event (read-only)</h3>
  <textarea id="probe-q" rows="2" placeholder="Ask a follow-up question…"></textarea><br>
  <button class="act" onclick="probe()">Ask</button><pre id="probe-a"></pre>`;
}
async function probe(){
  const q=document.getElementById('probe-q').value.trim(); if(!q||!selected) return;
  document.getElementById('probe-a').textContent='asking '+q+' …';
  const r=await (await fetch('/api/probe',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({id:selected,question:q})})).json();
  document.getElementById('probe-a').textContent=r.ok?('['+r.model+']\\n'+r.answer):('ERROR: '+r.error);
}
document.querySelectorAll('#filters button').forEach(b=>b.onclick=()=>{
  document.querySelectorAll('#filters button').forEach(x=>x.className='');b.className='on';filter=b.dataset.a;refreshEvents();
});
refreshStatus();refreshEvents();setInterval(refreshStatus,10000);setInterval(refreshEvents,15000);
</script></body></html>"""


@app.route("/")
def index():
    return INDEX_HTML


if __name__ == "__main__":
    app.run(host=HOST, port=PORT, debug=False)
