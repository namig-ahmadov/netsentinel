import os
import threading
import time
import psutil
import requests
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

from config import INTERFACE
from snort_watcher import watch_snort_log
from storage import clear_alerts, get_alerts, init_db

app = FastAPI(title="NetSentinel AI NIDS API")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

OLLAMA_URL = "http://localhost:11434/api/generate"
LLM_MODEL = "llama3.2:1b"


def _get_packet_count() -> int:
    per_nic = psutil.net_io_counters(pernic=True)
    net = per_nic.get(INTERFACE) or psutil.net_io_counters()
    return net.packets_recv + net.packets_sent


_last_net_time = time.time()
_last_net_packets = _get_packet_count()


class AskRequest(BaseModel):
    alert_id: str
    signature: str
    description: str
    question: str


def _map_severity(sev: int) -> tuple[str, float]:
    if sev == 1:
        return "CRITICAL", 0.90
    if sev == 2:
        return "WARNING", 0.65
    return "INFO", 0.35


@app.on_event("startup")
def startup() -> None:
    init_db()
    psutil.cpu_percent(interval=None)
    t = threading.Thread(target=watch_snort_log, daemon=True)
    t.start()


@app.get("/health")
def health() -> dict:
    return {"status": "ok", "interface": INTERFACE}


@app.get("/alerts")
def alerts(limit: int = 50) -> dict:
    raw_alerts = get_alerts(limit=limit)
    formatted = []
    for a in raw_alerts:
        sev_str, score = _map_severity(int(a["severity"]))
        formatted.append({
            "id": f"ALRT-{a['id']}",
            "title": a["signature"],
            "severity": sev_str,
            "description": f"[{a['proto']}] {a['src_ip']} -> {a['dst_ip']} on {a['iface']} (ref: {a['evidence_ref']})",
            "ai_suggestion": f"Snort rule '{a['signature']}' triggered from {a['src_ip']} to {a['dst_ip']}.",
            "anomaly_score": score,
            "timestamp": a["timestamp"],
        })
    return {"interface": INTERFACE, "alerts": formatted}


@app.delete("/alerts")
def delete_alerts() -> dict:
    clear_alerts()
    return {"status": "cleared"}


@app.get("/telemetry")
def telemetry() -> dict:
    global _last_net_time, _last_net_packets

    now = time.time()
    current_packets = _get_packet_count()
    dt = max(now - _last_net_time, 0.1)
    pps = max(round((current_packets - _last_net_packets) / dt, 1), 0.0)

    _last_net_time = now
    _last_net_packets = current_packets

    cpu_percent = psutil.cpu_percent(interval=None)

    recent = get_alerts(limit=10)
    avg_score = 0.1
    if recent:
        scores = [_map_severity(int(a["severity"]))[1] for a in recent]
        avg_score = round(sum(scores) / len(scores), 2)

    return {
        "packets_per_sec": pps,
        "anomaly_score": avg_score,
        "cpu_percent": cpu_percent,
        "cpu_freq_ghz": 2.4,
        "cpu_status": "OPTIMAL" if cpu_percent < 80 else "HIGH LOAD",
    }


@app.post("/ask")
def ask_llama(req: AskRequest) -> dict:
    prompt = (
        f"You are a cybersecurity NIDS assistant. Analyze this Snort alert:\n"
        f"ID: {req.alert_id}\nSignature: {req.signature}\nDetails: {req.description}\n\n"
        f"User question: {req.question}\n"
        f"Give a concise, practical answer."
    )
    try:
        resp = requests.post(
            OLLAMA_URL,
            json={"model": LLM_MODEL, "prompt": prompt, "stream": False},
            timeout=60,
        )
        resp.raise_for_status()
        return {"reply": resp.json().get("response", "Empty response from Llama.")}
    except Exception as e:
        return {"reply": f"LLM Error: {e}"}
