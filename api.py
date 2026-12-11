import asyncio
import json
import logging
import time
import threading
import traceback
import urllib.request
import urllib.error
import psutil
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from storage import init_db, get_alerts, clear_alerts
from snort_watcher import watch_snort_log

logger = logging.getLogger("uvicorn.error")
logging.basicConfig(level=logging.INFO)

app = FastAPI(title="NetSentinel AI NIDS")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

LLM_MODEL = "qwen2.5:0.5b"
OLLAMA_URL = "http://localhost:11434/api/generate"

_last_net_io = psutil.net_io_counters()
_last_net_time = time.time()


def _run_watcher():
    try:
        logger.warning("[WATCHER] thread starting")
        watch_snort_log()
    except Exception as e:
        logger.error(f"[WATCHER FATAL] {e}")
        logger.error(traceback.format_exc())


@app.on_event("startup")
def startup_event():
    logger.warning("[STARTUP] event fired")
    init_db()
    logger.warning("[STARTUP] launching snort watcher thread")
    threading.Thread(target=_run_watcher, daemon=True).start()
    logger.warning("[STARTUP] watcher thread launched")


class AskRequest(BaseModel):
    alert_id: str
    signature: str
    description: str = ""
    question: str


def _call_ollama(payload: bytes) -> dict:
    request = urllib.request.Request(
        OLLAMA_URL,
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=300) as resp:
        return json.loads(resp.read().decode("utf-8"))


@app.get("/health")
async def health():
    return {"status": "ok"}


@app.get("/telemetry")
async def telemetry():
    global _last_net_io, _last_net_time
    now = time.time()
    current_net = psutil.net_io_counters()
    elapsed = max(now - _last_net_time, 0.1)

    packets_sent = current_net.packets_sent - _last_net_io.packets_sent
    packets_recv = current_net.packets_recv - _last_net_io.packets_recv
    packets_per_sec = round((packets_sent + packets_recv) / elapsed, 1)

    _last_net_io = current_net
    _last_net_time = now

    return {
        "cpu_percent": psutil.cpu_percent(interval=None),
        "memory_percent": psutil.virtual_memory().percent,
        "packets_per_sec": packets_per_sec,
    }


@app.get("/alerts")
async def alerts(limit: int = 50):
    data = get_alerts(limit=limit)
    if isinstance(data, list):
        return {"alerts": data}
    return data


@app.delete("/alerts")
def delete_alerts():
    clear_alerts()
    return {"status": "cleared"}


@app.post("/ask")
async def ask_llama(req: AskRequest):
    prompt = (
        f"You are a cybersecurity analyst. Analyze the alert below and answer in exactly three short sections.\n"
        f"\n"
        f"Alert signature: {req.signature}\n"
        f"Details: {req.description}\n"
        f"User question: {req.question}\n"
        f"\n"
        f"Format your answer as:\n"
        f"1) What happened: one sentence describing the attack.\n"
        f"2) Risk: one sentence about the impact.\n"
        f"3) Action: one sentence with a concrete mitigation step.\n"
    )

    payload = json.dumps({
        "model": LLM_MODEL,
        "prompt": prompt,
        "stream": False,
        "options": {
            "num_predict": 220,
            "temperature": 0.3,
            "top_p": 0.9,
            "repeat_penalty": 1.1,
        },
    }).encode("utf-8")

    loop = asyncio.get_running_loop()

    try:
        data = await loop.run_in_executor(None, _call_ollama, payload)
        reply = data.get("response", "").strip()
        return {"reply": reply}
    except urllib.error.URLError as e:
        raise HTTPException(status_code=502, detail=f"Ollama error: {str(e)}")
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Internal error: {str(e)}")