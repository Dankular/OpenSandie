"""
OpenSandbox API Server

Provides:
  - File/URL submission for analysis
  - Session management (start, stop, reset VM)
  - YARA scanning of uploaded samples
  - Real-time event streaming via WebSocket
  - Analysis report generation
  - Suricata alert retrieval
  - PCAP download
"""

import asyncio
import hashlib
import json
import logging
import os
import shutil
import time
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

import aiofiles
import magic
import redis.asyncio as aioredis
from fastapi import FastAPI, File, HTTPException, UploadFile, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel

# Try yara import
try:
    import yara
    YARA_AVAILABLE = True
except ImportError:
    YARA_AVAILABLE = False
    logging.warning("yara-python not available, YARA scanning disabled")

# --- Configuration ---
REDIS_URL = os.environ.get("REDIS_URL", "redis://redis:6379/0")
SAMPLE_PATH = Path(os.environ.get("SAMPLE_PATH", "/opt/sandbox/samples"))
PCAP_PATH = Path(os.environ.get("PCAP_PATH", "/opt/sandbox/pcaps"))
REPORT_PATH = Path(os.environ.get("REPORT_PATH", "/opt/sandbox/reports"))
YARA_RULES_PATH = Path(os.environ.get("YARA_RULES_PATH", "/opt/sandbox/yara/rules"))
MAX_ANALYSIS_TIME = int(os.environ.get("MAX_ANALYSIS_TIME", "300"))

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("sandbox-api")

# --- Global State ---
redis_client: Optional[aioredis.Redis] = None
yara_rules = None
active_sessions: dict = {}


# --- Models ---
class AnalysisRequest(BaseModel):
    """Request to start a new analysis session."""
    filename: Optional[str] = None
    url: Optional[str] = None
    timeout: int = MAX_ANALYSIS_TIME
    tags: list[str] = []


class SessionInfo(BaseModel):
    session_id: str
    status: str
    sample_hash: Optional[str] = None
    filename: Optional[str] = None
    started_at: Optional[str] = None
    yara_matches: list[dict] = []


class YaraMatch(BaseModel):
    rule: str
    namespace: str
    tags: list[str]
    strings: list[dict]


# --- Lifecycle ---
@asynccontextmanager
async def lifespan(app: FastAPI):
    global redis_client, yara_rules

    # Startup
    logger.info("Starting OpenSandbox API...")

    # Connect to Redis
    try:
        redis_client = aioredis.from_url(REDIS_URL, decode_responses=True)
        await redis_client.ping()
        logger.info(f"Connected to Redis: {REDIS_URL}")
    except Exception as e:
        logger.error(f"Redis connection failed: {e}")
        redis_client = None

    # Load YARA rules
    yara_rules = load_yara_rules()

    # Ensure directories exist
    for path in [SAMPLE_PATH, PCAP_PATH, REPORT_PATH]:
        path.mkdir(parents=True, exist_ok=True)

    yield

    # Shutdown
    if redis_client:
        await redis_client.close()
    logger.info("OpenSandbox API stopped.")


app = FastAPI(
    title="OpenSandbox API",
    description="Interactive malware analysis sandbox",
    version="0.1.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# --- YARA ---
def load_yara_rules():
    """Compile all .yar/.yara files from the rules directory."""
    if not YARA_AVAILABLE:
        return None

    rules_dir = YARA_RULES_PATH
    if not rules_dir.exists():
        logger.warning(f"YARA rules directory not found: {rules_dir}")
        return None

    rule_files = {}
    for ext in ("*.yar", "*.yara"):
        for f in rules_dir.glob(ext):
            ns = f.stem
            rule_files[ns] = str(f)

    if not rule_files:
        logger.warning("No YARA rule files found")
        return None

    try:
        rules = yara.compile(filepaths=rule_files)
        logger.info(f"Loaded {len(rule_files)} YARA rule files")
        return rules
    except yara.Error as e:
        logger.error(f"YARA compilation error: {e}")
        return None


def scan_with_yara(filepath: str) -> list[dict]:
    """Scan a file with loaded YARA rules."""
    if not yara_rules:
        return []

    try:
        matches = yara_rules.match(filepath, timeout=30)
        results = []
        for m in matches:
            results.append({
                "rule": m.rule,
                "namespace": m.namespace,
                "tags": list(m.tags),
                "meta": dict(m.meta) if m.meta else {},
                "strings": [
                    {"offset": s[0], "identifier": s[1], "data": s[2].hex()[:100]}
                    for s in m.strings[:20]  # Limit string matches
                ],
            })
        return results
    except Exception as e:
        logger.error(f"YARA scan error: {e}")
        return []


# --- File Handling ---
def compute_hashes(filepath: str) -> dict:
    """Compute MD5, SHA1, SHA256 of a file."""
    md5 = hashlib.md5()
    sha1 = hashlib.sha1()
    sha256 = hashlib.sha256()

    with open(filepath, "rb") as f:
        while chunk := f.read(8192):
            md5.update(chunk)
            sha1.update(chunk)
            sha256.update(chunk)

    return {
        "md5": md5.hexdigest(),
        "sha1": sha1.hexdigest(),
        "sha256": sha256.hexdigest(),
    }


# =============================================================
# API Endpoints
# =============================================================

@app.get("/api/health")
async def health():
    return {
        "status": "ok",
        "redis": redis_client is not None,
        "yara_loaded": yara_rules is not None,
        "active_sessions": len(active_sessions),
    }


# --- Sample Submission ---
@app.post("/api/submit", response_model=SessionInfo)
async def submit_sample(file: UploadFile = File(...)):
    """Upload a file for analysis."""
    session_id = str(uuid.uuid4())[:8]
    session_dir = SAMPLE_PATH / session_id
    session_dir.mkdir(parents=True, exist_ok=True)

    # Save uploaded file
    safe_name = file.filename or "sample.bin"
    safe_name = safe_name.replace("/", "_").replace("\\", "_")
    filepath = session_dir / safe_name

    async with aiofiles.open(filepath, "wb") as f:
        content = await file.read()
        await f.write(content)

    # Compute hashes
    hashes = compute_hashes(str(filepath))

    # Detect file type
    mime = magic.from_file(str(filepath), mime=True)
    file_type = magic.from_file(str(filepath))

    # YARA scan
    yara_matches = scan_with_yara(str(filepath))

    # Create session record
    session = {
        "session_id": session_id,
        "status": "submitted",
        "filename": safe_name,
        "filepath": str(filepath),
        "hashes": hashes,
        "mime_type": mime,
        "file_type": file_type,
        "file_size": len(content),
        "yara_matches": yara_matches,
        "started_at": datetime.now(timezone.utc).isoformat(),
        "events": [],
        "suricata_alerts": [],
    }
    active_sessions[session_id] = session

    # Publish to Redis
    if redis_client:
        await redis_client.set(
            f"sandbox:session:{session_id}",
            json.dumps(session, default=str),
            ex=3600,
        )
        await redis_client.publish(
            "sandbox:sessions",
            json.dumps({"type": "session_created", "session": session}, default=str),
        )

    logger.info(f"Sample submitted: {safe_name} ({hashes['sha256'][:16]}...) -> session {session_id}")

    return SessionInfo(
        session_id=session_id,
        status="submitted",
        sample_hash=hashes["sha256"],
        filename=safe_name,
        started_at=session["started_at"],
        yara_matches=yara_matches,
    )


@app.get("/api/session/{session_id}")
async def get_session(session_id: str):
    """Get session info and current analysis state."""
    session = active_sessions.get(session_id)
    if not session and redis_client:
        data = await redis_client.get(f"sandbox:session:{session_id}")
        if data:
            session = json.loads(data)

    if not session:
        raise HTTPException(status_code=404, detail="Session not found")
    return session


@app.get("/api/sessions")
async def list_sessions():
    """List all active analysis sessions."""
    return {"sessions": list(active_sessions.values())}


# --- VM Control ---
@app.post("/api/session/{session_id}/vm/{action}")
async def vm_control(session_id: str, action: str):
    """Control the VM: start, stop, reset, snapshot, restore, screenshot."""
    valid_actions = ["start", "stop", "reset", "snapshot", "restore", "screenshot"]
    if action not in valid_actions:
        raise HTTPException(status_code=400, detail=f"Invalid action. Valid: {valid_actions}")

    if redis_client:
        await redis_client.publish(
            "sandbox:vm:control",
            json.dumps({"session_id": session_id, "action": action}),
        )

    return {"status": "ok", "action": action, "session_id": session_id}


# --- Results & Downloads ---
@app.get("/api/session/{session_id}/pcap")
async def download_pcap(session_id: str):
    """Download the PCAP file for a session."""
    pcap_files = sorted(PCAP_PATH.glob("session-*.pcap"), key=lambda f: f.stat().st_mtime, reverse=True)
    if not pcap_files:
        raise HTTPException(status_code=404, detail="No PCAP files found")
    return FileResponse(pcap_files[0], filename=f"sandbox-{session_id}.pcap")


@app.get("/api/session/{session_id}/report")
async def get_report(session_id: str):
    """Get the analysis report for a session."""
    session = active_sessions.get(session_id, {})

    # Collect Suricata alerts from Redis
    suricata_alerts = []
    if redis_client:
        alerts = await redis_client.lrange("sandbox:suricata:alerts", 0, 100)
        suricata_alerts = [json.loads(a) for a in alerts]

    report = {
        "session_id": session_id,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "sample": {
            "filename": session.get("filename"),
            "hashes": session.get("hashes", {}),
            "file_type": session.get("file_type"),
            "file_size": session.get("file_size"),
        },
        "yara_matches": session.get("yara_matches", []),
        "suricata_alerts": suricata_alerts,
        "status": session.get("status", "unknown"),
    }

    # Save report
    report_file = REPORT_PATH / f"report-{session_id}.json"
    async with aiofiles.open(report_file, "w") as f:
        await f.write(json.dumps(report, indent=2, default=str))

    return report


@app.post("/api/yara/scan")
async def yara_scan_file(file: UploadFile = File(...)):
    """Scan a file with YARA rules without starting an analysis session."""
    if not yara_rules:
        raise HTTPException(status_code=503, detail="YARA rules not loaded")

    tmp_path = f"/tmp/yara-scan-{uuid.uuid4().hex[:8]}"
    try:
        async with aiofiles.open(tmp_path, "wb") as f:
            await f.write(await file.read())
        matches = scan_with_yara(tmp_path)
        return {"filename": file.filename, "matches": matches}
    finally:
        os.unlink(tmp_path) if os.path.exists(tmp_path) else None


@app.post("/api/yara/reload")
async def reload_yara():
    """Reload YARA rules from disk."""
    global yara_rules
    yara_rules = load_yara_rules()
    return {"status": "ok", "loaded": yara_rules is not None}


# --- Suricata ---
@app.get("/api/suricata/alerts")
async def get_suricata_alerts(limit: int = 50):
    """Get recent Suricata IDS alerts."""
    if not redis_client:
        return {"alerts": []}

    alerts = await redis_client.lrange("sandbox:suricata:alerts", 0, limit - 1)
    return {"alerts": [json.loads(a) for a in alerts]}


# --- FakeNet ---
@app.get("/api/fakenet/requests")
async def get_fakenet_requests(limit: int = 50):
    """Get recent HTTP requests captured by FakeNet."""
    if not redis_client:
        return {"requests": []}

    reqs = await redis_client.lrange("sandbox:fakenet:requests", 0, limit - 1)
    return {"requests": [json.loads(r) for r in reqs]}


# =============================================================
# WebSocket - Real-time event streaming
# =============================================================

@app.websocket("/ws/events")
async def websocket_events(ws: WebSocket):
    """
    Stream all sandbox events in real-time via WebSocket.

    Clients receive JSON events from:
      - Guest agent (process, file, registry, API calls)
      - Suricata (IDS alerts, DNS, HTTP, TLS, flows)
      - FakeNet (HTTP requests from VM)
      - Session lifecycle events
    """
    await ws.accept()
    logger.info("WebSocket client connected")

    if not redis_client:
        await ws.send_json({"error": "Redis not available"})
        await ws.close()
        return

    pubsub = redis_client.pubsub()

    try:
        # Subscribe to all event channels
        await pubsub.subscribe(
            "sandbox:events:all",
            "sandbox:suricata:all",
            "sandbox:fakenet:http",
            "sandbox:sessions",
            "sandbox:vm:control",
        )

        # Send recent history first (catch-up)
        history = await redis_client.lrange("sandbox:events:history", 0, 99)
        for event in reversed(history):
            await ws.send_text(event)

        # Stream live events
        async for message in pubsub.listen():
            if message["type"] == "message":
                try:
                    await ws.send_text(message["data"])
                except WebSocketDisconnect:
                    break

    except WebSocketDisconnect:
        logger.info("WebSocket client disconnected")
    except Exception as e:
        logger.error(f"WebSocket error: {e}")
    finally:
        await pubsub.unsubscribe()
        await pubsub.close()


@app.websocket("/ws/suricata")
async def websocket_suricata(ws: WebSocket):
    """Stream Suricata events only."""
    await ws.accept()

    if not redis_client:
        await ws.send_json({"error": "Redis not available"})
        await ws.close()
        return

    pubsub = redis_client.pubsub()
    try:
        await pubsub.subscribe("sandbox:suricata:all")
        async for message in pubsub.listen():
            if message["type"] == "message":
                try:
                    await ws.send_text(message["data"])
                except WebSocketDisconnect:
                    break
    except WebSocketDisconnect:
        pass
    finally:
        await pubsub.unsubscribe()
        await pubsub.close()
