"""
OpenSandbox API Server

Provides:
  - File/URL submission for analysis
  - Session management (start, stop, reset VM)
  - YARA scanning of uploaded samples
  - Real-time event streaming via WebSocket
  - Analysis report generation (JSON + PDF)
  - Suricata alert retrieval
  - PCAP download
  - Process tree visualization
  - Memory dump extraction and YARA scanning
  - File drop collection from guest
  - Registry change tracking
  - MITRE ATT&CK TTP mapping
  - User authentication (JWT)
  - VM pool management
  - Sample search
  - Threat intelligence enrichment
  - Email submission gateway status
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
from fastapi import FastAPI, File, HTTPException, Query, UploadFile, WebSocket, WebSocketDisconnect, Depends
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, Response
from pydantic import BaseModel

# Local modules
from auth import (
    AUTH_ENABLED, UserCreate, UserLogin, TokenResponse,
    register_user, login_user, get_current_user, require_role,
    init_default_user,
)
from process_tree import get_or_create_tree, process_event as pt_process_event
from mitre import match_event as mitre_match_event, analyze_session_events
from vm_pool import vm_pool
from report_pdf import generate_pdf_report, REPORTLAB_AVAILABLE
from threat_intel import enrich_hash, lookup_url_urlhaus
from smtp_gateway import get_submissions, get_smtp_status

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
DROPS_PATH = Path(os.environ.get("DROPS_PATH", "/opt/sandbox/drops"))
MEMDUMP_PATH = Path(os.environ.get("MEMDUMP_PATH", "/opt/sandbox/memdumps"))
MAX_ANALYSIS_TIME = int(os.environ.get("MAX_ANALYSIS_TIME", "300"))

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("sandbox-api")

# --- Global State ---
redis_client: Optional[aioredis.Redis] = None
yara_rules = None
active_sessions: dict = {}
# Per-session registry changes and file drops
session_registry: dict[str, list[dict]] = {}
session_file_drops: dict[str, list[dict]] = {}


# --- Models ---
class AnalysisRequest(BaseModel):
    """Request to start a new analysis session."""
    filename: Optional[str] = None
    url: Optional[str] = None
    timeout: int = MAX_ANALYSIS_TIME
    tags: list[str] = []
    os_image: str = "windows10.qcow2"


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


class SearchQuery(BaseModel):
    query: str
    field: str = "any"  # any, filename, hash, tag, yara_rule
    limit: int = 50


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
    for path in [SAMPLE_PATH, PCAP_PATH, REPORT_PATH, DROPS_PATH, MEMDUMP_PATH]:
        path.mkdir(parents=True, exist_ok=True)

    # Initialize auth
    init_default_user()

    yield

    # Shutdown
    if redis_client:
        await redis_client.close()
    logger.info("OpenSandbox API stopped.")


app = FastAPI(
    title="OpenSandbox API",
    description="Interactive malware analysis sandbox",
    version="0.2.0",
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
        "version": "0.2.0",
        "redis": redis_client is not None,
        "yara_loaded": yara_rules is not None,
        "active_sessions": len(active_sessions),
        "auth_enabled": AUTH_ENABLED,
        "pdf_reports": REPORTLAB_AVAILABLE,
        "vm_pool": vm_pool.get_pool_status(),
    }


# =============================================================
# Authentication Endpoints
# =============================================================

@app.post("/api/auth/register")
async def api_register(user: UserCreate):
    """Register a new user account."""
    return register_user(user)


@app.post("/api/auth/login", response_model=TokenResponse)
async def api_login(creds: UserLogin):
    """Login and get an access token."""
    return login_user(creds)


@app.get("/api/auth/me")
async def api_me(user=Depends(get_current_user)):
    """Get current user info."""
    if user is None:
        return {"message": "Authentication disabled", "auth_enabled": False}
    return user


# =============================================================
# Sample Submission
# =============================================================

@app.post("/api/submit", response_model=SessionInfo)
async def submit_sample(file: UploadFile = File(...), user=Depends(get_current_user)):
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
        "submitted_by": user["username"] if user else "anonymous",
    }
    active_sessions[session_id] = session

    # Initialize per-session tracking
    session_registry[session_id] = []
    session_file_drops[session_id] = []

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


# =============================================================
# VM Control
# =============================================================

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


# =============================================================
# Process Tree
# =============================================================

@app.get("/api/session/{session_id}/process-tree")
async def get_process_tree(session_id: str):
    """Get the process tree for a session."""
    tree = get_or_create_tree(session_id)
    return {
        "session_id": session_id,
        "tree": tree.get_tree(),
        "flat": tree.get_flat(),
        "total_processes": len(tree.processes),
    }


# =============================================================
# Memory Dump & YARA Scan
# =============================================================

@app.post("/api/session/{session_id}/memdump")
async def trigger_memory_dump(session_id: str):
    """Trigger a VM memory dump via QMP and optionally scan with YARA."""
    dump_file = MEMDUMP_PATH / f"memdump-{session_id}-{int(time.time())}.raw"
    MEMDUMP_PATH.mkdir(parents=True, exist_ok=True)

    # Send QMP command to dump memory
    if redis_client:
        await redis_client.publish(
            "sandbox:vm:control",
            json.dumps({
                "session_id": session_id,
                "action": "memdump",
                "dump_path": str(dump_file),
            }),
        )

    return {
        "status": "initiated",
        "session_id": session_id,
        "dump_path": str(dump_file),
        "message": "Memory dump initiated. Use /api/session/{id}/memdump/scan to scan when complete.",
    }


@app.post("/api/session/{session_id}/memdump/scan")
async def scan_memory_dump(session_id: str):
    """Scan the latest memory dump with YARA rules."""
    if not yara_rules:
        raise HTTPException(status_code=503, detail="YARA rules not loaded")

    # Find the latest memory dump for this session
    dumps = sorted(
        MEMDUMP_PATH.glob(f"memdump-{session_id}-*.raw"),
        key=lambda f: f.stat().st_mtime,
        reverse=True,
    )
    if not dumps:
        raise HTTPException(status_code=404, detail="No memory dumps found for this session")

    dump_file = dumps[0]
    matches = scan_with_yara(str(dump_file))

    return {
        "session_id": session_id,
        "dump_file": dump_file.name,
        "dump_size": dump_file.stat().st_size,
        "yara_matches": matches,
        "scanned_at": datetime.now(timezone.utc).isoformat(),
    }


# =============================================================
# File Drop Collection
# =============================================================

@app.get("/api/session/{session_id}/drops")
async def get_file_drops(session_id: str):
    """Get files dropped by malware during analysis."""
    drops = session_file_drops.get(session_id, [])

    # Also check the drops directory
    drops_dir = DROPS_PATH / session_id
    if drops_dir.exists():
        for f in drops_dir.iterdir():
            if f.is_file():
                existing = [d for d in drops if d.get("filename") == f.name]
                if not existing:
                    hashes = compute_hashes(str(f))
                    yara_matches = scan_with_yara(str(f))
                    drops.append({
                        "filename": f.name,
                        "path": str(f),
                        "size": f.stat().st_size,
                        "hashes": hashes,
                        "yara_matches": yara_matches,
                        "collected_at": datetime.fromtimestamp(
                            f.stat().st_mtime, tz=timezone.utc
                        ).isoformat(),
                    })

    return {"session_id": session_id, "drops": drops, "count": len(drops)}


@app.get("/api/session/{session_id}/drops/{filename}")
async def download_file_drop(session_id: str, filename: str):
    """Download a specific dropped file."""
    safe_name = filename.replace("/", "_").replace("\\", "_")
    filepath = DROPS_PATH / session_id / safe_name
    if not filepath.exists():
        raise HTTPException(status_code=404, detail="File not found")
    return FileResponse(filepath, filename=safe_name)


# =============================================================
# Registry Change Tracking
# =============================================================

@app.get("/api/session/{session_id}/registry")
async def get_registry_changes(session_id: str):
    """Get registry changes observed during analysis."""
    changes = session_registry.get(session_id, [])
    return {
        "session_id": session_id,
        "changes": changes,
        "count": len(changes),
        "persistence_indicators": [
            c for c in changes
            if any(k in (c.get("key", "") or "").lower() for k in [
                "currentversion\\run", "services\\", "startup",
                "winlogon", "userinit", "shell",
            ])
        ],
    }


# =============================================================
# MITRE ATT&CK Mapping
# =============================================================

@app.get("/api/session/{session_id}/mitre")
async def get_mitre_mapping(session_id: str):
    """Get MITRE ATT&CK TTP mapping for a session."""
    session = active_sessions.get(session_id)
    events = session.get("events", []) if session else []

    # Also check the process tree for events
    tree = get_or_create_tree(session_id)
    for proc in tree.processes.values():
        events.extend(proc.events)

    mapping = analyze_session_events(events)
    return {"session_id": session_id, **mapping}


# =============================================================
# Results & Downloads
# =============================================================

@app.get("/api/session/{session_id}/pcap")
async def download_pcap(session_id: str):
    """Download the PCAP file for a session."""
    pcap_files = sorted(PCAP_PATH.glob("session-*.pcap"), key=lambda f: f.stat().st_mtime, reverse=True)
    if not pcap_files:
        raise HTTPException(status_code=404, detail="No PCAP files found")
    return FileResponse(pcap_files[0], filename=f"sandbox-{session_id}.pcap")


@app.get("/api/session/{session_id}/report")
async def get_report(session_id: str, format: str = Query("json", pattern="^(json|pdf)$")):
    """Get the analysis report for a session (JSON or PDF)."""
    session = active_sessions.get(session_id, {})

    # Collect Suricata alerts from Redis
    suricata_alerts = []
    if redis_client:
        alerts = await redis_client.lrange("sandbox:suricata:alerts", 0, 100)
        suricata_alerts = [json.loads(a) for a in alerts]

    # Build MITRE mapping
    events = session.get("events", [])
    tree = get_or_create_tree(session_id)
    for proc in tree.processes.values():
        events.extend(proc.events)
    mitre_mapping = analyze_session_events(events)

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
        "process_tree": tree.get_tree(),
        "registry_changes": session_registry.get(session_id, []),
        "file_drops": session_file_drops.get(session_id, []),
        "mitre_attack": mitre_mapping,
        "status": session.get("status", "unknown"),
    }

    if format == "pdf":
        if not REPORTLAB_AVAILABLE:
            raise HTTPException(status_code=503, detail="PDF generation not available (reportlab not installed)")
        pdf_bytes = generate_pdf_report(report)
        return Response(
            content=pdf_bytes,
            media_type="application/pdf",
            headers={"Content-Disposition": f"attachment; filename=report-{session_id}.pdf"},
        )

    # Save JSON report
    report_file = REPORT_PATH / f"report-{session_id}.json"
    async with aiofiles.open(report_file, "w") as f:
        await f.write(json.dumps(report, indent=2, default=str))

    return report


# =============================================================
# YARA
# =============================================================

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


# =============================================================
# Suricata
# =============================================================

@app.get("/api/suricata/alerts")
async def get_suricata_alerts(limit: int = 50):
    """Get recent Suricata IDS alerts."""
    if not redis_client:
        return {"alerts": []}

    alerts = await redis_client.lrange("sandbox:suricata:alerts", 0, limit - 1)
    return {"alerts": [json.loads(a) for a in alerts]}


# =============================================================
# FakeNet
# =============================================================

@app.get("/api/fakenet/requests")
async def get_fakenet_requests(limit: int = 50):
    """Get recent HTTP requests captured by FakeNet."""
    if not redis_client:
        return {"requests": []}

    reqs = await redis_client.lrange("sandbox:fakenet:requests", 0, limit - 1)
    return {"requests": [json.loads(r) for r in reqs]}


# =============================================================
# VM Pool Management
# =============================================================

@app.get("/api/pool/status")
async def get_pool_status(user=Depends(require_role("analyst"))):
    """Get VM pool status."""
    return vm_pool.get_pool_status()


@app.get("/api/pool/images")
async def list_vm_images():
    """List available OS images for analysis."""
    return {"images": vm_pool.list_images()}


@app.post("/api/pool/prewarm")
async def prewarm_pool(
    count: int = Query(1, ge=1, le=4),
    os_image: str = Query("windows10.qcow2"),
    user=Depends(require_role("admin")),
):
    """Pre-warm VM pool with ready instances."""
    await vm_pool.prewarm(count, os_image)
    return vm_pool.get_pool_status()


# =============================================================
# Sample Search
# =============================================================

@app.post("/api/search")
async def search_samples(query: SearchQuery):
    """Search samples and sessions."""
    results = []
    q = query.query.lower()

    for sid, session in active_sessions.items():
        match = False

        if query.field in ("any", "filename"):
            if q in (session.get("filename", "") or "").lower():
                match = True

        if query.field in ("any", "hash"):
            hashes = session.get("hashes", {})
            if q in (hashes.get("sha256", "") or "").lower():
                match = True
            if q in (hashes.get("md5", "") or "").lower():
                match = True
            if q in (hashes.get("sha1", "") or "").lower():
                match = True

        if query.field in ("any", "yara_rule"):
            for ym in session.get("yara_matches", []):
                if q in (ym.get("rule", "") or "").lower():
                    match = True

        if query.field in ("any", "tag"):
            for tag in session.get("tags", []):
                if q in tag.lower():
                    match = True

        if match:
            results.append({
                "session_id": sid,
                "filename": session.get("filename"),
                "status": session.get("status"),
                "hashes": session.get("hashes", {}),
                "started_at": session.get("started_at"),
                "yara_match_count": len(session.get("yara_matches", [])),
            })

    return {"query": query.query, "field": query.field, "results": results[:query.limit]}


# =============================================================
# Threat Intelligence
# =============================================================

@app.get("/api/ti/hash/{sha256}")
async def ti_lookup_hash(sha256: str):
    """Look up a file hash across threat intelligence feeds."""
    if len(sha256) != 64:
        raise HTTPException(status_code=400, detail="Invalid SHA256 hash")
    return await enrich_hash(sha256)


@app.get("/api/ti/url")
async def ti_lookup_url(url: str = Query(...)):
    """Look up a URL in threat intelligence feeds."""
    result = await lookup_url_urlhaus(url)
    if result:
        return result
    return {"source": "URLhaus", "found": False}


@app.get("/api/session/{session_id}/ti")
async def ti_enrich_session(session_id: str):
    """Enrich a session's sample with threat intelligence."""
    session = active_sessions.get(session_id)
    if not session:
        raise HTTPException(status_code=404, detail="Session not found")

    sha256 = session.get("hashes", {}).get("sha256")
    if not sha256:
        raise HTTPException(status_code=400, detail="No SHA256 hash available")

    return await enrich_hash(sha256)


# =============================================================
# Email Submission Gateway
# =============================================================

@app.get("/api/smtp/status")
async def smtp_status():
    """Get SMTP gateway status."""
    return get_smtp_status()


@app.get("/api/smtp/submissions")
async def smtp_submissions(limit: int = 50):
    """Get recent email submissions."""
    return {"submissions": get_submissions(limit)}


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
                    # Process event through our analyzers
                    try:
                        event_data = json.loads(message["data"])
                        _process_event_internally(event_data)
                    except (json.JSONDecodeError, Exception):
                        pass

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


def _process_event_internally(event: dict):
    """Route events to internal analyzers (process tree, registry, file drops, MITRE)."""
    event_type = event.get("type", "")
    session_id = event.get("session_id", "")

    if not session_id:
        # Try to find session from active sessions
        for sid in active_sessions:
            session_id = sid
            break

    if not session_id:
        return

    # Store in session events
    if session_id in active_sessions:
        active_sessions[session_id].setdefault("events", []).append(event)

    # Process tree
    if event_type in ("process_create", "process_terminate"):
        pt_process_event(session_id, event)

    # Registry tracking
    if event_type in ("registry_set", "registry_delete"):
        if session_id not in session_registry:
            session_registry[session_id] = []
        session_registry[session_id].append({
            "type": event_type,
            "key": event.get("key", ""),
            "value": event.get("value", ""),
            "pid": event.get("pid"),
            "timestamp": event.get("timestamp", datetime.now(timezone.utc).isoformat()),
        })

    # File drop collection
    if event_type == "file_create":
        if session_id not in session_file_drops:
            session_file_drops[session_id] = []
        session_file_drops[session_id].append({
            "filename": event.get("path", "").split("\\")[-1] if event.get("path") else "",
            "full_path": event.get("path", ""),
            "pid": event.get("pid"),
            "size": event.get("size", 0),
            "timestamp": event.get("timestamp", datetime.now(timezone.utc).isoformat()),
        })
