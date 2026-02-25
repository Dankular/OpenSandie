# 🔬 OpenSandbox

**ANY.RUN-style interactive malware analysis platform** — fully open source, containerised with Docker Compose.

## Architecture

```
┌─────────────────────────── Browser ────────────────────────────┐
│                                                                 │
│   ┌──────────┐  ┌──────────────┐  ┌──────────────────────┐    │
│   │  noVNC   │  │  Web UI      │  │  WebSocket Events    │    │
│   │  :6080   │  │  :8080       │  │  /ws/events          │    │
│   └────┬─────┘  └──────┬───────┘  └──────────┬───────────┘    │
└────────┼────────────────┼────────────────────┼─────────────────┘
         │                │                    │
    ┌────┼────────────────┼────────────────────┼──── Docker ─────┐
    │    │          ┌─────┴──────┐        ┌────┴─────┐           │
    │    │          │  nginx     │        │  FastAPI │           │
    │    │          │  (web)     │────────│  (api)   │           │
    │    │          └────────────┘        └────┬─────┘           │
    │    │                                     │                 │
    │    │    ┌────────────┐  ┌─────────────┐  │  ┌──────────┐  │
    │    └────│  QEMU/KVM  │  │  Suricata   │  ├──│  Redis   │  │
    │         │  + VNC     │  │  IDS        │  │  └──────────┘  │
    │         │  + tcpdump │  └─────────────┘  │                │
    │         └──────┬─────┘                   │  ┌──────────┐  │
    │                │                         └──│ Postgres │  │
    │         ┌──────┴─────┐                      └──────────┘  │
    │         │  FakeNet   │                                    │
    │         │  DNS/HTTP  │                                    │
    │         └────────────┘                                    │
    │                                                           │
    │    ══════════ sandbox network (isolated) ═══════════      │
    └───────────────────────────────────────────────────────────┘
```

## Services

| Service | Port | Purpose |
|---------|------|---------|
| **web** | 8080 | Frontend UI (nginx) |
| **api** | 8000 | REST API + WebSocket event streaming |
| **novnc** | 6080 | Browser-based VNC (VM desktop) |
| **qemu-vm** | 5900 (internal) | QEMU/KVM guest VM |
| **suricata** | — | Network IDS on sandbox traffic |
| **fakenet** | — | Fake DNS/HTTP/HTTPS for sandbox |
| **redis** | 6379 (internal) | Event broker + pub/sub |
| **postgres** | 5432 (internal) | Analysis results storage |

## Host Requirements

- **Linux host** with KVM support (bare-metal recommended)
- Docker Engine 24+ with Compose v2
- CPU: 4+ cores (2 allocated to VM)
- RAM: 8GB+ (4GB for VM + overhead)
- `/dev/kvm` must be accessible

Verify KVM:
```bash
# Check KVM support
kvm-ok
# or
egrep -c '(vmx|svm)' /proc/cpuinfo   # Should be > 0
ls -la /dev/kvm                         # Must exist
```

## Quick Start

### 1. Prepare your Windows QCOW2 image

Place your prepared Windows 10 qcow2 image in `./data/images/`:

```bash
cp /path/to/your/windows10.qcow2 ./data/images/windows10.qcow2
```

**Guest image requirements:**
- Windows 10 21H2+ recommended (64-bit)
- VirtIO drivers installed (disk, network, QXL display)
- Auto-update disabled
- UAC disabled or set to minimum
- Common software installed (Office, browser, PDF reader)
- Network configured for DHCP
- (Optional) CAPEv2 guest agent installed for behavioral monitoring
- (Optional) Guest agent writing JSON events to COM1 serial port

### 2. Configure

```bash
cp .env.example .env   # or edit .env directly
# Review and adjust:
#   VM_RAM, VM_CPUS, VNC_PASSWORD, POSTGRES_PASSWORD
```

### 3. Launch

```bash
docker compose up -d --build
```

### 4. Access

- **Web UI**: http://localhost:8080
- **VNC direct**: http://localhost:6080
- **API docs**: http://localhost:8000/docs (FastAPI auto-generated)

### 5. Analyse

1. Open the Web UI
2. Click **+ New Analysis** and upload a sample
3. The sample is YARA-scanned immediately on upload
4. Interact with the VM via the embedded VNC desktop
5. Monitor real-time events in the bottom panel
6. Review Suricata alerts and network traffic in the side panel
7. Download PCAP and reports when done

## API Endpoints

```
# --- Core ---
POST   /api/submit                        Upload sample for analysis
GET    /api/sessions                       List active sessions
GET    /api/session/{id}                   Get session details
POST   /api/session/{id}/vm/{action}       VM control (snapshot/restore/reset)
GET    /api/session/{id}/pcap              Download PCAP
GET    /api/session/{id}/report            Get analysis report (JSON or PDF via ?format=pdf)

# --- Behavioral Analysis ---
GET    /api/session/{id}/process-tree      Get process tree (hierarchical + flat)
POST   /api/session/{id}/memdump           Trigger VM memory dump
POST   /api/session/{id}/memdump/scan      YARA scan latest memory dump
GET    /api/session/{id}/drops             List collected file drops
GET    /api/session/{id}/drops/{filename}  Download a dropped file
GET    /api/session/{id}/registry          Get registry changes + persistence indicators
GET    /api/session/{id}/mitre             Get MITRE ATT&CK TTP mapping

# --- YARA ---
POST   /api/yara/scan                      Scan file with YARA (no session)
POST   /api/yara/reload                    Reload YARA rules from disk

# --- Network ---
GET    /api/suricata/alerts                Get Suricata IDS alerts
GET    /api/fakenet/requests               Get captured HTTP requests

# --- Authentication ---
POST   /api/auth/register                  Register new user
POST   /api/auth/login                     Login (returns JWT token)
GET    /api/auth/me                        Get current user info

# --- VM Pool ---
GET    /api/pool/status                    Get VM pool status
GET    /api/pool/images                    List available OS images
POST   /api/pool/prewarm                   Pre-warm VM pool

# --- Search ---
POST   /api/search                         Search samples and sessions

# --- Threat Intelligence ---
GET    /api/ti/hash/{sha256}               Lookup hash in threat feeds
GET    /api/ti/url?url=...                 Lookup URL in threat feeds
GET    /api/session/{id}/ti                Enrich session with threat intel

# --- Email Gateway ---
GET    /api/smtp/status                    SMTP gateway status
GET    /api/smtp/submissions               Recent email submissions

# --- WebSocket ---
WS     /ws/events                          Real-time event stream (all)
WS     /ws/suricata                        Suricata events only
```

## Adding YARA Rules

Drop `.yar` or `.yara` files into `./config/yara/rules/` and call:

```bash
curl -X POST http://localhost:8000/api/yara/reload
```

## Adding Suricata Rules

Add `.rules` files to `./config/suricata/` and restart:

```bash
docker compose restart suricata
```

## Guest Agent Integration

The QEMU VM exposes a serial port (COM1 / `tcp:127.0.0.1:4567`) for guest-to-host
communication. The event bridge reads JSON-line events from this port and publishes
them to Redis for real-time display.

**Expected event format** (one JSON object per line):
```json
{"type": "process_create", "pid": 1234, "image": "C:\\Windows\\System32\\cmd.exe", "cmdline": "cmd.exe /c whoami"}
{"type": "network_connect", "pid": 1234, "dest_ip": "10.55.0.2", "dest_port": 80, "proto": "tcp"}
{"type": "file_create", "pid": 1234, "path": "C:\\Users\\Admin\\Desktop\\payload.exe"}
{"type": "registry_set", "pid": 1234, "key": "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run", "value": "malware.exe"}
{"type": "api_call", "pid": 1234, "function": "VirtualAlloc", "args": ["0x0", "4096", "0x3000", "0x40"]}
```

For full behavioral analysis, install the [CAPEv2 guest agent](https://github.com/kevoreilly/CAPEv2)
in the Windows image. The agent communicates results which can be bridged to the event system.

## Project Structure

```
opensandbox/
├── docker-compose.yml          # Service orchestration
├── .env                        # Configuration
├── qemu/                       # QEMU/KVM container
│   ├── Dockerfile
│   ├── entrypoint.sh           # VM boot, bridge, pcap
│   ├── vm-control.sh           # Snapshot/restore via QMP
│   └── event-bridge.py         # Serial→Redis event bridge
├── api/                        # FastAPI orchestration server
│   ├── Dockerfile
│   ├── main.py                 # REST API + WebSocket
│   └── requirements.txt
├── suricata/                   # Suricata IDS
│   ├── Dockerfile
│   ├── entrypoint.sh
│   └── alert-forwarder.py      # Eve JSON→Redis
├── fakenet/                    # Fake internet services
│   ├── Dockerfile
│   ├── entrypoint.sh
│   ├── dnsmasq.conf            # Wildcard DNS
│   └── fakenet-server.py       # Fake HTTP/HTTPS
├── web/                        # Frontend UI
│   ├── Dockerfile
│   ├── nginx.conf              # Reverse proxy config
│   └── index.html              # SPA with VNC + event panels
├── config/
│   ├── yara/rules/             # YARA rule files
│   └── suricata/               # Custom Suricata rules
├── scripts/
│   └── init-db.sql             # PostgreSQL schema
└── data/                       # Runtime data (gitignored)
    ├── images/                 # Base QCOW2 images (your images go here)
    ├── snapshots/              # CoW overlays
    ├── pcaps/                  # Network captures
    ├── samples/                # Uploaded samples
    └── reports/                # Analysis reports
```

## Known Gaps & Roadmap

### Working Now
- [x] QEMU/KVM in Docker with VNC
- [x] Browser-based VM interaction via noVNC
- [x] YARA scanning on upload
- [x] Suricata IDS with real-time alert streaming
- [x] FakeNet (DNS/HTTP simulation)
- [x] PCAP capture and download
- [x] WebSocket event streaming to UI
- [x] CoW overlay (clean VM per session)
- [x] REST API for automation

### Phase 2 — Behavioral Analysis
- [x] CAPEv2 capemon integration (API hooking DLL) — serial event bridge with capemon event format support
- [x] Process tree visualisation — hierarchical process tree API + interactive UI tab
- [x] Memory dump extraction and YARA scanning — QMP-based memory dump + YARA scan endpoint
- [x] File drop collection from guest — file drop monitoring, YARA scanning, and download API
- [x] Registry change tracking — real-time registry event tracking with persistence detection
- [x] MITRE ATT&CK TTP mapping — 30+ techniques mapped across the full kill chain

### Phase 3 — Multi-Session & Scale
- [x] VM pool manager (pre-warmed snapshots) — pool management with CoW overlay pre-warming
- [x] Concurrent analysis sessions — multi-VM support with per-session isolation
- [x] User authentication — JWT-based auth with role-based access control (admin/analyst/viewer)
- [x] Sample database with search — full-text search across sessions, hashes, filenames, YARA rules
- [x] Multiple OS images (Win7/10/11, Linux) — OS image selector in UI + image management API
- [x] Anti-VM-detection patches (QEMU ACPI/CPUID masking) — SMBIOS spoofing, CPUID hiding, disk serial override

### Phase 4 — Advanced
- [x] TLS MITM proxy (mitmproxy integration) — transparent mitmproxy container (enable with `--profile mitm`)
- [x] Controlled internet access via VPN/Tor — Tor gateway container (enable with `--profile tor`)
- [x] Automated report generation (PDF) — full PDF reports with YARA, Suricata, MITRE ATT&CK, process trees
- [x] Threat intelligence feed integration — MalwareBazaar, ThreatFox, VirusTotal, URLhaus lookups
- [x] Email submission (SMTP gateway) — SMTP gateway for automated email-based sample submission

## Security Notes

- The sandbox network is **isolated** (`internal: true`) — the VM cannot reach the internet
- FakeNet provides simulated responses so malware "thinks" it has connectivity
- The QEMU container runs **privileged** (required for KVM and bridge networking)
- Do NOT expose the QEMU VNC port directly to the internet
- Change default passwords in `.env` before any non-local deployment
- PCAPs and samples may contain malware — handle with care

## License

MIT — Use at your own risk. This is a security research tool.
