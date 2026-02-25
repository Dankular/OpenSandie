"""
MITRE ATT&CK TTP Mapping Engine

Maps observed behavioral events to MITRE ATT&CK techniques.
Provides automatic tagging of sessions with relevant TTPs.
"""

# MITRE ATT&CK technique mapping based on observed behaviors
# Format: technique_id -> {name, tactic, description, detection_rules}
TECHNIQUE_DB: dict[str, dict] = {
    # Execution
    "T1059.001": {
        "name": "PowerShell",
        "tactic": "Execution",
        "description": "Adversaries may abuse PowerShell for execution.",
        "indicators": {
            "process_names": ["powershell.exe", "pwsh.exe"],
            "cmdline_patterns": [
                "-EncodedCommand", "-enc ", "IEX", "Invoke-Expression",
                "DownloadString", "FromBase64String", "-ExecutionPolicy Bypass",
                "-WindowStyle Hidden", "Net.WebClient",
            ],
        },
    },
    "T1059.003": {
        "name": "Windows Command Shell",
        "tactic": "Execution",
        "description": "Adversaries may abuse cmd.exe for execution.",
        "indicators": {
            "process_names": ["cmd.exe"],
            "cmdline_patterns": ["/c ", "/k "],
        },
    },
    "T1059.005": {
        "name": "Visual Basic",
        "tactic": "Execution",
        "description": "Adversaries may abuse VB for execution.",
        "indicators": {
            "process_names": ["wscript.exe", "cscript.exe", "mshta.exe"],
            "cmdline_patterns": [".vbs", ".vbe", ".wsf"],
        },
    },
    "T1059.007": {
        "name": "JavaScript",
        "tactic": "Execution",
        "description": "Adversaries may abuse JavaScript for execution.",
        "indicators": {
            "process_names": ["wscript.exe", "cscript.exe", "node.exe"],
            "cmdline_patterns": [".js", ".jse"],
        },
    },
    "T1204.002": {
        "name": "Malicious File",
        "tactic": "Execution",
        "description": "User execution of a malicious file.",
        "indicators": {
            "file_extensions": [".exe", ".dll", ".scr", ".pif", ".bat", ".cmd"],
        },
    },

    # Persistence
    "T1547.001": {
        "name": "Registry Run Keys / Startup Folder",
        "tactic": "Persistence",
        "description": "Adversaries may use Run keys for persistence.",
        "indicators": {
            "registry_keys": [
                "CurrentVersion\\Run",
                "CurrentVersion\\RunOnce",
                "CurrentVersion\\RunServices",
                "CurrentVersion\\Explorer\\Shell Folders",
                "CurrentVersion\\Explorer\\User Shell Folders",
            ],
        },
    },
    "T1053.005": {
        "name": "Scheduled Task",
        "tactic": "Persistence",
        "description": "Adversaries may abuse scheduled tasks.",
        "indicators": {
            "process_names": ["schtasks.exe", "at.exe"],
            "cmdline_patterns": ["/create", "/sc "],
        },
    },
    "T1543.003": {
        "name": "Windows Service",
        "tactic": "Persistence",
        "description": "Adversaries may create or modify Windows services.",
        "indicators": {
            "process_names": ["sc.exe"],
            "cmdline_patterns": ["create", "config"],
            "registry_keys": ["Services\\"],
        },
    },

    # Privilege Escalation
    "T1055": {
        "name": "Process Injection",
        "tactic": "Privilege Escalation",
        "description": "Adversaries may inject code into processes.",
        "indicators": {
            "api_calls": [
                "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread",
                "NtCreateThreadEx", "QueueUserAPC", "SetWindowsHookEx",
                "NtUnmapViewOfSection",
            ],
        },
    },
    "T1548.002": {
        "name": "Bypass User Account Control",
        "tactic": "Privilege Escalation",
        "description": "Adversaries may bypass UAC mechanisms.",
        "indicators": {
            "registry_keys": [
                "Environment\\COR_",
                "mscfile\\shell\\open\\command",
                "fodhelper",
            ],
            "process_names": ["fodhelper.exe", "eventvwr.exe", "sdclt.exe"],
        },
    },

    # Defense Evasion
    "T1562.001": {
        "name": "Disable or Modify Tools",
        "tactic": "Defense Evasion",
        "description": "Adversaries may disable security tools.",
        "indicators": {
            "process_names": ["taskkill.exe", "net.exe", "sc.exe"],
            "cmdline_patterns": [
                "Windows Defender", "MsMpEng", "taskkill /f",
                "Stop-Service", "Set-MpPreference", "DisableRealtimeMonitoring",
            ],
        },
    },
    "T1070.004": {
        "name": "File Deletion",
        "tactic": "Defense Evasion",
        "description": "Adversaries may delete files to cover tracks.",
        "indicators": {
            "event_types": ["file_delete"],
            "cmdline_patterns": ["del /f", "Remove-Item", "erase"],
        },
    },
    "T1027": {
        "name": "Obfuscated Files or Information",
        "tactic": "Defense Evasion",
        "description": "Adversaries may obfuscate payloads.",
        "indicators": {
            "cmdline_patterns": [
                "FromBase64String", "-enc ", "certutil -decode",
                "certutil -urlcache",
            ],
        },
    },

    # Credential Access
    "T1003.001": {
        "name": "LSASS Memory",
        "tactic": "Credential Access",
        "description": "Adversaries may dump LSASS process memory.",
        "indicators": {
            "process_names": ["procdump.exe", "mimikatz.exe"],
            "cmdline_patterns": ["lsass", "sekurlsa", "procdump"],
            "api_calls": ["MiniDumpWriteDump"],
        },
    },

    # Discovery
    "T1082": {
        "name": "System Information Discovery",
        "tactic": "Discovery",
        "description": "Adversaries may gather system information.",
        "indicators": {
            "process_names": ["systeminfo.exe", "hostname.exe"],
            "cmdline_patterns": ["systeminfo", "hostname", "ver"],
        },
    },
    "T1083": {
        "name": "File and Directory Discovery",
        "tactic": "Discovery",
        "description": "Adversaries may enumerate files and directories.",
        "indicators": {
            "process_names": ["dir.exe", "tree.exe"],
            "cmdline_patterns": ["dir ", "ls ", "Get-ChildItem", "tree /f"],
        },
    },
    "T1057": {
        "name": "Process Discovery",
        "tactic": "Discovery",
        "description": "Adversaries may enumerate running processes.",
        "indicators": {
            "process_names": ["tasklist.exe"],
            "cmdline_patterns": ["tasklist", "Get-Process", "ps "],
        },
    },
    "T1016": {
        "name": "System Network Configuration Discovery",
        "tactic": "Discovery",
        "description": "Adversaries may discover network config.",
        "indicators": {
            "process_names": ["ipconfig.exe", "ifconfig", "netstat.exe", "arp.exe"],
            "cmdline_patterns": ["ipconfig", "ifconfig", "netstat", "arp -a", "route print"],
        },
    },
    "T1018": {
        "name": "Remote System Discovery",
        "tactic": "Discovery",
        "description": "Adversaries may discover remote systems.",
        "indicators": {
            "process_names": ["net.exe", "ping.exe", "nslookup.exe"],
            "cmdline_patterns": ["net view", "net group", "ping ", "nslookup"],
        },
    },

    # Lateral Movement
    "T1021.001": {
        "name": "Remote Desktop Protocol",
        "tactic": "Lateral Movement",
        "description": "Adversaries may use RDP for lateral movement.",
        "indicators": {
            "process_names": ["mstsc.exe"],
            "network_ports": [3389],
        },
    },

    # Collection
    "T1560.001": {
        "name": "Archive via Utility",
        "tactic": "Collection",
        "description": "Adversaries may compress data before exfiltration.",
        "indicators": {
            "process_names": ["7z.exe", "rar.exe", "zip.exe", "tar.exe"],
            "cmdline_patterns": ["7z a", "rar a", "Compress-Archive"],
        },
    },
    "T1113": {
        "name": "Screen Capture",
        "tactic": "Collection",
        "description": "Adversaries may capture screenshots.",
        "indicators": {
            "api_calls": ["BitBlt", "GetDC", "CreateCompatibleBitmap"],
        },
    },

    # Command and Control
    "T1071.001": {
        "name": "Web Protocols",
        "tactic": "Command and Control",
        "description": "Adversaries may use HTTP/HTTPS for C2.",
        "indicators": {
            "event_types": ["http_request", "network_connect"],
            "network_ports": [80, 443, 8080, 8443],
        },
    },
    "T1105": {
        "name": "Ingress Tool Transfer",
        "tactic": "Command and Control",
        "description": "Adversaries may transfer tools from external systems.",
        "indicators": {
            "process_names": ["certutil.exe", "bitsadmin.exe", "curl.exe", "wget.exe"],
            "cmdline_patterns": [
                "certutil -urlcache", "bitsadmin /transfer",
                "Invoke-WebRequest", "wget ", "curl ",
            ],
        },
    },
    "T1572": {
        "name": "Protocol Tunneling",
        "tactic": "Command and Control",
        "description": "Adversaries may tunnel traffic through protocols.",
        "indicators": {
            "process_names": ["plink.exe", "ssh.exe", "chisel.exe"],
            "network_ports": [22, 1080, 8888],
        },
    },

    # Exfiltration
    "T1041": {
        "name": "Exfiltration Over C2 Channel",
        "tactic": "Exfiltration",
        "description": "Adversaries may exfiltrate data over C2.",
        "indicators": {
            "event_types": ["http_request"],
            "cmdline_patterns": ["POST", "upload"],
        },
    },

    # Impact
    "T1486": {
        "name": "Data Encrypted for Impact",
        "tactic": "Impact",
        "description": "Adversaries may encrypt data for ransomware.",
        "indicators": {
            "api_calls": ["CryptEncrypt", "CryptGenKey", "CryptAcquireContext"],
            "file_extensions": [".encrypted", ".locked", ".crypto", ".crypt"],
            "cmdline_patterns": ["vssadmin delete shadows", "wmic shadowcopy delete"],
        },
    },
    "T1489": {
        "name": "Service Stop",
        "tactic": "Impact",
        "description": "Adversaries may stop services to hinder recovery.",
        "indicators": {
            "process_names": ["net.exe", "sc.exe", "taskkill.exe"],
            "cmdline_patterns": ["net stop", "sc stop", "taskkill /f /im"],
        },
    },
}


def match_event(event: dict) -> list[dict]:
    """Match a single event against MITRE ATT&CK techniques.

    Returns a list of matched techniques with confidence scores.
    """
    matches = []
    event_type = event.get("type", "")
    image = (event.get("image", "") or event.get("process_name", "")).lower()
    cmdline = (event.get("cmdline", "") or "").lower()
    api_func = (event.get("function", "") or "").lower()
    dest_port = event.get("dest_port", 0)
    reg_key = (event.get("key", "") or "").lower()
    file_path = (event.get("path", "") or event.get("filename", "")).lower()

    for tid, tech in TECHNIQUE_DB.items():
        indicators = tech.get("indicators", {})
        score = 0

        # Check process names
        for pname in indicators.get("process_names", []):
            if pname.lower() in image:
                score += 40

        # Check command line patterns
        for pattern in indicators.get("cmdline_patterns", []):
            if pattern.lower() in cmdline:
                score += 30

        # Check API calls
        for api in indicators.get("api_calls", []):
            if api.lower() == api_func or api.lower() in cmdline:
                score += 50

        # Check registry keys
        for rk in indicators.get("registry_keys", []):
            if rk.lower() in reg_key:
                score += 40

        # Check network ports
        if dest_port and dest_port in indicators.get("network_ports", []):
            score += 20

        # Check event types
        if event_type in indicators.get("event_types", []):
            score += 15

        # Check file extensions
        for ext in indicators.get("file_extensions", []):
            if file_path.endswith(ext.lower()):
                score += 35

        if score >= 30:
            matches.append({
                "technique_id": tid,
                "technique_name": tech["name"],
                "tactic": tech["tactic"],
                "description": tech["description"],
                "confidence": min(score, 100),
            })

    return matches


def analyze_session_events(events: list[dict]) -> dict:
    """Analyze all events from a session and return MITRE ATT&CK mapping.

    Returns a summary with:
    - techniques: all matched techniques with counts
    - tactics: tactics observed (kill chain coverage)
    - timeline: chronological technique observations
    """
    technique_counts: dict[str, dict] = {}
    tactics_seen: set[str] = set()
    timeline: list[dict] = []

    for event in events:
        matches = match_event(event)
        for m in matches:
            tid = m["technique_id"]
            if tid not in technique_counts:
                technique_counts[tid] = {**m, "count": 0, "first_seen": event.get("timestamp", "")}
            technique_counts[tid]["count"] += 1
            tactics_seen.add(m["tactic"])
            timeline.append({
                "timestamp": event.get("timestamp", ""),
                "technique_id": tid,
                "technique_name": m["technique_name"],
                "tactic": m["tactic"],
                "confidence": m["confidence"],
                "event_type": event.get("type", ""),
            })

    # Sort techniques by confidence
    techniques = sorted(technique_counts.values(), key=lambda x: x["confidence"], reverse=True)

    # Define ATT&CK kill chain order
    kill_chain = [
        "Reconnaissance", "Resource Development", "Initial Access",
        "Execution", "Persistence", "Privilege Escalation",
        "Defense Evasion", "Credential Access", "Discovery",
        "Lateral Movement", "Collection", "Command and Control",
        "Exfiltration", "Impact",
    ]
    tactics_coverage = [
        {"tactic": t, "observed": t in tactics_seen}
        for t in kill_chain
    ]

    return {
        "techniques": techniques,
        "tactics_coverage": tactics_coverage,
        "tactics_observed": sorted(tactics_seen),
        "technique_count": len(techniques),
        "timeline": timeline[:500],  # Limit timeline entries
    }
