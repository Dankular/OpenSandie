#!/usr/bin/env python3
"""
FakeNet HTTP/HTTPS Server

Responds to ALL HTTP requests with a plausible response.
Logs every request to Redis for real-time display in the UI.
This makes malware believe it has internet connectivity.
"""

import json
import os
import ssl
import subprocess
import sys
import time
from datetime import datetime, timezone

from aiohttp import web

REDIS_URL = os.environ.get("REDIS_URL", "redis://redis:6379/0")
HTTP_PORT = 80
HTTPS_PORT = 443
CERT_FILE = "/opt/fakenet/cert.pem"
KEY_FILE = "/opt/fakenet/key.pem"
LOG_FILE = "/var/log/fakenet/http.jsonl"

try:
    import redis
    r = redis.Redis.from_url(REDIS_URL)
    r.ping()
except Exception:
    r = None


def generate_self_signed_cert():
    """Generate a self-signed cert for HTTPS interception."""
    if os.path.exists(CERT_FILE) and os.path.exists(KEY_FILE):
        return
    print("[*] Generating self-signed TLS certificate...")
    subprocess.run([
        "openssl", "req", "-x509", "-newkey", "rsa:2048",
        "-keyout", KEY_FILE, "-out", CERT_FILE,
        "-days", "365", "-nodes",
        "-subj", "/CN=fakenet.local"
    ], capture_output=True)


def log_request(request, response_code=200):
    """Log HTTP request to Redis and file."""
    event = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "type": "http_request",
        "method": request.method,
        "url": str(request.url),
        "host": request.host,
        "path": request.path,
        "headers": dict(request.headers),
        "remote": request.remote,
        "response_code": response_code,
    }

    # Try to capture POST body
    try:
        if request.can_read_body:
            body = request._read_bytes
            if body and len(body) < 10000:
                event["body_preview"] = body[:2000].decode("utf-8", errors="replace")
    except Exception:
        pass

    payload = json.dumps(event, default=str)

    if r:
        try:
            r.publish("sandbox:fakenet:http", payload)
            r.lpush("sandbox:fakenet:requests", payload)
            r.ltrim("sandbox:fakenet:requests", 0, 4999)
        except Exception:
            pass

    try:
        with open(LOG_FILE, "a") as f:
            f.write(payload + "\n")
    except Exception:
        pass


# --- Default response page ---
DEFAULT_HTML = """<!DOCTYPE html>
<html>
<head><title>Welcome</title></head>
<body>
<h1>It works!</h1>
<p>This page is served by the default web server.</p>
</body>
</html>"""

DEFAULT_XML = """<?xml version="1.0" encoding="UTF-8"?>
<root><status>ok</status></root>"""

DEFAULT_JSON = '{"status":"ok","data":{}}'


async def handle_all(request):
    """Handle any HTTP request with a plausible response."""
    log_request(request)

    accept = request.headers.get("Accept", "")
    path = request.path.lower()

    # Return appropriate content type based on request
    if "json" in accept or path.endswith(".json"):
        return web.Response(text=DEFAULT_JSON, content_type="application/json")
    elif "xml" in accept or path.endswith(".xml"):
        return web.Response(text=DEFAULT_XML, content_type="application/xml")
    elif path.endswith((".exe", ".dll", ".bin", ".zip", ".rar")):
        # Return small binary blob for download attempts
        return web.Response(body=b"\x00" * 64, content_type="application/octet-stream")
    elif path.endswith((".js",)):
        return web.Response(text="/* */", content_type="application/javascript")
    elif path.endswith((".css",)):
        return web.Response(text="/* */", content_type="text/css")
    elif path.endswith((".png", ".jpg", ".gif", ".ico")):
        # 1x1 transparent PNG
        pixel = (b'\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01'
                 b'\x00\x00\x00\x01\x08\x06\x00\x00\x00\x1f\x15\xc4'
                 b'\x89\x00\x00\x00\nIDATx\x9cc\x00\x01\x00\x00\x05'
                 b'\x00\x01\r\n\xb4\x00\x00\x00\x00IEND\xaeB`\x82')
        return web.Response(body=pixel, content_type="image/png")
    else:
        return web.Response(text=DEFAULT_HTML, content_type="text/html")


def create_app():
    app = web.Application()
    # Catch ALL routes
    app.router.add_route("*", "/{path_info:.*}", handle_all)
    return app


if __name__ == "__main__":
    generate_self_signed_cert()

    app = create_app()

    # Start HTTP
    print(f"[+] Fake HTTP server on port {HTTP_PORT}")
    runner_http = web.AppRunner(app)

    # For HTTPS, create SSL context
    ssl_ctx = None
    if os.path.exists(CERT_FILE) and os.path.exists(KEY_FILE):
        ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ssl_ctx.load_cert_chain(CERT_FILE, KEY_FILE)
        print(f"[+] Fake HTTPS server on port {HTTPS_PORT}")

    # Run both HTTP and HTTPS
    import asyncio

    async def start():
        runner = web.AppRunner(app)
        await runner.setup()

        site_http = web.TCPSite(runner, "0.0.0.0", HTTP_PORT)
        await site_http.start()

        if ssl_ctx:
            site_https = web.TCPSite(runner, "0.0.0.0", HTTPS_PORT, ssl_context=ssl_ctx)
            await site_https.start()

        print("[+] FakeNet HTTP servers running")
        # Run forever
        while True:
            await asyncio.sleep(3600)

    asyncio.run(start())
