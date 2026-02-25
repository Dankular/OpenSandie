"""
SMTP Gateway for Email Submission

Accepts malware samples submitted via email for automated analysis.
Runs a lightweight SMTP server that extracts attachments and submits them.
"""

import asyncio
import email
import email.policy
import hashlib
import json
import logging
import os
import time
from datetime import datetime, timezone
from email.message import EmailMessage
from pathlib import Path
from typing import Optional

logger = logging.getLogger("smtp-gateway")

SMTP_HOST = os.environ.get("SMTP_HOST", "0.0.0.0")
SMTP_PORT = int(os.environ.get("SMTP_PORT", "2525"))
SAMPLE_PATH = Path(os.environ.get("SAMPLE_PATH", "/opt/sandbox/samples"))
MAX_ATTACHMENT_SIZE = int(os.environ.get("MAX_ATTACHMENT_SIZE", str(100 * 1024 * 1024)))  # 100MB

# In-memory submission log
_submissions: list[dict] = []


class SMTPConfig:
    """SMTP Gateway configuration."""
    host: str = SMTP_HOST
    port: int = SMTP_PORT
    enabled: bool = os.environ.get("SMTP_ENABLED", "false").lower() == "true"
    allowed_senders: list[str] = []  # Empty = allow all
    auto_analyze: bool = True


smtp_config = SMTPConfig()


def extract_attachments(raw_email: bytes) -> list[dict]:
    """Extract attachments from a raw email message."""
    msg = email.message_from_bytes(raw_email, policy=email.policy.default)
    attachments = []

    for part in msg.walk():
        content_disposition = part.get("Content-Disposition", "")
        if "attachment" not in content_disposition and part.get_content_maintype() == "multipart":
            continue

        filename = part.get_filename()
        if not filename:
            continue

        payload = part.get_payload(decode=True)
        if not payload:
            continue

        if len(payload) > MAX_ATTACHMENT_SIZE:
            logger.warning(f"Attachment {filename} exceeds size limit ({len(payload)} bytes)")
            continue

        sha256 = hashlib.sha256(payload).hexdigest()

        attachments.append({
            "filename": filename,
            "content_type": part.get_content_type(),
            "size": len(payload),
            "sha256": sha256,
            "data": payload,
        })

    return attachments


def save_attachment(attachment: dict, session_id: str) -> str:
    """Save an email attachment to the samples directory."""
    session_dir = SAMPLE_PATH / session_id
    session_dir.mkdir(parents=True, exist_ok=True)

    safe_name = attachment["filename"].replace("/", "_").replace("\\", "_")
    filepath = session_dir / safe_name

    with open(filepath, "wb") as f:
        f.write(attachment["data"])

    return str(filepath)


def process_submission(raw_email: bytes, sender: str, recipients: list[str]) -> dict:
    """Process an email submission and extract samples.

    Returns submission info dict with extracted attachment details.
    """
    msg = email.message_from_bytes(raw_email, policy=email.policy.default)

    submission = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "sender": sender,
        "recipients": recipients,
        "subject": msg.get("Subject", ""),
        "message_id": msg.get("Message-ID", ""),
        "attachments": [],
        "status": "received",
    }

    attachments = extract_attachments(raw_email)
    for att in attachments:
        submission["attachments"].append({
            "filename": att["filename"],
            "content_type": att["content_type"],
            "size": att["size"],
            "sha256": att["sha256"],
        })

    _submissions.append(submission)
    logger.info(
        f"Email submission from {sender}: {len(attachments)} attachments, "
        f"subject='{submission['subject'][:50]}'"
    )

    return submission


def get_submissions(limit: int = 50) -> list[dict]:
    """Get recent email submissions."""
    return _submissions[-limit:]


def get_smtp_status() -> dict:
    """Get SMTP gateway status."""
    return {
        "enabled": smtp_config.enabled,
        "host": smtp_config.host,
        "port": smtp_config.port,
        "total_submissions": len(_submissions),
        "auto_analyze": smtp_config.auto_analyze,
    }
