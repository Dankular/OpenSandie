"""
PDF Report Generator

Generates detailed PDF analysis reports with:
- Sample information and hashes
- YARA scan results
- Suricata IDS alerts
- Process tree visualization
- MITRE ATT&CK mapping
- Network activity summary
"""

import io
import json
import logging
from datetime import datetime, timezone
from pathlib import Path

logger = logging.getLogger("report-pdf")

try:
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import inch, mm
    from reportlab.platypus import (
        Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle,
        PageBreak, HRFlowable,
    )
    REPORTLAB_AVAILABLE = True
except ImportError:
    REPORTLAB_AVAILABLE = False
    logger.warning("reportlab not available, PDF generation disabled")


def _severity_color(severity: str) -> colors.Color:
    mapping = {
        "critical": colors.red,
        "high": colors.orangered,
        "medium": colors.orange,
        "low": colors.green,
        "info": colors.blue,
    }
    return mapping.get(severity.lower(), colors.grey)


def generate_pdf_report(report_data: dict) -> bytes:
    """Generate a PDF report from analysis data.

    Args:
        report_data: Dict containing session info, YARA matches, alerts, etc.

    Returns:
        PDF file content as bytes.
    """
    if not REPORTLAB_AVAILABLE:
        raise RuntimeError("reportlab is not installed. Install with: pip install reportlab")

    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer, pagesize=A4,
        rightMargin=20 * mm, leftMargin=20 * mm,
        topMargin=20 * mm, bottomMargin=20 * mm,
    )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle("CustomTitle", parent=styles["Title"], fontSize=24, spaceAfter=12)
    h1_style = ParagraphStyle("H1", parent=styles["Heading1"], fontSize=16, spaceAfter=8, spaceBefore=16)
    h2_style = ParagraphStyle("H2", parent=styles["Heading2"], fontSize=13, spaceAfter=6, spaceBefore=12)
    body_style = styles["BodyText"]
    mono_style = ParagraphStyle("Mono", parent=body_style, fontName="Courier", fontSize=8)

    elements = []

    # --- Title ---
    elements.append(Paragraph("OpenSandbox Analysis Report", title_style))
    elements.append(Spacer(1, 6))
    elements.append(HRFlowable(width="100%", thickness=2, color=colors.HexColor("#58a6ff")))
    elements.append(Spacer(1, 12))

    # --- Report Metadata ---
    session_id = report_data.get("session_id", "N/A")
    generated = report_data.get("generated_at", datetime.now(timezone.utc).isoformat())
    elements.append(Paragraph(f"<b>Session ID:</b> {session_id}", body_style))
    elements.append(Paragraph(f"<b>Generated:</b> {generated}", body_style))
    elements.append(Paragraph(f"<b>Status:</b> {report_data.get('status', 'unknown')}", body_style))
    elements.append(Spacer(1, 12))

    # --- Sample Information ---
    elements.append(Paragraph("Sample Information", h1_style))
    sample = report_data.get("sample", {})
    hashes = sample.get("hashes", {})

    sample_data = [
        ["Property", "Value"],
        ["Filename", sample.get("filename", "N/A")],
        ["File Type", str(sample.get("file_type", "N/A"))[:80]],
        ["File Size", f"{sample.get('file_size', 0):,} bytes"],
        ["MD5", hashes.get("md5", "N/A")],
        ["SHA1", hashes.get("sha1", "N/A")],
        ["SHA256", hashes.get("sha256", "N/A")],
    ]

    t = Table(sample_data, colWidths=[100, 370])
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#161b22")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTSIZE", (0, 0), (-1, -1), 9),
        ("FONTNAME", (1, 1), (1, -1), "Courier"),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f6f8fa")]),
    ]))
    elements.append(t)
    elements.append(Spacer(1, 12))

    # --- YARA Matches ---
    yara_matches = report_data.get("yara_matches", [])
    elements.append(Paragraph(f"YARA Scan Results ({len(yara_matches)} matches)", h1_style))

    if yara_matches:
        yara_data = [["Rule", "Severity", "Description"]]
        for m in yara_matches:
            severity = m.get("meta", {}).get("severity", "medium")
            desc = m.get("meta", {}).get("description", "")[:60]
            yara_data.append([m.get("rule", ""), severity, desc])

        t = Table(yara_data, colWidths=[150, 80, 240])
        t.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#f85149")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTSIZE", (0, 0), (-1, -1), 9),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#fff5f5")]),
        ]))
        elements.append(t)
    else:
        elements.append(Paragraph("No YARA rules matched.", body_style))

    elements.append(Spacer(1, 12))

    # --- Suricata Alerts ---
    alerts = report_data.get("suricata_alerts", [])
    elements.append(Paragraph(f"Network IDS Alerts ({len(alerts)} alerts)", h1_style))

    if alerts:
        alert_data = [["Severity", "Signature", "Source", "Destination"]]
        for a in alerts[:50]:
            alert_info = a.get("alert", {})
            sig = str(alert_info.get("signature", "N/A"))[:50]
            sev = str(alert_info.get("severity", ""))
            src = f"{a.get('src_ip', '')}:{a.get('src_port', '')}"
            dst = f"{a.get('dest_ip', '')}:{a.get('dest_port', '')}"
            alert_data.append([sev, sig, src, dst])

        t = Table(alert_data, colWidths=[60, 200, 105, 105])
        t.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#d29922")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#fffef5")]),
        ]))
        elements.append(t)
    else:
        elements.append(Paragraph("No Suricata alerts triggered.", body_style))

    elements.append(Spacer(1, 12))

    # --- MITRE ATT&CK ---
    mitre = report_data.get("mitre_attack", {})
    techniques = mitre.get("techniques", [])
    if techniques:
        elements.append(PageBreak())
        elements.append(Paragraph(f"MITRE ATT&CK Mapping ({len(techniques)} techniques)", h1_style))

        mitre_data = [["Technique ID", "Name", "Tactic", "Confidence"]]
        for tech in techniques:
            mitre_data.append([
                tech.get("technique_id", ""),
                tech.get("technique_name", "")[:30],
                tech.get("tactic", ""),
                f"{tech.get('confidence', 0)}%",
            ])

        t = Table(mitre_data, colWidths=[90, 140, 130, 70])
        t.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#58a6ff")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTSIZE", (0, 0), (-1, -1), 9),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f0f6ff")]),
        ]))
        elements.append(t)
        elements.append(Spacer(1, 12))

        # Tactics coverage
        elements.append(Paragraph("Kill Chain Coverage", h2_style))
        coverage = mitre.get("tactics_coverage", [])
        if coverage:
            cov_data = [["Tactic", "Observed"]]
            for tc in coverage:
                observed = "YES" if tc["observed"] else "-"
                cov_data.append([tc["tactic"], observed])

            t = Table(cov_data, colWidths=[200, 80])
            t.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#30363d")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTSIZE", (0, 0), (-1, -1), 9),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
            ]))
            elements.append(t)

    # --- Process Tree ---
    process_tree = report_data.get("process_tree", [])
    if process_tree:
        elements.append(PageBreak())
        elements.append(Paragraph("Process Tree", h1_style))

        def render_tree(nodes, indent=0):
            for node in nodes:
                prefix = "&nbsp;" * (indent * 4) + ("|- " if indent > 0 else "")
                name = node.get("name", "") or node.get("image", "").split("\\")[-1]
                pid = node.get("pid", "")
                cmdline = (node.get("cmdline", "") or "")[:80]
                text = f"{prefix}<b>{name}</b> (PID: {pid})"
                if cmdline:
                    text += f"<br/>{' ' * (indent * 4 + 3)}<font size='7' color='grey'>{cmdline}</font>"
                elements.append(Paragraph(text, mono_style))
                render_tree(node.get("children", []), indent + 1)

        render_tree(process_tree)

    # --- Footer ---
    elements.append(Spacer(1, 24))
    elements.append(HRFlowable(width="100%", thickness=1, color=colors.grey))
    elements.append(Spacer(1, 6))
    elements.append(Paragraph(
        f"Generated by OpenSandbox | {generated}",
        ParagraphStyle("Footer", parent=body_style, fontSize=8, textColor=colors.grey),
    ))

    doc.build(elements)
    return buffer.getvalue()
