cat > reports/report_generator.py <<'EOF'
"""ReportLab white-theme PDF assessment report generator with SHA-256 (M16)."""

from __future__ import annotations

import hashlib
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import HRFlowable, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from modules.vulnerability_manager import VALID_SEVERITIES, mask_secrets

_ACCENT = colors.HexColor("#0B6B3A")
_INK = colors.HexColor("#111827")
_MUTED = colors.HexColor("#4B5563")
_BORDER = colors.HexColor("#D1D5DB")
_SURFACE = colors.HexColor("#F3F4F6")
_SEV_COLORS = {
    "Critical": colors.HexColor("#B91C1C"),
    "High": colors.HexColor("#C2410C"),
    "Medium": colors.HexColor("#A16207"),
    "Low": colors.HexColor("#1D4ED8"),
    "Informational": colors.HexColor("#4B5563"),
}


def _safe_text(value: Any, max_len: int = 2000) -> str:
    return escape(str(value or "")[:max_len]).replace("\n", "<br/>")


def _compute_sha256(file_path: Path) -> str:
    digest = hashlib.sha256()
    with file_path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def generate_pdf_report(
    *,
    reports_dir: str | Path,
    scan: dict[str, Any],
    auth_record: dict[str, Any] | None,
    program: dict[str, Any] | None,
    scan_results: list[dict[str, Any]],
    findings: list[dict[str, Any]],
) -> tuple[Path, str]:
    base_dir = Path(reports_dir).resolve()
    base_dir.mkdir(parents=True, exist_ok=True)
    scan_id = int(scan["id"])
    output_path = (base_dir / f"bughunter_scan_{scan_id}_{uuid.uuid4().hex}.pdf").resolve()
    if not output_path.is_relative_to(base_dir):
        raise ValueError("Unsafe report output path rejected.")

    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    assessment_id = f"BH-SCAN-{scan_id:05d}"
    styles = getSampleStyleSheet()
    title_style = ParagraphStyle("BHTitle", parent=styles["Heading1"], textColor=_ACCENT, fontSize=20, leading=24, spaceAfter=6)
    h2_style = ParagraphStyle("BHH2", parent=styles["Heading2"], textColor=_INK, fontSize=13, leading=17, spaceBefore=12, spaceAfter=6)
    body_style = ParagraphStyle("BHBody", parent=styles["Normal"], textColor=_INK, fontSize=9.5, leading=13.5, spaceAfter=4)
    muted_style = ParagraphStyle("BHMuted", parent=styles["Normal"], textColor=_MUTED, fontSize=8.5, leading=12)
    mono_style = ParagraphStyle("BHMono", parent=styles["Code"], fontName="Courier", fontSize=8, leading=11, textColor=_INK, backColor=_SURFACE, borderColor=_BORDER, borderWidth=0.5, borderPadding=6, spaceBefore=3, spaceAfter=6)

    story: list[Any] = [
        Paragraph("BugHunter — Security Assessment Report", title_style),
        Paragraph(f"<b>Assessment ID:</b> {_safe_text(assessment_id)} &nbsp;&nbsp; <b>Generated:</b> {_safe_text(generated_at)}", muted_style),
        Spacer(1, 6), HRFlowable(width="100%", thickness=1.5, color=_ACCENT), Spacer(1, 8),
        Paragraph("1. Target &amp; Authorization Evidence", h2_style),
    ]
    auth_summary = (
        f"Record #{auth_record['id']} · Status: {auth_record['status']} · Program: {(program or {}).get('name', 'Unknown')} · Policy hash: {str(auth_record.get('policy_hash') or '')[:16]}... · Expires: {auth_record.get('expires_at', '')}"
        if auth_record is not None else "No active authorization record attached (passive-only assessment)."
    )
    meta_table = Table([
        ["Target URL", Paragraph(_safe_text(scan.get("target_url")), body_style)],
        ["Scan Mode", Paragraph(_safe_text(scan.get("mode")), body_style)],
        ["Scan Status", Paragraph(_safe_text(scan.get("status")), body_style)],
        ["Authorization", Paragraph(_safe_text(auth_summary), body_style)],
        ["Started / Finished", Paragraph(_safe_text(f"{scan.get('started_at') or '-'} / {scan.get('finished_at') or '-'}"), body_style)],
    ], colWidths=[42 * mm, 128 * mm])
    meta_table.setStyle(TableStyle([("BACKGROUND", (0, 0), (0, -1), _SURFACE), ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"), ("FONTSIZE", (0, 0), (0, -1), 9), ("GRID", (0, 0), (-1, -1), 0.5, _BORDER), ("VALIGN", (0, 0), (-1, -1), "TOP"), ("PADDING", (0, 0), (-1, -1), 5)]))
    story.append(meta_table)

    counts = {sev: 0 for sev in VALID_SEVERITIES}
    for f in findings:
        sev = str(f.get("severity") or "Informational")
        if sev in counts:
            counts[sev] += 1
    total_findings = sum(counts.values())

    story.append(Paragraph("2. Executive Summary", h2_style))
    story.append(Paragraph(_safe_text(f"This authorized assessment evaluated {scan.get('target_url')} in {scan.get('mode')} mode. Recorded {total_findings} unique finding(s)/observation(s) after deduplication and redaction."), body_style))
    story.append(Paragraph("3. Severity Breakdown", h2_style))
    sev_table = Table([["Severity", "Count"]] + [[s, str(counts[s])] for s in VALID_SEVERITIES] + [["Total", str(total_findings)]], colWidths=[60 * mm, 30 * mm])
    sev_table.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), _ACCENT), ("TEXTCOLOR", (0, 0), (-1, 0), colors.white), ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"), ("FONTNAME", (0, -1), (-1, -1), "Helvetica-Bold"), ("BACKGROUND", (0, -1), (-1, -1), _SURFACE), ("GRID", (0, 0), (-1, -1), 0.5, _BORDER), ("ALIGN", (1, 0), (1, -1), "CENTER"), ("FONTSIZE", (0, 0), (-1, -1), 9), ("PADDING", (0, 0), (-1, -1), 4)]))
    story.append(sev_table)

    story.append(Paragraph("4. Module Execution Status", h2_style))
    mod_rows = [["Module", "Status", "Notes"]] + [[Paragraph(_safe_text(r.get("module")), muted_style), Paragraph(_safe_text(r.get("status")), muted_style), Paragraph(_safe_text(r.get("message"), 240), muted_style)] for r in scan_results]
    if len(mod_rows) == 1:
        mod_rows.append(["(none)", "pending", "No module results recorded."])
    mod_table = Table(mod_rows, colWidths=[40 * mm, 24 * mm, 106 * mm])
    mod_table.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), _SURFACE), ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"), ("GRID", (0, 0), (-1, -1), 0.5, _BORDER), ("VALIGN", (0, 0), (-1, -1), "TOP"), ("PADDING", (0, 0), (-1, -1), 3)]))
    story.append(mod_table)

    story.append(Paragraph("5. Findings &amp; Remediation", h2_style))
    if not findings:
        story.append(Paragraph("No findings were recorded for this assessment.", body_style))
    else:
        for idx, item in enumerate(findings, start=1):
            sev = str(item.get("severity") or "Informational")
            hs = ParagraphStyle(f"FH{idx}", parent=styles["Heading3"], textColor=_SEV_COLORS.get(sev, _MUTED), fontSize=11, leading=14, spaceBefore=8, spaceAfter=2)
            story.append(Paragraph(f"{idx}. [{_safe_text(sev)}] {_safe_text(item.get('title'))}", hs))
            story.append(Paragraph(f"<b>Type:</b> {_safe_text(item.get('type'))} | <b>Status:</b> {_safe_text(item.get('validation_status'))} | <b>Confidence:</b> {_safe_text(item.get('confidence'))} | <b>Module:</b> {_safe_text(item.get('module'))}", muted_style))
            story.append(Paragraph(f"<b>Affected URL:</b> {_safe_text(item.get('affected_url'))}", body_style))
            story.append(Paragraph(f"<b>Description:</b> {_safe_text(item.get('description'))}", body_style))
            story.append(Paragraph(f"<b>Method:</b> {_safe_text(item.get('method'))}", body_style))
            ev = mask_secrets(str(item.get("evidence") or ""))
            if ev:
                story.append(Paragraph("<b>Evidence (redacted):</b>", body_style))
                story.append(Paragraph(_safe_text(ev, 1200), mono_style))
            story.append(Paragraph(f"<b>Impact:</b> {_safe_text(item.get('impact'))}", body_style))
            story.append(Paragraph(f"<b>Recommended Solution:</b> {_safe_text(item.get('solution'))}", body_style))
            if item.get("validation_note"):
                story.append(Paragraph(f"<b>Validation Note:</b> {_safe_text(item.get('validation_note'))}", muted_style))
            story.append(Spacer(1, 4))

    story.append(Paragraph("6. Testing Limitations", h2_style))
    for bullet in (
        "Automated checks cannot replace manual security testing or business-logic review.",
        "No destructive payloads, brute-force discovery, password guessing, or DoS tests were run.",
        "Skipped or failed modules must never be interpreted as passing checks.",
        "Potential indicators require technical verification prior to reporting.",
    ):
        story.append(Paragraph(f"• {_safe_text(bullet)}", body_style))

    SimpleDocTemplate(str(output_path), pagesize=A4, leftMargin=20 * mm, rightMargin=20 * mm, topMargin=18 * mm, bottomMargin=18 * mm, title=f"BugHunter Report {assessment_id}", author="BugHunter Platform").build(story)
    return output_path, _compute_sha256(output_path)
EOF
