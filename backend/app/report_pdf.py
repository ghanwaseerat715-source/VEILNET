"""PDF summary. It contains no IP addresses or domain names."""
import io
from collections import Counter
from xml.sax.saxutils import escape

from fastapi import APIRouter, HTTPException
from fastapi.responses import Response
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table

from app import storage

router = APIRouter()


@router.get("/api/v1/captures/{capture_id}/report.pdf")
def pdf_report(capture_id: str):
    capture = storage.get_capture(capture_id)
    if capture is None:
        raise HTTPException(404, "Capture not found.")
    summary = capture["summary"]
    styles = getSampleStyleSheet()
    story = [
        Paragraph("VEILNET Analysis Report", styles["Title"]),
        Paragraph(f"Capture: {escape(capture['filename'])}", styles["Normal"]),
        Paragraph(f"Analyzed (UTC): {capture['created_at'][:19]}", styles["Normal"]),
    ]

    def table(title, rows):
        story.extend([Spacer(1, 14), Paragraph(title, styles["Heading2"])])
        if not rows:
            story.append(Paragraph("None.", styles["Normal"]))
            return
        story.append(Table(rows, hAlign="LEFT", style=[("GRID", (0, 0), (-1, -1), 0.5, colors.grey)]))

    table("Overview", [["Packets", summary["packet_count"]], ["Flows", summary["flow_count"]],
                       ["TLS flows", summary["tls_metadata_observed_flows"]]])
    table("Protocols (flows)", list(summary["protocol_distribution_by_flow"].items()))
    table("Risk categories (flows)", list(summary["risk_distribution"].items()))
    table("Alerts by type", list(Counter(a["type"] for a in summary.get("alerts", [])).items()))
    story.extend([Spacer(1, 14), Paragraph(
        "Alerts and risk scores are triage signals, not proof of malicious activity.", styles["Italic"])])

    output = io.BytesIO()
    SimpleDocTemplate(output, title="VEILNET report").build(story)
    return Response(output.getvalue(), media_type="application/pdf",
                    headers={"Content-Disposition": 'attachment; filename="veilnet-report.pdf"'})