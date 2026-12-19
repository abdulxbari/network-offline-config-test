"""Render report data to HTML, PDF, DOCX, CSV and JSON. All offline: fonts and logo are embedded."""

import base64
import csv
import io
import json
import os
import sys
from functools import cache
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, select_autoescape

HERE = Path(__file__).parent
ASSETS = HERE / "assets"
_env = Environment(loader=FileSystemLoader(HERE / "templates"), autoescape=select_autoescape(["html"]))

STATE_LABEL = {"draft": "Draft", "reviewed": "Reviewed draft", "approved": "Approved for issue"}
SEV_RGB = {"critical": "B93A0C", "high": "8A5200", "medium": "4A4E56", "low": "1F4E8C", "info": "6B7079"}


@cache
def _fonts() -> dict[str, str]:
    def b64(name: str) -> str:
        return base64.b64encode((ASSETS / name).read_bytes()).decode()

    return {"archivo": b64("archivo-latin.woff2"), "archivo_ext": b64("archivo-latin-ext.woff2"), "mono": b64("azeret-mono-latin.woff2")}


@cache
def _logo() -> str:
    svg = (ASSETS / "ABH2-Solid-full-colour.svg").read_text()
    return svg.replace("<svg ", '<svg width="150" ', 1)


def to_html(data: dict[str, Any]) -> str:
    m = dict(data["meta"])
    # Page header/footer text sits inside CSS strings: strip characters that would end them.
    for key in ("client", "title"):
        m[key + "_css"] = "".join(ch for ch in m[key] if ch not in '\\"<>{}\r\n;')
    return _env.get_template(f"{m['type']}.html").render(m=m, k=data["kpis"], fonts=_fonts(), logo=_logo(), **{
        k: v for k, v in data.items() if k not in ("meta", "kpis")})


def to_pdf(data: dict[str, Any]) -> bytes:
    if sys.platform == "darwin" and Path("/opt/homebrew/lib").exists():
        os.environ.setdefault("DYLD_FALLBACK_LIBRARY_PATH", "/opt/homebrew/lib")  # Homebrew Pango for WeasyPrint
    from weasyprint import HTML

    return HTML(string=to_html(data)).write_pdf()


def to_json(data: dict[str, Any]) -> bytes:
    return json.dumps(data, indent=2, ensure_ascii=False).encode()


CSV_FIELDS = ["ref", "severityLabel", "cvss", "priority", "due", "title", "detail", "hostname", "platform", "category", "checkId",
              "evidence", "fixSummary", "fixCli", "compliance", "id"]
CSV_HEADERS = ["Ref", "Severity", "CVSS", "Priority", "Fix by", "Finding", "Detail", "Device", "Platform", "Category", "Check",
               "Evidence", "How to fix", "Fix commands", "Compliance controls", "Finding ID"]


def _cell(v: Any) -> str:
    s = str(v)
    # Spreadsheet formula injection: config text can start with = + - @.
    return "'" + s if s[:1] in ("=", "+", "-", "@", "\t", "\r") else s


def to_csv(data: dict[str, Any]) -> bytes:
    """Findings (technical, executive); the action register (remediation); the control matrix (compliance)."""
    buf = io.StringIO()
    w = csv.writer(buf)
    kind = data["meta"]["type"]
    if kind == "remediation":
        w.writerow(["Action", "Priority", "Severity", "Action to take", "Issue", "Check", "Findings", "Devices", "Due", "Effort", "Controls", "Owner", "Status"])
        for a in data["actions"]:
            w.writerow([_cell(v) for v in (a["action"], a["priority"], a["severityLabel"], a["fix"], a["title"], a["checkId"], a["instances"],
                                            ", ".join(a["hosts"]), a["due"], a["effort"], "; ".join(a["compliance"]), "", "Open")])
    elif kind == "compliance":
        w.writerow(["Framework", "Version", "Section", "Control", "Requirement", "Result", "Tested by", "Devices failing", "Findings", "Evidence"])
        for f in data["frameworks"]:
            for c in f["controls"]:
                w.writerow([_cell(v) for v in (f["name"], f["version"], c["section"], c["id"], c["title"],
                                                {"pass": "Met", "fail": "Not met", "na": "Not assessable"}[c["result"]],
                                                "; ".join(t["id"] for t in c["checks"]), ", ".join(c["devices"]), " ".join(c["refs"]), c["evidence"])])
    else:
        w.writerow(CSV_HEADERS)
        for f in data["findings"]:
            row = dict(f)
            row["evidence"] = "\n".join(f"{e['line']}: {e['text']}" for e in f["evidence"])
            row["compliance"] = "; ".join(f["compliance"])
            w.writerow([_cell(row[k]) for k in CSV_FIELDS])
    return ("\ufeff" + buf.getvalue()).encode()  # BOM so Excel reads UTF-8


def to_docx(data: dict[str, Any]) -> bytes:
    """Word version of each template, with the same structure as the PDF, for clients who edit or merge reports."""
    from docx import Document
    from docx.enum.table import WD_TABLE_ALIGNMENT
    from docx.enum.text import WD_BREAK
    from docx.oxml import OxmlElement
    from docx.oxml.ns import qn
    from docx.shared import Pt, RGBColor

    m, k, kind = data["meta"], data["kpis"], data["meta"]["type"]
    doc = Document()
    INK, OX, GREY = RGBColor(0x0E, 0x0F, 0x12), RGBColor(0x9E, 0x1B, 0x32), RGBColor(0x4A, 0x4E, 0x56)

    st = doc.styles["Normal"]
    st.font.name, st.font.size, st.font.color.rgb = "Arial", Pt(9.5), INK  # brand book: Arial in Office files
    for name, size in (("Title", 26), ("Heading 1", 15), ("Heading 2", 11.5), ("Heading 3", 10)):
        s_ = doc.styles[name]
        s_.font.name, s_.font.size, s_.font.bold, s_.font.color.rgb = "Arial", Pt(size), True, INK
    for sec in doc.sections:
        hp = sec.header.paragraphs[0]
        hp.text = f"{m['templateName']}\t{'' if m['state'] == 'approved' else 'DRAFT · NOT FOR ISSUE'}\t{m['classification'].upper()}"
        for r in hp.runs:
            r.font.size = Pt(7.5)
        fp = sec.footer.paragraphs[0]
        fp.text = f"{m['client']} · {m['reportId']} · v{m['version']}"
        fp.runs[0].font.size = Pt(7.5)

    def para(text: str = "", *, size: float | None = None, color: RGBColor | None = None, bold: bool = False, style: str | None = None):
        p = doc.add_paragraph(style=style)
        r = p.add_run(text)
        if size:
            r.font.size = Pt(size)
        if color is not None:
            r.font.color.rgb = color
        r.bold = bold
        return p

    def note(text: str) -> None:
        para(text, size=8.5, color=GREY)

    def code(text: str) -> None:
        p = doc.add_paragraph()
        r = p.add_run(text)
        r.font.name, r.font.size = "Consolas", Pt(8)
        shd = OxmlElement("w:shd")
        shd.set(qn("w:val"), "clear")
        shd.set(qn("w:fill"), "F6F6F4")
        p.paragraph_format._element.get_or_add_pPr().append(shd)

    def table(headers: list[str], rows: list[list[Any]], widths: list[float] | None = None) -> None:
        t = doc.add_table(rows=1, cols=len(headers))
        t.style = "Table Grid"
        t.alignment = WD_TABLE_ALIGNMENT.LEFT
        for i, h in enumerate(headers):
            c = t.rows[0].cells[i]
            c.text = h
            c.paragraphs[0].runs[0].bold = True
            c.paragraphs[0].runs[0].font.size = Pt(8.5)
            shd = OxmlElement("w:shd")
            shd.set(qn("w:val"), "clear")
            shd.set(qn("w:fill"), "F6F6F4")
            c._element.get_or_add_tcPr().append(shd)
        for row in rows:
            cells = t.add_row().cells
            for i, v in enumerate(row):
                cells[i].text = str(v)
                for r in cells[i].paragraphs[0].runs:
                    r.font.size = Pt(8.5)
        doc.add_paragraph()

    def sev_run(p, severity: str, label: str) -> None:
        r = p.add_run(f"  {label}")
        r.font.color.rgb, r.bold = RGBColor.from_string(SEV_RGB.get(severity, "4A4E56")), True

    def page_break() -> None:
        doc.add_paragraph().add_run().add_break(WD_BREAK.PAGE)

    def toc() -> None:
        doc.add_heading("Contents", 1)
        p = doc.add_paragraph()
        run = p.add_run()
        for tag, text in (("begin", None), (None, 'TOC \\o "1-2" \\h \\z \\u'), ("separate", None), (None, None), ("end", None)):
            if tag:
                el = OxmlElement("w:fldChar")
                el.set(qn("w:fldCharType"), tag)
                run._r.append(el)
            elif text:
                el = OxmlElement("w:instrText")
                el.set(qn("xml:space"), "preserve")
                el.text = text
                run._r.append(el)
            else:
                t = OxmlElement("w:t")
                t.text = "Right-click and choose Update field to build the table of contents."
                run._r.append(t)
        page_break()

    # ------------------------------------------------------------------ cover and document control
    def picture(uri: str | None, width: float) -> bool:
        """Logos in Word: PNG and JPEG only (python-docx can't place SVG)."""
        if not uri or not uri.startswith(("data:image/png", "data:image/jpeg")):
            return False
        from docx.shared import Mm

        doc.add_picture(io.BytesIO(base64.b64decode(uri.split(",", 1)[1])), width=Mm(width))
        return True

    if not picture(m.get("assessorLogo"), 45):
        para(m["preparedBy"], size=14, bold=True)
    para(m["classification"].upper(), size=8.5, color=OX, bold=True)
    para(m["templateName"], color=OX, bold=True).paragraph_format.space_before = Pt(110)
    doc.add_paragraph(m["title"], style="Title")
    picture(m.get("clientLogo"), 35)
    para(f"Prepared for {m['client']}", size=12)
    table(["", ""], [["Report reference", m["reportId"]], ["Version", f"{m['version']} · {STATE_LABEL[m['state']]}"], ["Date of issue", m["date"]],
                     ["Assessment period", m["period"]], ["Prepared by", m["preparedBy"]]]
          + ([["Frameworks", ", ".join(m["frameworkNames"])]] if m["frameworkNames"] and kind != "remediation" else []))
    note(f"{m['classification']}. This document describes security weaknesses in {m['client']}'s network infrastructure. It is intended only for the "
         f"recipients named in the distribution list. Produced offline with the ABH2 Offline Network Test Tool v{m['toolVersion']}.")
    page_break()

    doc.add_heading("Document control", 1)
    table(["Item", "Detail"], [["Document", m["templateName"]], ["Engagement", m["title"]], ["Client", m["client"]], ["Reference", m["reportId"]],
                               ["Classification", m["classification"]], ["Method", "Offline configuration review (no connection to the live network)"]])
    doc.add_heading("Version history", 2)
    table(["Version", "Date", "Author", "Description"], [[h["version"], h["date"], h["author"], h["description"]] for h in m["history"]])
    doc.add_heading("Distribution", 2)
    table(["Organisation", "Role"], [[m["client"], "Report recipient and owner of the assessed environment"], [m["preparedBy"], "Assessor"]])
    doc.add_heading("Approval", 2)
    table(["Role", "Name", "Signature", "Date"], [["Prepared by", m["generatedBy"], "", m["date"]], ["Reviewed by", m["reviewedBy"], "", m["reviewedAt"]],
                                                 ["Approved by", m["approvedBy"], "", m["approvedAt"]]])
    page_break()
    toc()

    # ------------------------------------------------------------------ shared sections
    def verdict(label: str = "Overall risk rating") -> None:
        p = doc.add_paragraph()
        p.add_run(f"{label}: ").bold = True
        sev_run(p, data["overall"]["severity"], data["overall"]["rating"])
        para(data["overall"]["text"])

    def kpis() -> None:
        table(["Measure", "Now"] + (["Previous"] if m["previous"] else []), [
            [label, f"{k[key]}{unit}"] + ([f"{k[key + 'Prev']}{unit}"] if m["previous"] else [])
            for label, key, unit in (("Critical and high findings", "criticalHigh", ""), ("Open findings", "openFindings", ""),
                                     ("Compliance checks passed", "compliancePct", "%"), ("Devices assessed", "devices", ""))])

    def compliance_summary() -> None:
        table(["Framework", "Score", "Met", "Not met", "N/A", "Result"],
              [[f"{f['name']} {f['version']}", f"{f['score']}%" if f["score"] is not None else "–", f["pass"], f["fail"], f["na"], f["verdict"]]
               for f in data["frameworks"]])

    def rating_method(no: str) -> None:
        doc.add_heading(f"{no}  Risk rating method", 1)
        para("Each finding has a severity derived from the CVSS v3.1 base score that the ABH2 check catalogue assigns to the weakness. Target fix times "
             "are our recommendation and should be aligned with the client's vulnerability management policy.")
        table(["Severity", "CVSS v3.1", "Priority", "Fix within", "Meaning"],
              [[r["label"], r["cvss"], r["priority"], f"{r['days']} days" if r["days"] else "No deadline", r["meaning"]] for r in data["rating"]])

    def scope(no: str) -> None:
        sc = data["scope"]
        doc.add_heading(f"{no}  Scope and methodology", 1)
        doc.add_heading("Objective", 2)
        para(f"To identify security weaknesses, misconfigurations and compliance gaps in the configuration of {m['client']}'s network devices, and to "
             "recommend vendor-specific remediation.")
        doc.add_heading("Scope", 2)
        para(f"{sc['files']} configuration file(s) were supplied; {sc['parsed']} were analysed, covering {len(data['devices'])} device(s). "
             f"Platforms: {', '.join(sc['platforms'])}. Each file is identified by its SHA-256 hash in the evidence register.")
        if sc["notParsed"]:
            table(["File not analysed", "Reason"], [[x["file"], x["reason"]] for x in sc["notParsed"]])
        doc.add_heading("Approach", 2)
        for t in ("Collection: running configurations exported by the client were imported into the ABH2 Offline Network Test Tool on an isolated system.",
                  "Parsing: each configuration was parsed into a vendor-neutral model of interfaces, zones, rules, NAT, routing, management, authentication, logging, SNMP and cryptography.",
                  f"Security checks: {sc['checks']} checks were applied according to each device's role.",
                  "Exposure modelling: zone-to-zone access and services reachable from untrusted networks were derived from rules, NAT and zones.",
                  "Compliance mapping: results were mapped to the selected frameworks' controls.",
                  "Reporting: findings were rated and vendor-specific remediation produced."):
            doc.add_paragraph(t, style="List Number")
        doc.add_heading("Standards referenced", 2)
        for t in ["NIST SP 800-115, Technical Guide to Information Security Testing and Assessment", "FIRST CVSS v3.1", *m["frameworkNames"]]:
            doc.add_paragraph(t, style="List Bullet")
        doc.add_heading("Limitations", 2)
        for t in ["A configuration review shows what devices are configured to do. It does not observe live traffic, confirm firmware vulnerabilities, or replace a penetration test.",
                  "Findings reflect the configurations as supplied on the dates shown in the evidence register.", *sc["modelNotes"]]:
            doc.add_paragraph(t, style="List Bullet")

    def evidence(no: str) -> None:
        doc.add_heading(f"{no}  Evidence register", 1)
        table(["File", "SHA-256", "Device", "Platform", "Received", "Status"],
              [[x["file"], x["sha256"], x["hostname"], x["platform"], x["uploaded"], x["status"]] for x in data["evidenceFiles"]])

    def tests(no: str) -> None:
        doc.add_heading(f"{no}  Tests performed", 1)
        table(["Check", "Title", "Severity", "Applied", "Failed", "Result"],
              [[t["id"], t["title"], t["severity"], t["applicable"], t["failed"], t["result"]] for t in data["tests"]])

    def disclaimer() -> None:
        note(f"Disclaimer. This report reflects the configurations supplied for the assessment period stated and the checks described in the methodology. "
             f"It is not a guarantee that the network is free from vulnerabilities, and it is not a certification of compliance. All changes should follow "
             f"{m['client']}'s change management process.")

    # ------------------------------------------------------------------ templates
    if kind == "executive":
        doc.add_heading("1  Executive summary", 1)
        verdict()
        para(data["summary"])
        kpis()
        doc.add_heading("2  Risk overview", 1)
        table(["Severity", "Open findings"], [[s["label"], s["count"]] for s in data["bySeverity"]])
        table(["Device", "Role", "Critical + high", "Risk score"],
              [[d["hostname"], d["role"].capitalize(), d["open"]["critical"] + d["open"]["high"], d["risk"]] for d in data["devices"][:6]])
        doc.add_heading("3  Key findings and business impact", 1)
        for r in data["topRisks"]:
            p = doc.add_paragraph(style="List Number")
            p.add_run(r["title"]).bold = True
            sev_run(p, r["severity"], r["severityLabel"])
            p.add_run(f" · {len(r['hosts'])} device(s). {r['impact']} Recommendation: {r['fix']}")
        doc.add_heading("4  Compliance posture", 1)
        compliance_summary()
        doc.add_heading("5  Internet exposure", 1)
        if data["exposed"]:
            table(["Severity", "Target", "Service", "Device"], [[e["severity"].capitalize(), e["target"], e["service"], e["hostname"]] for e in data["exposed"]])
        else:
            para("No critical or high-risk service is reachable from an untrusted network.")
        doc.add_heading("6  Strategic recommendations", 1)
        for s_ in data["strategy"]:
            p = doc.add_paragraph(style="List Number")
            p.add_run(s_["title"] + ". ").bold = True
            p.add_run(s_["text"])
        doc.add_heading("7  Remediation roadmap", 1)
        table(["Timeframe", "Actions"], [[r["when"], "\n".join(r["actions"])] for r in data["roadmap"]])
        rating_method("8")
        disclaimer()

    elif kind == "technical":
        doc.add_heading("1  Executive summary", 1)
        verdict()
        para(data["summary"])
        kpis()
        table(["Issue", "Severity", "Devices", "Recommendation"], [[r["title"], r["severityLabel"], len(r["hosts"]), r["fix"]] for r in data["topRisks"]])
        scope("2")
        rating_method("3")
        doc.add_heading("4  Summary of findings", 1)
        table(["Check", "Issue", "Severity", "CVSS", "Devices", "Findings"],
              [[g["checkId"], g["title"], g["severityLabel"], g["cvss"], ", ".join(g["hosts"]), " ".join(g["refs"][:8])] for g in data["issues"]])
        page_break()
        doc.add_heading("5  Detailed findings", 1)
        note("Values in <angle brackets> in commands must be replaced. Test every change and apply it in an approved change window.")
        for f in data["findings"]:
            h = doc.add_heading(level=2)
            h.add_run(f"{f['ref']}  {f['title']}  ")
            s_ = h.add_run(f["severityLabel"])
            s_.font.color.rgb = RGBColor.from_string(SEV_RGB[f["severity"]])
            table(["Attribute", "Value"], [["Affected asset", f"{f['hostname']} · {f['platform']}"],
                                           ["Severity / CVSS v3.1", f"{f['severityLabel']} · {f['cvss']} · priority {f['priority']}, fix by {f['due']}"
                                            + (f" · {f['vector']}" if f.get("vector") else "")
                                            + (f" · environmental {f['envScore']} ({f['criticality']} criticality)" if f.get("envScore") else "")],
                                           ["Category / check", f"{f['category']} · {f['checkId']}"],
                                           ["Control references", " · ".join(f["compliance"]) or "–"], ["Status", "Open"]])
            if f["detail"]:
                para("Observation", size=8.5, color=GREY, bold=True)
                para(f["detail"], bold=True)
            para("Description", size=8.5, color=GREY, bold=True)
            para(f["description"])
            para("Risk", size=8.5, color=GREY, bold=True)
            para(f["impact"])
            if m["includeEvidence"] and f["evidence"]:
                para("Evidence", size=8.5, color=GREY, bold=True)
                code("\n".join(f"{e['line']:>5}  {e['text']}" for e in f["evidence"]))
            if m["includeRemediation"]:
                para("Recommendation", size=8.5, color=GREY, bold=True)
                para(f["fixSummary"])
                code(f["fixCli"])
        doc.add_heading("6  Network exposure analysis", 1)
        if data["exposed"]:
            table(["Severity", "Target", "Service", "Allowed by", "Device"],
                  [[e["severity"].capitalize(), e["target"], e["service"], e["rule"] + (f" (line {e['line']})" if e["line"] else ""), e["hostname"]] for e in data["exposed"]])
        else:
            para("No high-risk service is reachable from an untrusted network.")
        doc.add_heading("7  Compliance mapping", 1)
        compliance_summary()
        for f in data["frameworks"]:
            if f["failing"]:
                doc.add_heading(f"{f['name']} {f['version']}: controls not met", 2)
                table(["Control", "Requirement", "Evidence", "Findings"], [[c["id"], c["title"], c["evidence"], " ".join(c["refs"][:6])] for c in f["failing"]])
        doc.add_heading("8  Asset inventory", 1)
        table(["Device", "Platform", "Role", "Critical", "High", "Medium", "Low", "Risk", "Compliance"],
              [[d["hostname"], f"{d['vendor']} {d['os']}", d["role"].capitalize(), d["open"]["critical"], d["open"]["high"], d["open"]["medium"],
                d["open"]["low"], d["risk"], f"{d['compliance']}%"] for d in data["devices"]])
        if data["decisions"]:
            doc.add_heading("9  Risk acceptances and exceptions", 1)
            table(["Decision", "Finding", "Device", "Justification", "Recorded by"],
                  [[d["status"], f"{d['title']}: {d['detail']}", d["hostname"], d["comment"], f"{d['by']} {d['at']}".strip()] for d in data["decisions"]])
        evidence("Appendix A")
        tests("Appendix B")
        disclaimer()

    elif kind == "compliance":
        doc.add_heading("1  Statement of assessment", 1)
        para(f"{m['preparedBy']} assessed the configuration of {len(data['devices'])} network device(s) operated by {m['client']} against the technical "
             f"controls of the frameworks below, during the period {m['period']}.")
        compliance_summary()
        note("Results cover only controls that can be tested from device configuration. Controls marked N/A need process, documentary or operational "
             "evidence, or apply to no device in scope. This is an independent configuration assessment; it is not a certification, a PCI DSS Report on "
             "Compliance, or an ISO/IEC 27001 certification audit.")
        doc.add_heading("2  Compliance by device", 1)
        table(["Device", "Platform", "Role", "Compliance"], [[d["hostname"], f"{d['vendor']} {d['os']}", d["role"].capitalize(), f"{d['compliance']}%"] for d in data["devices"]])
        for i, f in enumerate(data["frameworks"], 3):
            doc.add_heading(f"{i}  {f['name']} {f['version']}", 1)
            note(f"{f['reference']}. {f['pass']} met, {f['fail']} not met, {f['na']} not assessable from configuration.")
            table(["Control", "Requirement", "Result", "Tested by", "Evidence"],
                  [[c["id"], c["title"], {"pass": "Met", "fail": "Not met", "na": "N/A"}[c["result"]], ", ".join(t["id"] for t in c["checks"]) or "Process control",
                    c["evidence"] + (f" Devices: {', '.join(c['devices'])}." if c["devices"] else "")] for c in f["controls"]])
        n = len(data["frameworks"]) + 3
        doc.add_heading(f"{n}  Gap remediation", 1)
        failing = {t["id"] for f in data["frameworks"] for c in f["failing"] for t in c["checks"]}
        table(["Issue", "Severity", "Controls", "Devices", "Recommendation"],
              [[g["title"], g["severityLabel"], ", ".join(g["compliance"]), ", ".join(g["hosts"]), g["fix"]] for g in data["issues"] if g["checkId"] in failing])
        scope(str(n + 1))
        evidence("Appendix A")
        tests("Appendix B")
        disclaimer()

    elif kind == "device":
        doc.add_heading("1  Devices in this report", 1)
        table(["Device", "Platform", "Role", "Checks passed", "Critical", "High", "Risk", "Compliance"],
              [[d["hostname"], d["platform"], d["role"].capitalize(), f"{d['passed']}/{len(d['checks'])}", d["counts"]["critical"], d["counts"]["high"],
                d["risk"], f"{d['compliance']}%"] for d in data["deviceReports"]])
        for i, d in enumerate(data["deviceReports"], 2):
            page_break()
            doc.add_heading(f"{i}  {d['hostname']}", 1)
            note(f"{d['platform']} · {d['role']} · {d['interfaces']} interfaces, {d['rules']} rules, {d['nat']} NAT, {d['routes']} routes. "
                 "The zone diagram is in the PDF version.")
            table(["Check", "Title", "Severity", "Result"], [[c["id"], c["title"], c["severity"].capitalize(), c["result"]] for c in d["checks"]])
            for f in d["findings"]:
                p = doc.add_paragraph()
                p.add_run(f"{f['ref']}  {f['title']}").bold = True
                sev_run(p, f["severity"], f["severityLabel"])
                if f["detail"]:
                    para(f["detail"], bold=True)
                para(f["impact"])
                if m["includeEvidence"] and f["evidence"]:
                    code("\n".join(f"{e['line']:>5}  {e['text']}" for e in f["evidence"]))
                if m["includeRemediation"]:
                    para(f["fixSummary"])
                    code(f["fixCli"])
        rating_method(str(len(data["deviceReports"]) + 2))
        disclaimer()

    elif kind == "changes":
        ch = data["changes"]
        doc.add_heading("1  Summary of changes", 1)
        if not ch["available"]:
            para(ch["reason"])
        else:
            para(f"Comparing the run of {ch['targetDate']} with {ch['baseLabel']} ({ch['baseDate']}): {len(ch['new'])} new, "
                 f"{len(ch['fixed'])} fixed, {ch['stillCount']} still open.")
            table(["Measure", "Before", "Now", "Change"], [[r["label"], r["before"], r["after"], f"{r['after'] - r['before']:+d}"] for r in ch["kpis"]])
            for no, title, rows in (("2", "New findings", ch["new"]), ("3", "Fixed findings", ch["fixed"]), ("4", "Still open", ch["still"][:60])):
                doc.add_heading(f"{no}  {title}", 1)
                table(["Severity", "Finding", "Device", "Detail"], [[r["severity"].capitalize(), f"{r['title']} ({r['checkId']})", r["hostname"], r["detail"]] for r in rows]
                      or [["–", "None", "", ""]])
        disclaimer()

    else:  # remediation
        doc.add_heading("1  Overview", 1)
        para(f"This plan turns {k['openFindings']} open finding(s) into {len(data['actions'])} action(s), one per failed check, ordered by priority.")
        verdict("Current risk")
        table(["Priority", "Actions", "Devices", "Complete by"], [[w["label"], w["count"], w["devices"], w["due"]] for w in data["waves"]])
        rating_method("2")
        doc.add_heading("3  Action register", 1)
        table(["ID", "Priority", "Action", "Resolves", "Devices", "Due", "Effort", "Owner", "Status"],
              [[a["action"], a["priority"], a["fix"], f"{a['title']} ({a['checkId']}, {a['instances']})", ", ".join(a["hosts"]), a["due"], a["effort"], "", "Open"]
               for a in data["actions"]])
        page_break()
        doc.add_heading("4  Change plan by device", 1)
        note("Values in <angle brackets> must be replaced. Back up each device first and keep out-of-band access available.")
        for d in data["changePlan"]:
            doc.add_heading(f"{d['hostname']} ({d['platform']})", 2)
            for c in d["changes"]:
                p = doc.add_paragraph()
                p.add_run(f"{c['action']} · {c['title']}").bold = True
                sev_run(p, c["severity"], f"{c['priority']} {c['severityLabel']}")
                if c["details"]:
                    note("; ".join(c["details"][:4]))
                para(c["summary"])
                code(c["cli"])
        doc.add_heading("5  Verification and closure", 1)
        for t in ("Raise a change request per device or action, referencing the action IDs.", "Back up the running configuration before changing it.",
                  "Apply the commands during the approved window.", "Confirm management access, routing and business traffic still work.",
                  "Export the new configurations and run the assessment again; findings that no longer appear are closed.",
                  "Record a risk acceptance for any action that cannot be completed."):
            doc.add_paragraph(t, style="List Number")
        table(["Role", "Name", "Signature", "Date"], [["Remediation owner", "", "", ""], ["Change approver", "", "", ""], ["Verified by", "", "", ""]])
        evidence("Appendix A")
        disclaimer()

    out = io.BytesIO()
    doc.save(out)
    return out.getvalue()


RENDERERS = {
    "pdf": (to_pdf, "application/pdf"),
    "html": (lambda d: to_html(d).encode(), "text/html; charset=utf-8"),
    "docx": (to_docx, "application/vnd.openxmlformats-officedocument.wordprocessingml.document"),
    "csv": (to_csv, "text/csv; charset=utf-8"),
    "json": (to_json, "application/json"),
}
