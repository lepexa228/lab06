
import json
import os
import sys
from pathlib import Path

try:
    from openpyxl import Workbook
    from odf.opendocument import OpenDocumentText
    from odf.text import P, Span
    from odf.style import Style, TextProperties
except ImportError:
    print("WARNING: openpyxl or odfpy not installed. Skipping XLSX/ODT conversion.")
    print("Install with: pip install openpyxl odfpy")
    sys.exit(0)

REPORTS_JSON = "./audit_reports/json"
REPORTS_XLSX = "./audit_reports/xlsx"
REPORTS_ODT = "./audit_reports/odt"

def trivy_json_to_xlsx(json_path, xlsx_path):
    with open(json_path, 'r') as f:
        data = json.load(f)
    
    wb = Workbook()
    ws = wb.active
    ws.title = "Vulnerabilities"
    
    headers = ["Target", "Type", "Vulnerability ID", "Severity", "Status", "Title", "Description"]
    ws.append(headers)
    
    for result in data.get('Results', []):
        target = result.get('Target', 'N/A')
        for vuln in result.get('Misconfigurations', []) + result.get('Vulnerabilities', []):
            row = [
                target,
                result.get('Type', 'unknown'),
                vuln.get('VulnerabilityID', 'N/A'),
                vuln.get('Severity', 'UNKNOWN'),
                vuln.get('Status', 'N/A'),
                vuln.get('Title', 'N/A')[:50],
                vuln.get('Description', 'N/A')[:100]
            ]
            ws.append(row)
    
    wb.save(xlsx_path)
    print(f"✓ Saved to XLSX: {xlsx_path}")

def trivy_json_to_odt(json_path, odt_path):
    with open(json_path, 'r') as f:
        data = json.load(f)
    
    doc = OpenDocumentText()
    
    p = P(text=f"Docker Audit Report: {os.path.basename(json_path)}")
    doc.text.addElement(p)
    
    for result in data.get('Results', []):
        target = result.get('Target', 'N/A')
        p = P(text=f"\nTarget: {target}")
        doc.text.addElement(p)
        
        vulns = result.get('Vulnerabilities', []) + result.get('Misconfigurations', [])
        for i, vuln in enumerate(vulns, 1):
            p = P(text=f"  [{i}] {vuln.get('VulnerabilityID', 'N/A')} ({vuln.get('Severity', 'UNKNOWN')}): {vuln.get('Title', 'N/A')}")
            doc.text.addElement(p)
    
    doc.save(odt_path)
    print(f"✓ Saved to ODT: {odt_path}")

if os.path.isdir(REPORTS_JSON):
    for json_file in Path(REPORTS_JSON).glob("*.json"):
        base_name = json_file.stem
        xlsx_file = os.path.join(REPORTS_XLSX, f"{base_name}.xlsx")
        odt_file = os.path.join(REPORTS_ODT, f"{base_name}.odt")
        
        try:
            trivy_json_to_xlsx(str(json_file), xlsx_file)
            trivy_json_to_odt(str(json_file), odt_file)
        except Exception as e:
            print(f"ERROR converting {json_file}: {e}")
else:
    print(f"WARNING: {REPORTS_JSON} directory not found")

