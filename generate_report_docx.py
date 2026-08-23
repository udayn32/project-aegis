import sys
import subprocess

try:
    from docx import Document
    from docx.shared import Inches, Pt
    from docx.enum.text import WD_ALIGN_PARAGRAPH
except ImportError:
    subprocess.check_call([sys.executable, "-m", "pip", "install", "python-docx"])
    from docx import Document
    from docx.shared import Inches, Pt
    from docx.enum.text import WD_ALIGN_PARAGRAPH

def create_report():
    doc = Document()

    # Title Page
    title_para = doc.add_paragraph()
    title_para.alignment = WD_ALIGN_PARAGRAPH.CENTER
    title_run = title_para.add_run("Log Analyzer\n")
    title_run.bold = True
    title_run.font.size = Pt(24)

    subtitle_run = title_para.add_run("Portable Forensic Log Analysis for Air-Gapped Networks\n\n")
    subtitle_run.font.size = Pt(14)
    
    team_para = doc.add_paragraph()
    team_para.alignment = WD_ALIGN_PARAGRAPH.CENTER
    team_run = team_para.add_run("Prepared By:\nUday Naik (25)\nParth LagiShetty (20)\nAjay Kumbhar (19)\n\n")
    team_run.bold = True
    team_run.font.size = Pt(12)

    doc.add_page_break()

    # Abstract
    doc.add_heading('Abstract', level=1)
    doc.add_paragraph(
        "Traditional cloud SIEMs consume significant energy through constant data transmission and massive server farms. "
        "This project introduces Log Analyzer, a portable, offline forensic engine for air-gapped networks. "
        "By using an embedded database (DuckDB) and lightweight statistical algorithms instead of heavy AI models, "
        "it performs rapid threat detection directly at the edge. This decentralized approach eliminates internet "
        "bandwidth waste and drastically reduces computing energy consumption, proving that enterprise-grade security "
        "can align with Green IT sustainability."
    )

    # Chapter 1
    doc.add_heading('Chapter 1: Introduction', level=1)
    doc.add_paragraph(
        "In highly sensitive sectors like defense, nuclear plants, and advanced research labs, networks are kept "
        "entirely offline to prevent external hacking. This is called an \"Air-Gapped\" network. Even without internet, "
        "these networks can still be compromised by insider threats. When a breach happens, investigators need to analyze "
        "millions of system logs. They cannot use traditional cloud-based security tools (like a standard SIEM) because "
        "that would mean connecting the secure network to the internet. The objective is to build a completely self-contained, "
        "portable log analysis tool—a \"mini-SIEM\" that runs offline."
    )

    # Chapter 2
    doc.add_heading('Chapter 2: Literature Survey', level=1)
    doc.add_paragraph(
        "1. Log Integrity & Merkle Trees: Cryptographic hashes and Merkle tree structures ensure that logs collected for forensic analysis remain tamper-proof offline.\n"
        "2. Log Anomaly Detection: Applying Benford's Law to Detect Anomaly in System Logs provides a lightweight statistical method to find malicious anomalies.\n"
        "3. Portable Threat Detection: Automated Generation of Detection Rules (Sigma) allows standardized threat signatures "
        "to be evaluated without cloud connectivity."
    )

    # Chapter 3
    doc.add_heading('Chapter 3: Project Scope', level=1)
    doc.add_paragraph(
        "The scope is to develop a standalone application using Python, DuckDB, and React that ingests Windows EVTX and Syslog "
        "files natively. It encompasses cryptographic Chain of Custody (SHA-256) and offline anomaly detection using Sigma rules "
        "and NGram statistical modeling. It explicitly excludes cloud-based machine learning to comply with Green IT and air-gapped constraints."
    )

    # Chapter 4
    doc.add_heading('Chapter 4: Methodology', level=1)
    doc.add_paragraph(
        "Localized Edge Processing: Employs an embedded database (DuckDB) to ingest and parse logs directly on the investigator's hardware.\n"
        "Energy-Efficient Algorithms: Replaces power-hungry Machine Learning models with lightweight statistical math (Benford's Law) and "
        "standardized Sigma rules to detect anomalies with minimal CPU power draw.\n"
        "Data Custody: Implements a Merkle Tree architecture to detect tampering of any log entry post-ingestion."
    )

    # Chapter 5
    doc.add_heading('Chapter 5: Project Design & Process Workflow', level=1)
    doc.add_paragraph(
        "The architecture follows a 3-layer approach:\n"
        "1. Presentation Layer: Next.js + Tailwind CSS providing an interactive dashboard.\n"
        "2. Application Layer: FastAPI (Python) running local inference, anomaly detection, and parsing.\n"
        "3. Data Layer: DuckDB for high-speed columnar analytical queries and offline storage.\n"
        "The workflow triggers when an investigator uploads a log file: the file is parsed, hashed into the Merkle Tree, "
        "stored in DuckDB, and immediately scanned by the Sigma Engine."
    )

    # Chapter 6
    doc.add_heading('Chapter 6: Results and Applications', level=1)
    doc.add_paragraph(
        "Results demonstrate sub-second querying of thousands of log entries using DuckDB. The integration of Benford's Law successfully "
        "highlights synthetic log injection without relying on heavy AI computation. Applications include Incident Response for defense contractors, "
        "offline forensic auditing, and Green IT compliant lightweight SOC alternatives."
    )

    # Chapter 7
    doc.add_heading('Chapter 7: Conclusions and Future Scope', level=1)
    doc.add_paragraph(
        "Log Analyzer successfully bridges the gap between high-end forensic investigation and sustainable, offline execution. "
        "Future scope includes support for more complex log types (e.g., cloud access logs for hybrid environments) and automated "
        "report generation for legal proceedings."
    )

    doc.add_heading('References', level=1)
    doc.add_paragraph(
        "[1] A Survey on Blockchains and Merkle Trees for Log Integrity Verification (IEEE)\n"
        "[2] Applying Benford's Law to Detect Anomaly in System Logs (IEEE)\n"
        "[3] Portable Digital Forensics in Disconnected Environments (MDPI)"
    )

    doc.save("Log_Analyzer_Project_Report.docx")
    print("Successfully generated Log_Analyzer_Project_Report.docx")

if __name__ == "__main__":
    create_report()
