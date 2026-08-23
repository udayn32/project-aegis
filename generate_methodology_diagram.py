"""
IEEE-style Methodology Diagram for Project Aegis.
Shows the five-phase log analysis methodology with phase labels.
"""
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch

plt.rcParams.update({
    'font.family': 'serif',
    'font.serif': ['Times New Roman', 'DejaVu Serif'],
    'font.size': 10,
})

fig, ax = plt.subplots(1, 1, figsize=(7.5, 11))
ax.set_xlim(0, 10)
ax.set_ylim(0, 18)
ax.axis('off')
fig.patch.set_facecolor('white')

# --- Helpers ---
def draw_block(ax, cx, cy, w, h, title, subtitle='', fill='white'):
    r = FancyBboxPatch((cx - w/2, cy - h/2), w, h,
                       boxstyle="square,pad=0",
                       facecolor=fill, edgecolor='black', linewidth=1.2)
    ax.add_patch(r)
    if subtitle:
        ax.text(cx, cy + 0.18, title, ha='center', va='center',
                fontsize=10, fontweight='bold', color='black')
        ax.text(cx, cy - 0.25, subtitle, ha='center', va='center',
                fontsize=8, color='#333333', style='italic')
    else:
        ax.text(cx, cy, title, ha='center', va='center',
                fontsize=10, fontweight='bold', color='black')

def draw_arrow(ax, x1, y1, x2, y2):
    a = FancyArrowPatch((x1, y1), (x2, y2),
                        arrowstyle='-|>', mutation_scale=14,
                        color='black', linewidth=1.2)
    ax.add_patch(a)

def phase_label(ax, y, text):
    ax.text(0.35, y, text, ha='center', va='center',
            fontsize=7.5, fontstyle='italic', color='#555555',
            rotation=90)

# --- Layout ---
CX   = 5.5    # main column center
LX   = 3.4    # left sub-block
RX   = 7.6    # right sub-block
BW   = 7.0    # main block width
SBW  = 3.8    # sub-block width
BH   = 1.0    # block height
SBH  = 0.9
GAP  = 0.35   # arrow gap

# Y positions (top → bottom)
Y1  = 16.5   # Phase 1 – Data Collection
Y2  = 14.2   # Phase 2 – Parsing & Normalization
Y3  = 12.2   # Phase 3a – Enrichment
Y4L = 10.0   # Phase 4 left – Sigma Detection
Y4R = 10.0   # Phase 4 right – Statistical Analysis
Y5  =  7.8   # Phase 4c – Sequence Mining
Y6L =  5.6   # Phase 5 left – Merkle Integrity
Y6R =  5.6   # Phase 5 right – Chain of Custody
Y7  =  3.4   # Phase 6 – Alerts & Dashboard

# ── Phase 1 ────────────────────────────────────────────────────
draw_block(ax, CX, Y1, BW, BH,
           "Log Collection",
           "EVTX (Windows)  |  Syslog RFC 3164/5424  |  JSON/JSONL",
           fill='#f0f0f0')
phase_label(ax, Y1, "Phase I")

# ── Arrow 1 → 2 ────────────────────────────────────────────────
draw_arrow(ax, CX, Y1 - BH/2, CX, Y2 + BH/2)

# ── Phase 2 ────────────────────────────────────────────────────
draw_block(ax, CX, Y2, BW, BH,
           "Parsing & OCSF Normalization",
           "Field extraction  →  Schema mapping  →  Timestamp alignment",
           fill='white')
phase_label(ax, Y2, "Phase II")

# ── Arrow 2 → 3 ────────────────────────────────────────────────
draw_arrow(ax, CX, Y2 - BH/2, CX, Y3 + BH/2)

# ── Phase 3 ────────────────────────────────────────────────────
draw_block(ax, CX, Y3, BW, BH,
           "Contextual Enrichment",
           "GeoIP resolution  |  MITRE ATT&CK mapping  |  PII pseudonymisation",
           fill='#f0f0f0')
phase_label(ax, Y3, "Phase III")

# ── Fork arrows 3 → 4L & 4R ───────────────────────────────────
draw_arrow(ax, CX - 0.4, Y3 - BH/2, LX, Y4L + SBH/2)
draw_arrow(ax, CX + 0.4, Y3 - BH/2, RX, Y4R + SBH/2)

# ── Phase 4 – side by side ─────────────────────────────────────
draw_block(ax, LX, Y4L, SBW, SBH,
           "Sigma Rule Engine",
           "YAML → DuckDB SQL transpilation",
           fill='white')
draw_block(ax, RX, Y4R, SBW, SBH,
           "Statistical Anomaly Detection",
           "Z-Score  |  Shannon Entropy  |  Benford's Law",
           fill='white')
phase_label(ax, (Y4L + Y5) / 2, "Phase IV")

# ── Converge arrows → Phase 4c ─────────────────────────────────
draw_arrow(ax, LX, Y4L - SBH/2, CX - 0.4, Y5 + BH/2)
draw_arrow(ax, RX, Y4R - SBH/2, CX + 0.4, Y5 + BH/2)

# ── Phase 4c – Sequence Mining (central) ───────────────────────
draw_block(ax, CX, Y5, BW, BH,
           "Behavioural Sequence Analysis",
           "N-Gram mining  |  Attack chain detection  →  Correlated findings",
           fill='#f0f0f0')

# ── Fork arrows 4c → 5L & 5R ──────────────────────────────────
draw_arrow(ax, CX - 0.4, Y5 - BH/2, LX, Y6L + SBH/2)
draw_arrow(ax, CX + 0.4, Y5 - BH/2, RX, Y6R + SBH/2)

# ── Phase 5 – Forensic Integrity ───────────────────────────────
draw_block(ax, LX, Y6L, SBW, SBH,
           "Merkle Tree Integrity",
           "SHA-256 sealing  |  Tamper-evident proof",
           fill='white')
draw_block(ax, RX, Y6R, SBW, SBH,
           "Chain of Custody",
           "Hash-chained audit trail  |  Evidence bags",
           fill='white')
phase_label(ax, (Y6L + Y7) / 2, "Phase V")

# ── Converge arrows → Phase 6 ──────────────────────────────────
draw_arrow(ax, LX, Y6L - SBH/2, CX - 0.4, Y7 + BH/2)
draw_arrow(ax, RX, Y6R - SBH/2, CX + 0.4, Y7 + BH/2)

# ── Phase 6 – Output ───────────────────────────────────────────
draw_block(ax, CX, Y7, BW, BH,
           "Analyst Dashboard & Reporting",
           "Alert triage  |  Forensic export  |  Integrity verification",
           fill='#f0f0f0')
phase_label(ax, Y7, "Phase VI")

# ── Caption ────────────────────────────────────────────────────
ax.text(CX, 2.0,
        "Fig. 2.  Methodology — Portable Log Analysis Pipeline for Air-Gapped Networks",
        ha='center', va='center', fontsize=10, fontstyle='italic', color='black')

plt.tight_layout(pad=0.3)
plt.savefig('methodology_diagram.png', dpi=300, bbox_inches='tight', facecolor='white')
plt.savefig('methodology_diagram.pdf', bbox_inches='tight', facecolor='white')
print("Saved: methodology_diagram.png and methodology_diagram.pdf")
