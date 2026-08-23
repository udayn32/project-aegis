"""
IEEE-style System Architecture Diagram for Log Analyzer
Clean, formal, black-and-white with proper alignment and arrows.
"""
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
import matplotlib.patches as mpatches
from matplotlib.patches import FancyArrowPatch

# --- IEEE style: serif font, black/white, clean lines ---
plt.rcParams.update({
    'font.family': 'serif',
    'font.serif': ['Times New Roman', 'DejaVu Serif'],
    'font.size': 10,
})

fig, ax = plt.subplots(1, 1, figsize=(7, 9))
ax.set_xlim(0, 10)
ax.set_ylim(0, 16)
ax.axis('off')
fig.patch.set_facecolor('white')

# --- Helper: IEEE-style rectangle ---
def draw_block(ax, cx, cy, w, h, label, bold=True):
    """Draw a centered rectangle with text. cx,cy = center."""
    rect = mpatches.FancyBboxPatch(
        (cx - w/2, cy - h/2), w, h,
        boxstyle="square,pad=0",
        facecolor='white', edgecolor='black', linewidth=1.2
    )
    ax.add_patch(rect)
    weight = 'bold' if bold else 'normal'
    ax.text(cx, cy, label, ha='center', va='center',
            fontsize=10, fontweight=weight, color='black')

# --- Helper: straight arrow between centers ---
def draw_arrow(ax, x1, y1, x2, y2, label=''):
    arrow = FancyArrowPatch(
        (x1, y1), (x2, y2),
        arrowstyle='->', mutation_scale=15,
        color='black', linewidth=1.2,
        connectionstyle='arc3,rad=0'
    )
    ax.add_patch(arrow)
    if label:
        mx, my = (x1 + x2) / 2, (y1 + y2) / 2
        ax.text(mx + 0.15, my, label, fontsize=8, fontstyle='italic',
                ha='left', va='center', color='black')

# --- Layout constants ---
BW = 3.2   # block width
BH = 0.8   # block height
CX = 5.0   # center x
LX = 2.8   # left column center
RX = 7.2   # right column center
GAP = 0.6  # arrow gap from block edge

# --- Row Y positions (top to bottom) ---
Y1 = 14.5  # Log Files
Y2 = 12.5  # Parsing and Normalizing
Y3 = 10.5  # Storage
Y4 = 8.5   # Detection / Integrity (side by side)
Y5 = 6.5   # Alerts / Evidence (side by side)
Y6 = 4.5   # Dashboard
Y7 = 2.5   # Analyst

# --- Draw blocks ---
draw_block(ax, CX, Y1, BW, BH, "Log Files\n(EVTX, Syslog, JSON)")
draw_block(ax, CX, Y2, BW + 0.6, BH, "Parsing and Normalizing")
draw_block(ax, CX, Y3, BW, BH, "Database Storage")
draw_block(ax, LX, Y4, BW, BH, "Threat Detection")
draw_block(ax, RX, Y4, BW, BH, "Integrity Verification")
draw_block(ax, LX, Y5, BW, BH, "Security Alerts")
draw_block(ax, RX, Y5, BW, BH, "Forensic Evidence")
draw_block(ax, CX, Y6, BW + 0.6, BH, "Analyst Dashboard")

# --- Draw arrows (vertical, center-aligned) ---
draw_arrow(ax, CX, Y1 - BH/2, CX, Y2 + BH/2)          # Log Files -> Parsing
draw_arrow(ax, CX, Y2 - BH/2, CX, Y3 + BH/2)          # Parsing -> Storage

# Branching arrows from Storage
draw_arrow(ax, CX - 0.3, Y3 - BH/2, LX, Y4 + BH/2)    # Storage -> Detection
draw_arrow(ax, CX + 0.3, Y3 - BH/2, RX, Y4 + BH/2)    # Storage -> Integrity

# Vertical arrows
draw_arrow(ax, LX, Y4 - BH/2, LX, Y5 + BH/2)          # Detection -> Alerts
draw_arrow(ax, RX, Y4 - BH/2, RX, Y5 + BH/2)          # Integrity -> Evidence

# Converging arrows to Dashboard
draw_arrow(ax, LX, Y5 - BH/2, CX - 0.3, Y6 + BH/2)    # Alerts -> Dashboard
draw_arrow(ax, RX, Y5 - BH/2, CX + 0.3, Y6 + BH/2)    # Evidence -> Dashboard

# --- Title (IEEE Fig. caption style) ---
ax.text(CX, 1.5, "Fig. 1.  System Architecture of Log Analyzer",
        ha='center', va='center', fontsize=10, fontstyle='italic', color='black')

plt.tight_layout(pad=0.5)
plt.savefig('aegis_architecture.png', dpi=300, bbox_inches='tight', facecolor='white')
plt.savefig('aegis_architecture.pdf', bbox_inches='tight', facecolor='white')
print("Saved: aegis_architecture.png and aegis_architecture.pdf")
