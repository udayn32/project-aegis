"""
Minimal IEEE-style layered architecture diagram for Log Analyzer.
Just layers with brief labels — clean and compact for beamer.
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

fig, ax = plt.subplots(1, 1, figsize=(6.5, 5))
ax.set_xlim(0, 10)
ax.set_ylim(0, 10)
ax.axis('off')
fig.patch.set_facecolor('white')

def layer(cy, label, sub, fill='white'):
    w, h = 7.0, 1.2
    cx = 5.0
    r = FancyBboxPatch((cx - w/2, cy - h/2), w, h,
                       boxstyle="square,pad=0", facecolor=fill,
                       edgecolor='black', linewidth=1.3)
    ax.add_patch(r)
    ax.text(cx, cy + 0.18, label, ha='center', va='center',
            fontsize=10.5, fontweight='bold', color='black')
    ax.text(cx, cy - 0.25, sub, ha='center', va='center',
            fontsize=8, color='#333333')

def arrow_down(y_top, y_bot, label=''):
    a = FancyArrowPatch((5.0, y_top), (5.0, y_bot),
                        arrowstyle='-|>', mutation_scale=14,
                        color='black', linewidth=1.2)
    ax.add_patch(a)
    if label:
        ax.text(5.25, (y_top + y_bot)/2, label, fontsize=7.5,
                fontstyle='italic', ha='left', va='center', color='#444444')

# --- Layers (top to bottom) ---
layer(8.5, "Presentation Layer",
      "Next.js 14  |  Dashboard  |  Search  |  Alerts", fill='#f0f0f0')

arrow_down(7.9, 7.1, "REST API")

layer(6.5, "Application Layer",
      "Parsers  |  OCSF  |  Detection  |  Integrity  |  Privacy", fill='white')

arrow_down(5.9, 5.1, "SQL Queries")

layer(4.5, "Data Layer",
      "DuckDB  |  File System", fill='#f0f0f0')

# --- Caption ---
ax.text(5.0, 2.8, "Fig. 1.  System Architecture of Log Analyzer",
        ha='center', va='center', fontsize=10, fontstyle='italic')

plt.tight_layout(pad=0.2)
plt.savefig('aegis_architecture.png', dpi=300, bbox_inches='tight', facecolor='white')
plt.savefig('aegis_architecture.pdf', bbox_inches='tight', facecolor='white')
print("Saved: aegis_architecture.png and aegis_architecture.pdf")
