import matplotlib.pyplot as plt
import matplotlib.patches as patches

# IEEE Style Configuration
plt.rcParams['font.family'] = 'serif'
plt.rcParams['font.serif'] = ['Times New Roman'] + plt.rcParams['font.serif']

fig, ax = plt.subplots(figsize=(7, 3.5)) 
ax.set_xlim(0, 1)
ax.set_ylim(0, 1)
ax.axis('off')

# Professional Green Palette
dark_green = '#004d00'   
med_green = '#2e7d32'    
light_bg = '#f1f8e9'     

# --- Box 1: Traditional SIEM (Reduced width to 0.35 for more center gap) ---
box1 = patches.FancyBboxPatch((0.05, 0.18), 0.35, 0.62, boxstyle="round,pad=0.02",
                             fill=True, facecolor=light_bg, edgecolor=dark_green, lw=1.2)
ax.add_patch(box1)
ax.text(0.225, 0.74, 'Traditional Cloud SIEM\n(Energy Intensive)', ha='center', va='center', 
        fontsize=10, fontweight='bold', color=dark_green)
ax.plot([0.08, 0.37], [0.68, 0.68], color=dark_green, lw=0.8) 
ax.text(0.08, 0.43, "• High Network Bandwidth\n• Massive Server Farms\n• Continuous Power Draw\n• High Carbon Footprint", 
        ha='left', va='center', fontsize=9, linespacing=1.8, color=dark_green)

# --- Transition Arrow (Increased spacing) ---
# Arrow moved down slightly, text moved up to avoid overlapping lines
ax.annotate('', xy=(0.58, 0.42), xytext=(0.42, 0.42),
            arrowprops=dict(arrowstyle='-|>', color=med_green, lw=2, mutation_scale=20))

# "Green IT Optimization" Text - Added more vertical clearance
ax.text(0.50, 0.58, 'GREEN IT\nOPTIMIZATION', ha='center', va='center', 
        fontsize=9, fontweight='bold', color=med_green, linespacing=1.2)

# --- Box 2: Proposed Green SIEM (Reduced width to 0.35) ---
box2 = patches.FancyBboxPatch((0.60, 0.18), 0.35, 0.62, boxstyle="round,pad=0.02",
                             fill=True, facecolor=light_bg, edgecolor=dark_green, lw=1.5)
ax.add_patch(box2)
ax.text(0.775, 0.74, 'Proposed Green SIEM\n(Edge-Native)', ha='center', va='center', 
        fontsize=10, fontweight='bold', color=dark_green)
ax.plot([0.63, 0.92], [0.68, 0.68], color=dark_green, lw=0.8) 
ax.text(0.63, 0.43, "• Air-Gapped (Zero Tx)\n• Local Edge Compute\n• Optimized Math Models\n• Minimal Energy Footprint", 
        ha='left', va='center', fontsize=9, linespacing=1.8, color=dark_green)

# --- Formal IEEE Caption ---
plt.text(0.5, 0.05, 'Fig. 1.  Sustainable security architecture methodology for green IT transition.', 
         ha='center', va='center', fontsize=10, fontfamily='serif')

plt.tight_layout()
plt.savefig('ieee_methodology_spaced.png', dpi=300, bbox_inches='tight')
plt.show()
