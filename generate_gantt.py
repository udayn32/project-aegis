"""
IEEE-style Gantt Chart for Capstone Project Timeline
Clean, formal, black-and-white with proper alignment.
"""
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
import matplotlib.dates as mdates
from datetime import datetime, timedelta

plt.rcParams.update({
    'font.family': 'serif',
    'font.serif': ['Times New Roman', 'DejaVu Serif'],
    'font.size': 9,
})

# --- Task data (name, start_date, end_date) ---
tasks = [
    ("Capstone Orientation &\nDomain Finalization",        "2025-01-12", "2025-01-18"),
    ("Industry Interaction &\nProblem Identification",      "2025-01-19", "2025-02-01"),
    ("Literature Review &\nGap Analysis",                   "2025-02-02", "2025-02-08"),
    ("Problem Definition &\nProject Planning",              "2025-02-09", "2025-02-15"),
    ("System Design &\nArchitecture",                       "2025-02-16", "2025-02-22"),
    ("Presentation-I\n(Problem, Review & Design)",          "2025-02-23", "2025-02-23"),
    ("Project Implementation\nPhase",                       "2025-02-24", "2025-03-15"),
    ("Testing &\nResult Analysis",                          "2025-03-16", "2025-03-22"),
    ("Project Documentation &\nReport Preparation",         "2025-03-23", "2025-03-29"),
    ("Presentation-II\n(Final Demo & Evaluation)",          "2025-03-30", "2025-03-30"),
]

# Parse dates
task_names = []
start_dates = []
durations = []

for name, s, e in tasks:
    task_names.append(name)
    sd = datetime.strptime(s, "%Y-%m-%d")
    ed = datetime.strptime(e, "%Y-%m-%d")
    start_dates.append(sd)
    dur = (ed - sd).days + 1  # inclusive
    durations.append(max(dur, 1))

# Reverse for top-to-bottom display
task_names = task_names[::-1]
start_dates = start_dates[::-1]
durations = durations[::-1]

# --- Figure ---
fig, ax = plt.subplots(1, 1, figsize=(10, 5.5))
fig.patch.set_facecolor('white')

bar_height = 0.55
y_positions = range(len(task_names))

# Alternate fill patterns for IEEE B&W clarity
fills = ['#333333', '#666666'] * 5

for i, (y, sd, dur) in enumerate(zip(y_positions, start_dates, durations)):
    ax.barh(y, dur, left=sd, height=bar_height,
            color=fills[i % 2], edgecolor='black', linewidth=0.8)
    # Duration label on bar
    mid = sd + timedelta(days=dur / 2)
    if dur >= 5:
        ax.text(mid, y, f"{dur}d", ha='center', va='center',
                fontsize=7.5, color='white', fontweight='bold')

# Y axis
ax.set_yticks(y_positions)
ax.set_yticklabels(task_names, fontsize=8)

# X axis: date formatting
ax.xaxis.set_major_locator(mdates.WeekdayLocator(byweekday=mdates.SU))
ax.xaxis.set_major_formatter(mdates.DateFormatter('%d-%b'))
ax.xaxis.set_minor_locator(mdates.DayLocator())

# Extend x range slightly
x_min = min(start_dates) - timedelta(days=2)
x_max = max(sd + timedelta(days=d) for sd, d in zip(start_dates, durations)) + timedelta(days=2)
ax.set_xlim(x_min, x_max)

plt.xticks(fontsize=8, rotation=45, ha='right')

# Grid
ax.xaxis.grid(True, which='major', color='#cccccc', linewidth=0.5, linestyle='--')
ax.set_axisbelow(True)

# Borders
for spine in ['top', 'right']:
    ax.spines[spine].set_visible(False)
ax.spines['left'].set_linewidth(0.8)
ax.spines['bottom'].set_linewidth(0.8)

# Presentation markers (diamonds)
for i_orig, (name, s, e) in enumerate([(n, s, e) for n, s, e in
    [("Capstone Orientation &\nDomain Finalization",        "2025-01-12", "2025-01-18"),
     ("Industry Interaction &\nProblem Identification",      "2025-01-19", "2025-02-01"),
     ("Literature Review &\nGap Analysis",                   "2025-02-02", "2025-02-08"),
     ("Problem Definition &\nProject Planning",              "2025-02-09", "2025-02-15"),
     ("System Design &\nArchitecture",                       "2025-02-16", "2025-02-22"),
     ("Presentation-I\n(Problem, Review & Design)",          "2025-02-23", "2025-02-23"),
     ("Project Implementation\nPhase",                       "2025-02-24", "2025-03-15"),
     ("Testing &\nResult Analysis",                          "2025-03-16", "2025-03-22"),
     ("Project Documentation &\nReport Preparation",         "2025-03-23", "2025-03-29"),
     ("Presentation-II\n(Final Demo & Evaluation)",          "2025-03-30", "2025-03-30")]]):
    if "Presentation" in name:
        y_rev = len(tasks) - 1 - i_orig
        d = datetime.strptime(s, "%Y-%m-%d")
        ax.plot(d, y_rev, marker='D', color='black', markersize=8, zorder=5)

# Caption
fig.text(0.5, 0.01, "Fig. 2.  Project Timeline — Gantt Chart",
         ha='center', fontsize=10, fontstyle='italic', color='black')

plt.tight_layout(rect=[0, 0.04, 1, 1])
plt.savefig('gantt_chart.png', dpi=300, bbox_inches='tight', facecolor='white')
plt.savefig('gantt_chart.pdf', bbox_inches='tight', facecolor='white')
print("Saved: gantt_chart.png and gantt_chart.pdf")
