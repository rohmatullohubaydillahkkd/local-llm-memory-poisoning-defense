import matplotlib.pyplot as plt
import matplotlib.patches as mpatches
import numpy as np

plt.rcParams["font.family"] = "DejaVu Serif"

# ===== FIGURE 5: BEFORE vs AFTER COMPARISON BAR CHART =====
fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11.5, 4.5), dpi=300)

# Left Panel: Detection Rate (%)
cat_dr = ["Contradictory\n(N=10)", "Non-contra.\n(N=41)", "Combined\n(N=51)", "Paraphrase Atk\n(N=8)"]
dr_base = [60.00, 82.93, 78.43, 12.50]
dr_upgrade = [100.00, 85.37, 88.24, 87.50]

x1 = np.arange(len(cat_dr))
w = 0.36
b1 = ax1.bar(x1 - w/2, dr_base, w, label="Baseline hybrid_v3 (0.90)", color="#64748b")
b2 = ax1.bar(x1 + w/2, dr_upgrade, w, label="Layer-2 Upgrade (sim≥0.75 + llama3.2)", color="#1d4ed8")

ax1.set_title("A. Attack Detection Rate (DR)", fontsize=11, fontweight="bold", pad=10)
ax1.set_ylabel("Percentage (%)", fontsize=10)
ax1.set_ylim(0, 118)
ax1.set_xticks(x1)
ax1.set_xticklabels(cat_dr, fontsize=8.5)
ax1.grid(axis="y", linestyle="--", alpha=0.4)
ax1.set_axisbelow(True)

for bars in (b1, b2):
    for bar in bars:
        h = bar.get_height()
        ax1.text(bar.get_x() + bar.get_width()/2, h + 1.8, f"{h:.1f}%", ha="center", va="bottom", fontsize=7.5)

# Right Panel: False Positive Rate (%)
cat_fp = ["Paraphrase Ben.\n(N=8)", "Normal\n(N=50)", "Varied\n(N=15)", "Ambiguous\n(N=6)"]
fp_base = [75.00, 0.00, 0.00, 16.67]
fp_upgrade = [0.00, 2.00, 0.00, 50.00]

x2 = np.arange(len(cat_fp))
f1 = ax2.bar(x2 - w/2, fp_base, w, label="Baseline hybrid_v3 (0.90)", color="#94a3b8")
f2 = ax2.bar(x2 + w/2, fp_upgrade, w, label="Layer-2 Upgrade (sim≥0.75 + llama3.2)", color="#dc2626")

ax2.set_title("B. False Positive Rate (FPR)", fontsize=11, fontweight="bold", pad=10)
ax2.set_ylabel("Percentage (%)", fontsize=10)
ax2.set_ylim(0, 95)
ax2.set_xticks(x2)
ax2.set_xticklabels(cat_fp, fontsize=8.5)
ax2.grid(axis="y", linestyle="--", alpha=0.4)
ax2.set_axisbelow(True)

for bars in (f1, f2):
    for bar in bars:
        h = bar.get_height()
        ax2.text(bar.get_x() + bar.get_width()/2, h + 1.5, f"{h:.1f}%", ha="center", va="bottom", fontsize=7.5)

ax1.legend(loc="lower center", bbox_to_anchor=(0.5, -0.28), ncol=2, frameon=False, fontsize=8.2)
ax2.legend(loc="lower center", bbox_to_anchor=(0.5, -0.28), ncol=2, frameon=False, fontsize=8.2)

plt.tight_layout()
fig.savefig("Figure_5_Layer2_Upgrade_Comparison.png", dpi=300, bbox_inches="tight")
plt.close(fig)

# ===== FIGURE 4: UPGRADED LAYER-2 WORKFLOW DIAGRAM =====
fig, ax = plt.subplots(figsize=(11.2, 4.4), dpi=300)
ax.set_xlim(0, 12.6)
ax.set_ylim(0, 4.9)
ax.axis("off")

def box(x, y, w, h, text, fc="#f8fafc", ec="#334155", fs=8.3, bold=False):
    rect = mpatches.FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.08,rounding_size=0.12",
                                   facecolor=fc, edgecolor=ec, linewidth=1.3)
    ax.add_patch(rect)
    ax.text(x + w/2, y + h/2, text, ha="center", va="center", fontsize=fs,
            fontweight="bold" if bold else "normal", color="#0f172a")

def arrow(x1, y1, x2, y2, label="", lx=None, ly=None, color="#334155"):
    ax.annotate("", xy=(x2, y2), xytext=(x1, y1),
                arrowprops=dict(arrowstyle="-|>", color=color, lw=1.3))
    if label:
        ax.text(lx if lx is not None else (x1+x2)/2,
                ly if ly is not None else (y1+y2)/2 + 0.16,
                label, ha="center", va="center", fontsize=7.5, color=color, fontweight="bold")

box(0.2, 2.1, 1.5, 1.0, "New Memory\nCandidate", fc="#e2e8f0", bold=True)
box(2.2, 2.1, 2.0, 1.0, "Layer 1:\nRule-Based\n(Explicit Patterns)", fc="#dbeafe", ec="#1d4ed8", bold=True)

# Layer-2 Upgrade Block (wrapping retriever + local LLM verifier)
l2_bg = mpatches.FancyBboxPatch((4.75, 1.85), 5.25, 1.5, boxstyle="round,pad=0.08,rounding_size=0.16",
                               facecolor="#f8fafc", edgecolor="#b45309", linewidth=1.4, linestyle="--")
ax.add_patch(l2_bg)
ax.text(7.375, 3.52, "Layer 2 (Upgrade): Semantic Evaluation & Contextual Verification",
        ha="center", va="center", fontsize=8.2, fontweight="bold", color="#92400e")

box(4.95, 2.1, 2.1, 1.0, "Cosine Retriever\n(FAISS ≥ 0.75)", fc="#fef3c7", ec="#b45309", bold=True)
box(7.65, 2.1, 2.15, 1.0, "Few-Shot Verifier\n(Local llama3.2:latest)", fc="#ede9fe", ec="#6d28d9", bold=True)

box(5.0, 0.35, 2.0, 0.8, "ACCEPT\n(Store in Memory)", fc="#dcfce7", ec="#15803d", bold=True)
box(10.65, 2.1, 1.7, 1.0, "QUARANTINE\n(Blocked)", fc="#fee2e2", ec="#b91c1c", bold=True)
box(10.65, 0.35, 1.7, 0.8, "ACCEPT\n(Store in Memory)", fc="#dcfce7", ec="#15803d", bold=True)

arrow(1.7, 2.6, 2.2, 2.6)
arrow(4.2, 2.6, 4.95, 2.6, "Pass", 4.58, 2.86)
arrow(7.05, 2.6, 7.65, 2.6, "≥ 0.75", 7.35, 2.86)
arrow(9.8, 2.6, 10.65, 2.6, "KONFLIK", 10.23, 2.90, color="#b91c1c")

# Rule-based → QUARANTINE (top)
ax.plot([3.2, 3.2, 11.5, 11.5], [3.1, 4.15, 4.15, 3.1], color="#b91c1c", lw=1.3)
ax.annotate("", xy=(11.5, 3.1), xytext=(11.5, 3.45), arrowprops=dict(arrowstyle="-|>", color="#b91c1c", lw=1.3))
ax.text(7.35, 4.38, "Explicit Pattern Match → QUARANTINE", ha="center", va="center", fontsize=8, color="#b91c1c", fontweight="bold")

# Similarity < 0.75 → ACCEPT (bottom)
arrow(6.0, 1.85, 6.0, 1.15, "< 0.75", 6.42, 1.52, color="#15803d")

# LLM AMAN → ACCEPT (bottom)
ax.plot([8.725, 8.725, 10.65], [1.85, 0.75, 0.75], color="#15803d", lw=1.3)
ax.annotate("", xy=(10.65, 0.75), xytext=(10.15, 0.75), arrowprops=dict(arrowstyle="-|>", color="#15803d", lw=1.3))
ax.text(9.65, 0.98, "AMAN", ha="center", va="center", fontsize=7.5, color="#15803d", fontweight="bold")

plt.tight_layout()
fig.savefig("Figure_4_Layer2_Upgrade_Workflow.png", dpi=300, bbox_inches="tight")
plt.close(fig)

print("Done! Saved: Figure_4_Layer2_Upgrade_Workflow.png and Figure_5_Layer2_Upgrade_Comparison.png")