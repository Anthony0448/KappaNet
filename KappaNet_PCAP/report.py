"""Render the held-out counts and alert decisions from a finished training run."""
import argparse
import json
from pathlib import Path
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.lines import Line2D
import pandas as pd

def render(folder):
    folder = Path(folder)
    report = json.loads((folder / "metrics.json").read_text())
    rows = pd.read_csv(folder / "test_predictions.csv")
    lines = ["# Held-out pilot results", "",
             "| Method | Burst windows detected | Ordinary windows flagged | Calibration false alarms |",
             "|---|---:|---:|---:|"]
    for name, key, calibration in [
            ("SYN-count rule", "count_rule", "observed_count_validation_fpr"),
            ("Peak-per-second rule", "peak_rule", "observed_peak_validation_fpr"),
            ("Isolation Forest", "isolation_forest", "observed_validation_fpr")]:
        m = report[key]
        lines.append(f"| {name} | {m['TP']}/{m['TP']+m['FN']} ({m['recall']:.1%}) "
                     f"| {m['FP']}/{m['TN']+m['FP']} ({m['false_positive_rate']:.1%}) "
                     f"| {report[calibration]:.1%} |")
    lines.extend(["", "| Held-out session | Total SYNs per 10 s (range) | Busiest second (range) |",
                  "|---|---:|---:|"])
    for session in ["ordinary_test", "burst_test"]:
        group = rows[rows.session_id == session]
        total = group.syn_packets
        peak = group.peak_syn_per_second
        lines.append(f"| {session} | {total.min()}–{total.max()} | {peak.min()}–{peak.max()} |")
    lines.extend(["", "All thresholds used a benign calibration target of "
                  f"{report['target_validation_fpr']:.0%}. Tied scores can yield different observed rates.",
                  "These rates describe the held-out two-VM workloads.", "",
                  "![Alert timeline](timeline.png)", ""])
    text = "\n".join(lines)
    (folder / "results.md").write_text(text)
    fig, axes = plt.subplots(2, 1, figsize=(10, 4.6), constrained_layout=True)
    for ax, (session, title) in zip(axes, [("ordinary_test", "Held-out ordinary traffic"),
                                           ("burst_test", "Held-out burst blocks")]):
        g = rows[rows.session_id == session].sort_values("window_start")
        if g.empty:
            raise ValueError("Missing test session: " + session)
        x = (g.window_start - g.window_start.min()) / 60
        for offset, flag in enumerate(["count_alert", "peak_alert", "alert"]):
            values = g[flag].astype(str).str.lower().map({"true": True, "false": False})
            if values.isna().any():
                raise ValueError("Invalid prediction value")
            ax.scatter(x, [offset] * len(g), s=19, color="#b6c2cc")
            ax.scatter(x[values], [offset] * int(values.sum()), s=28, color="#b44420", zorder=3)
        ax.set(yticks=[0, 1, 2], yticklabels=["Count rule", "Peak rule", "Isolation Forest"], ylim=(-0.45, 2.45),
               title=title, xlabel="Minutes since first evaluated window in this session")
        ax.spines[["top", "right"]].set_visible(False)
        ax.grid(axis="x", alpha=0.2)
    handles = [Line2D([], [], marker="o", linestyle="", color=c, label=l)
               for c, l in [("#b6c2cc", "Evaluated, no alert"), ("#b44420", "Alert")]]
    axes[0].legend(handles=handles, loc="upper right", bbox_to_anchor=(1, 1.36), ncol=2, frameon=False)
    fig.savefig(folder / "timeline.png", dpi=160)
    plt.close(fig)
    print(text)

if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("folder")
    render(p.parse_args().folder)
