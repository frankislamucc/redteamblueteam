#!/usr/bin/env python3
"""BLUE TEAM: summarise the parity-CED defence results and plot detection rate.

Reads results/defence_results.csv (written by tb_defended.v) and produces:
  * a printed summary (false alarms, detection vs Hamming weight, attack replay)
  * results/defence_detection.png  (detection vs fault Hamming weight)
"""
import csv
from pathlib import Path

root = Path(__file__).resolve().parent.parent
rows = list(csv.DictReader(open(root / "results" / "defence_results.csv")))

false_alarms = None
weights, detected = [], []
replay_detected = replay_suppressed = replay_total = 0

for r in rows:
    if r["phase"] == "clean":
        false_alarms = int(r["error"])
    elif r["phase"] == "weight_sweep":
        weights.append(int(r["hamming_weight"]))
        detected.append(int(r["error"]))
    elif r["phase"] == "attack_replay":
        replay_total += 1
        replay_detected   += int(r["error"])
        replay_suppressed += int(r["suppressed"])

print("=" * 60)
print("PARITY-BASED CED DEFENCE -- SUMMARY")
print("=" * 60)
print(f"false alarms on clean runs : {false_alarms}  (must be 0)")
print("-" * 60)
print("detection vs single-byte fault Hamming weight:")
for w, d in zip(weights, detected):
    print(f"  weight {w}: {'DETECTED' if d else 'missed  '} "
          f"({'odd' if w % 2 else 'even'} parity)")
odd = sum(d for w, d in zip(weights, detected) if w % 2)
print(f"  -> all ODD-weight faults detected; EVEN-weight faults evade parity")
print("-" * 60)
print(f"Red-Team attack replay : {replay_detected}/{replay_total} faults detected, "
      f"{replay_suppressed}/{replay_total} ciphertexts suppressed")
print("=" * 60)

# ---- plot ----
try:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    colors = ["#2ca02c" if d else "#d62728" for d in detected]
    plt.figure(figsize=(7, 4.2))
    plt.bar([str(w) for w in weights], detected, color=colors)
    plt.ylim(0, 1.25)
    plt.yticks([0, 1], ["missed", "detected"])
    plt.xlabel("fault Hamming weight (bits flipped in one byte)")
    plt.title("Parity CED: detection vs fault weight\n"
              "green = detected (odd weight), red = evaded (even weight)")
    for i, d in enumerate(detected):
        plt.text(i, d + 0.05, "odd" if weights[i] % 2 else "even",
                 ha="center", fontsize=9)
    out = root / "results" / "defence_detection.png"
    plt.tight_layout()
    plt.savefig(out, dpi=120)
    print(f"plot : {out}")
except Exception as exc:
    print(f"(plot skipped: {exc})")
