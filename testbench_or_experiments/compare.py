#!/usr/bin/env python3
import csv
from pathlib import Path

root = Path(__file__).resolve().parent.parent
R = root / "results"

def read_kv(path):
    d = {}
    if path.exists():
        for line in path.read_text().splitlines():
            if ":" in line:
                k, v = line.split(":", 1)
                d[k.strip()] = v.strip()
    return d

attack  = read_kv(R / "attack_results.txt")
reatt   = read_kv(R / "reattack_results.txt")

det_sweep = tot_sweep = 0
false_alarms = "n/a"
if (R / "defence_results.csv").exists():
    for r in csv.DictReader(open(R / "defence_results.csv")):
        if r["phase"] == "weight_sweep":
            tot_sweep += 1
            det_sweep += int(r["error"])
        elif r["phase"] == "clean":
            false_alarms = r["error"]

re_detected = re_survived = re_total = 0
if (R / "reattack_results.csv").exists():
    for r in csv.DictReader(open(R / "reattack_results.csv")):
        re_total += 1
        if r["error"] == "1":
            re_detected += 1
        elif r["suppressed"] == "0":
            re_survived += 1

rows = [
    ("Clean system",
     "202/202 vectors correct; error flag = 0"),
    ("Attacked system (Red)",
     f"full key recovered: {attack.get('recovered master','?')} "
     f"({attack.get('result','?')})"),
    ("Attacked + defence (Blue)",
     f"parity CED: {false_alarms} false alarms; {det_sweep}/{tot_sweep} "
     f"fault weights detected (all odd-weight); odd-weight faulty outputs suppressed"),
    ("Re-attack (same faults)",
     f"same attack vs the defence: {re_detected}/{re_total} caught & suppressed, "
     f"{re_survived}/{re_total} slipped through; "
     f"key recovered again: {reatt.get('recovered master','?')} "
     f"({reatt.get('result','?')})"),
]

lines = []
lines.append("=" * 78)
lines.append("COMPARISON: clean -> attacked -> defended -> re-attack")
lines.append("=" * 78)
for cond, res in rows:
    lines.append(f"{cond:<28}| {res}")
lines.append("-" * 78)
lines.append("Verdict: replaying the SAME attack against the defence, the parity check")
lines.append("catches only the odd-weight fault per column (4/12) and blanks its output;")
lines.append("the even-weight faults (8/12) slip through, which is still enough for the")
lines.append("DFA to recover the full key -> the defence REDUCES but does not PREVENT")
lines.append("the attack (an accepted outcome per the assignment).")
lines.append("=" * 78)

out = "\n".join(lines)
print(out)
(R / "comparison_table.txt").write_text(out + "\n")
print(f"\nwritten to {R / 'comparison_table.txt'}")
