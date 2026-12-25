# AES-128 Fault Injection — Red Team / Blue Team

Reproduction of a published hardware-security **attack** and a published
**defence** for the same attack class, in Verilog simulation.

- **Attack:** G. Piret & J.-J. Quisquater, *A Differential Fault Attack Technique
  against SPN Structures, with Application to the AES and KHAZAD*, CHES 2003.
- **Defence:** G. Bertoni, L. Breveglieri, I. Koren, P. Maistri, V. Piuri,
  *Error Analysis and Detection Procedures for a Hardware Implementation of the
  AES*, IEEE Trans. Computers 52(4), 2003.

> The attack exploits a single-byte fault before the last MixColumns, whose
> predictable diffusion leaks the last round key. The defence attempts to detect
> this with per-byte parity prediction (concurrent error detection).

**Reproduction level:** Level 2 — same core mechanism as the papers, with faults
injected in simulation (`force`/`release`) instead of a physical glitch.

## Stage status

| Stage | Status | Result |
|---|---|---|
| `clean/` | ✅ | Iterative AES-128 core, verified 202/202 vectors |
| `attack/` | ✅ | Piret–Quisquater DFA — full key recovered |
| `defence/` | ✅ | Parity CED — detects odd-weight faults, 0 false positives |
| re-attack | ✅ | Same attack replayed — 4/12 faults caught, 8/12 slip through, key recovered again |

## Requirements

Everything runs from the VS Code integrated terminal.

```bash
brew install icarus-verilog     # Verilog simulator (iverilog + vvp)
# uv is used to create the Python venv — `make` does this automatically
```

VS Code extensions: **Verilog-HDL/SystemVerilog** (mshr-h) and **VaporView**
(opens `.vcd` waveforms in an editor tab).

## Quick start

```bash
make pipeline      # clean -> attack -> defence -> reattack -> compare
```

Or run each stage on its own: `make baseline`, `make attack`, `make defence`,
`make reattack`, `make compare`.

## Project layout

```
clean/                       clean AES-128 core + testbench
attack/                      Red Team: fault injection + DFA
defence/                     Blue Team: parity-CED core + testbench
testbench_or_experiments/    vectors, re-attack, comparison
results/                     logs, CSVs, plots, waveforms
Makefile
```

## Generated files

These are **produced by the build/scripts**, not hand-written — they reappear
when you run the relevant `make` target, so they can all be deleted and
regenerated. Everything else in the repo is source.

| File | Produced by | When |
|---|---|---|
| `clean/aes_sbox.v` | `clean/gen_sbox.py` | any build (S-box from its math definition) |
| `testbench_or_experiments/vectors.hex` | `gen_vectors.py` | `make baseline` (first time) |
| `.venv/` | `uv` | first `make` using Python *(git-ignored)* |
| `build/*.vvp` | `iverilog` | every build *(git-ignored)* |
| `results/clean.vcd` | `tb_clean.v` | `make baseline` |
| `attack/faults.txt`, `results/attack.vcd` | `attack/tb_fault.v` | `make attack` |
| `results/attack_results.txt`, `results/dfa_candidates_attack.png` | `attack/dfa_attack.py` | `make attack` |
| `defence/faults_defended.txt`, `results/defence_results.csv`, `results/defence.vcd` | `tb_defended.v` | `make defence` |
| `results/defence_detection.png` | `defence/analyze_defence.py` | `make defence` |
| `testbench_or_experiments/reattack_faults.txt`, `results/reattack_results.csv`, `results/reattack.vcd` | `tb_reattack.v` | `make reattack` |
| `results/reattack_results.txt`, `results/dfa_candidates_reattack.png` | `dfa_attack.py` | `make reattack` |
| `results/comparison_table.txt` | `testbench_or_experiments/compare.py` | `make compare` |

All generated files are git-ignored — only hand-written source is tracked.
Each stage prints its summary to the terminal; `results/` holds the data files
and plots. Run `make pipeline` to regenerate everything.

---

## Clean baseline — `make baseline`

1. Generates `clean/aes_sbox.v` from its mathematical definition (`gen_sbox.py`).
2. Creates `.venv` and generates `testbench_or_experiments/vectors.hex`:
   2 official FIPS-197 vectors + 200 random vectors whose expected ciphertext
   comes from **pycryptodome** (an independent reference).
3. Simulates `clean/aes_core.v` against every vector.

**Outputs** (`results/`): `clean.vcd`. (The pass/fail summary prints to the
terminal.)

**Expected result:**

```
CLEAN BASELINE: 202 / 202 vectors passed, 0 failed
Latency: 11 clock cycles per block (start -> done)
```

> The `$readmemh ... Not enough words` warning is expected — the vector array is
> sized for 1024 entries and the file holds 202.

**In the waveform (`clean.vcd`):** `tb_clean.dut.round_o` counts 1→10,
`tb_clean.dut.state_o` is the AES state after each round, plus `done` /
`ciphertext`. For vector 0 (FIPS-197 Appendix B) the state after the initial
AddRoundKey is `193de3bea0f4e22b9ac68d2ae9f84808`, matching the paper's table.

---

## Attack (Red Team) — `make attack`

1. Simulates the clean core while injecting a single-byte fault at the **input of
   round 9** (`attack/tb_fault.v`, via `force`/`release` on `dut.state` — the
   clean core is **not** modified). Faults go into state bytes 0,1,2,3 with 3
   values each = 12 faulty ciphertexts, covering all 4 columns.
2. Runs the Piret–Quisquater DFA (`attack/dfa_attack.py`) to recover round key
   10, then inverts the key schedule to recover the 128-bit master key.

**Fault model:** one corrupted byte at the input of round 9 spreads through round
9's MixColumns to a single column (4 bytes); round 10 (no MixColumns) scatters
those to 4 ciphertext bytes. Each faulty ciphertext leaks 4 bytes of K10;
≥2 faults per column make those bytes unique.

**Outputs** (`results/`): `attack_results.txt`, `dfa_candidates_attack.png`,
`attack.vcd`, and `attack/faults.txt` (DFA input). (The key-recovery result
prints to the terminal.)

**Expected result:**

```
each fault corrupts exactly 4 ciphertext bytes
recovered master = 000102030405060708090a0b0c0d0e0f  (MATCH)
```

**Evidence for the report:** clean vs faulty ciphertext (wrong output); 4 bytes
corrupted per fault (confirms the model); full key recovered from 12 faulty
ciphertexts; candidate-collapse plot (1 fault/column leaves many candidates,
2+ pin the key).

---

## Defence (Blue Team) — `make defence`

**Defended core:** `defence/aes_core_parity.v` — the clean core plus one
predicted parity bit per state byte (`pstate`). Each cycle the predicted parity
of the next state is computed from the current state through the round
(parity-augmented S-box, parity permutation for ShiftRows, a closed-form
MixColumns parity predictor, and round-key byte parities). A checker compares
`parity(state)` against `pstate` every cycle; a mismatch asserts `error` and the
ciphertext is suppressed (forced to 0).

**Testbench** (`defence/tb_defended.v`) runs three phases:

| Phase | What it does |
|---|---|
| 1 | No fault, all 202 vectors → ciphertext still correct, `error = 0` |
| 2 | Single-byte faults of Hamming weight 1..8 at the round-9 input |
| 3 | Replay the Red Team's exact 12 faults through the defended core |

**Outputs** (`results/`): `defence_results.csv`, `defence_detection.png`,
`defence.vcd`, and `defence/faults_defended.txt`. (The phase summary prints to
the terminal.)

**Measured results (honest):**

- **Phase 1:** 202/202 correct, 0 false alarms → parity prediction is exact.
- **Phase 2:** 4/8 detected. Parity catches every **odd**-weight fault
  (weights 1,3,5,7, incl. all single-bit faults) and **misses** every
  **even**-weight fault (2,4,6,8) — the known limitation of a single parity bit.
- **Phase 3:** only 4/12 of the Red Team's faults are detected, because masks
  `0x1b` and `0x2d` have even weight (4 bits) and slip past the check; only
  `0x7a` (weight 5) is caught per column.

**Effect on the attack:** running the DFA on `defence/faults_defended.txt` still
recovers the **full** key — suppressing one of three faults per column leaves two
usable faulty ciphertexts, which is enough. So the defence **reduces** leakage
(blocks 1/3 of faults, 0 false positives, 100% of odd-weight faults) but does
**not prevent** key recovery. This is the documented weakness of single-bit
parity CED and motivates the re-attack.

---

## Re-attack (bonus) + comparison — `make reattack` / `make compare`

To keep this a fair before/after test, the re-attack replays the **exact same
attack** (masks `1b`, `2d`, `7a`) against the **defended** core — only the
defence changes, not the attack. Single-bit parity only reacts to an **odd**
number of flipped bits, so per column the defence catches the odd-weight fault
(`7a`, weight 5) and blanks its output, but the two even-weight faults (`1b`,
`2d`, weight 4) slip through — which is still enough faulty ciphertexts for the
DFA to recover the key.

`testbench_or_experiments/tb_reattack.v` drives the defended core;
`attack/dfa_attack.py` is reused (it takes a faults-file path + label:
`python attack/dfa_attack.py <faults_file> <label>`).

**Outputs** (`results/`): `reattack_results.csv`, `reattack_results.txt`,
`dfa_candidates_reattack.png`, `reattack.vcd`, `comparison_table.txt`. (The
results print to the terminal.)

**Measured re-attack result:**

- Same 12 faults as the attack: 4/12 caught & suppressed (the `7a` per column),
  8/12 slipped through (the `1b`/`2d` per column).
- Full key recovered again: `000102030405060708090a0b0c0d0e0f` (MATCH), now from
  only 2 faults per column instead of 3.

## Comparison table

| Condition | Result |
|---|---|
| Clean system | 202/202 correct ciphertexts, `error = 0` |
| Attacked system | Full 128-bit key recovered from 12 faulty ciphertexts |
| Attacked + defence (same attack) | Defence catches the odd-weight fault per column (4/12) and blanks its output; the even-weight faults (8/12) slip through, so the key is still recovered → **leakage reduced, not stopped** |

## The four required questions

1. **Weakness exploited?** A single-byte fault before the last MixColumns diffuses
   predictably, leaking the last round key.
2. **Proof the attack worked?** Full 128-bit key recovered from 12 faulty
   ciphertexts, matching the true key.
3. **How the defence detects it?** Predicted per-byte parity; a mismatch asserts
   `error` and suppresses the output.
4. **After the defence?** Replaying the same attack, the defence catches the
   odd-weight fault per column (4/12) and suppresses it, but the even-weight
   faults (8/12) slip through and the key is recovered again — the defence
   **reduces but does not prevent** the attack.

---

## Design summary (`clean/aes_core.v`)

- One round per clock; round keys expanded on the fly (no key RAM).
- 16 S-boxes for SubBytes + 4 for key expansion.
- Ports: `clk, rst_n, start, key, plaintext → ciphertext, done, busy`, plus debug
  ports `round_o` and `state_o`.

## Code provenance

All Verilog and Python in this repository was written for this project.
Third-party: **pycryptodome** (reference AES, used only to compute expected
ciphertexts) and **Icarus Verilog** (simulator).
