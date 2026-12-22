from itertools import product
from pathlib import Path
import sys

def _gmul(a, b):
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1B
        b >>= 1
    return p

def _ginv(a):
    if a == 0:
        return 0
    r, e, base = 1, 254, a
    while e:
        if e & 1:
            r = _gmul(r, base)
        base = _gmul(base, base)
        e >>= 1
    return r

def _affine(x):
    rot = lambda v, n: ((v << n) | (v >> (8 - n))) & 0xFF
    return x ^ rot(x, 1) ^ rot(x, 2) ^ rot(x, 3) ^ rot(x, 4) ^ 0x63

SBOX = [_affine(_ginv(i)) for i in range(256)]
INV_SBOX = [0] * 256
for i, v in enumerate(SBOX):
    INV_SBOX[v] = i

RCON = [0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36]
MC = [[2, 3, 1, 1],
      [1, 2, 3, 1],
      [1, 1, 2, 3],
      [3, 1, 1, 2]]

def diag_positions(col):
    return [r + 4 * ((col - r) % 4) for r in range(4)]

def invert_key_schedule(k10):
    w = [list(k10[4 * j:4 * j + 4]) for j in range(4 * 11)][:4]
    W = {40 + j: list(k10[4 * j:4 * j + 4]) for j in range(4)}
    for i in range(43, 3, -1):
        if i % 4 == 0:
            prev = W[i - 1]
            rot = prev[1:] + prev[:1]
            sub = [SBOX[b] for b in rot]
            sub[0] ^= RCON[i // 4]
            W[i - 4] = [W[i][j] ^ sub[j] for j in range(4)]
        else:
            W[i - 4] = [W[i][j] ^ W[i - 1][j] for j in range(4)]
    return bytes(W[0] + W[1] + W[2] + W[3])

def column_candidates(correct, faulty, col):
    pos = diag_positions(col)
    x  = [correct[p] for p in pos]
    xf = [faulty[p]  for p in pos]
    cands = set()
    for frow in range(4):
        for e in range(1, 256):
            D = [_gmul(MC[r][frow], e) for r in range(4)]
            per_byte = []
            for r in range(4):
                ks = [k for k in range(256)
                      if INV_SBOX[x[r] ^ k] ^ INV_SBOX[xf[r] ^ k] == D[r]]
                per_byte.append(ks)
                if not ks:
                    break
            else:
                cands.update(product(*per_byte))
    return cands

def which_column(correct, faulty):
    diff = {p for p in range(16) if correct[p] != faulty[p]}
    for col in range(4):
        if set(diag_positions(col)) == diff:
            return col
    return None

def parse(path):
    key = pt = correct = None
    faults = []
    for line in Path(path).read_text().split("\n"):
        t = line.split()
        if not t:
            continue
        if t[0] == "KEY":
            key = bytes.fromhex(t[1])
        elif t[0] == "PT":
            pt = bytes.fromhex(t[1])
        elif t[0] == "CORRECT":
            correct = bytes.fromhex(t[1])
        elif t[0] == "FAULT":
            faults.append(bytes.fromhex(t[3]))
    if correct is None or not faults:
        sys.exit(f"ERROR: no usable data in {path}")
    return key, pt, correct, faults

def main():
    root = Path(__file__).resolve().parent.parent
    faults_path = Path(sys.argv[1]) if len(sys.argv) > 1 else root / "attack" / "faults.txt"
    label = sys.argv[2] if len(sys.argv) > 2 else "attack"
    key, pt, correct, faults = parse(faults_path)
    by_col = {c: [] for c in range(4)}
    skipped = 0
    for f in faults:
        c = which_column(correct, f)
        if c is None:
            skipped += 1
        else:
            by_col[c].append(f)

    print("=" * 60)
    print("PIRET-QUISQUATER DFA ON AES-128")
    print("=" * 60)
    print(f"correct ciphertext : {correct.hex()}")
    print(f"faulty ciphertexts : {len(faults)} ({skipped} not single-column)")
    for c in range(4):
        print(f"  column {c}: {len(by_col[c])} faults "
              f"(ct positions {diag_positions(c)})")
    print("-" * 60)

    k10 = [None] * 16
    history = {c: [] for c in range(4)}
    ok = True
    for col in range(4):
        pos = diag_positions(col)
        inter = None
        for f in by_col[col]:
            cand = column_candidates(correct, f, col)
            inter = cand if inter is None else (inter & cand)
            history[col].append(len(inter))
        if not inter:
            print(f"column {col}: FAILED (no consistent key)")
            ok = False
            continue
        if len(inter) > 1:
            print(f"column {col}: {len(inter)} candidates remain "
                  f"(need more faults for a unique key)")
            ok = False
        key4 = sorted(inter)[0]
        for r in range(4):
            k10[pos[r]] = key4[r]
        print(f"column {col}: recovered K10 bytes "
              f"{[f'{b:02x}' for b in key4]} at positions {pos}")

    print("-" * 60)
    k10b = bytes(b if b is not None else 0 for b in k10)
    print(f"recovered K10      : {k10b.hex()}")

    master = invert_key_schedule(k10b)
    print(f"recovered master   : {master.hex()}")
    if key is not None:
        print(f"true master key    : {key.hex()}")
        match = ok and master == key
        print(f"RESULT : {'*** KEY RECOVERED (MATCH) ***' if match else 'NO MATCH'}")

    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
        plt.figure(figsize=(7, 4.5))
        for col in range(4):
            h = history[col]
            if h:
                plt.plot(range(1, len(h) + 1), h, marker="o", label=f"column {col}")
        plt.yscale("log")
        plt.xlabel("number of faulty ciphertexts used (per column)")
        plt.ylabel("key candidates remaining (log scale)")
        plt.title("DFA on AES-128: key-space collapse per fault")
        plt.grid(True, which="both", alpha=0.3)
        plt.legend()
        out = root / "results" / f"dfa_candidates_{label}.png"
        out.parent.mkdir(exist_ok=True)
        plt.tight_layout()
        plt.savefig(out, dpi=120)
        print(f"plot               : {out}")
    except Exception as exc:
        print(f"(plot skipped: {exc})")

    rpt = root / "results" / f"{label}_results.txt"
    with open(rpt, "w") as fh:
        fh.write("Piret-Quisquater DFA on AES-128 -- results\n")
        fh.write(f"correct ciphertext : {correct.hex()}\n")
        fh.write(f"faulty ciphertexts : {len(faults)}\n")
        fh.write(f"recovered K10      : {k10b.hex()}\n")
        fh.write(f"recovered master   : {master.hex()}\n")
        if key is not None:
            fh.write(f"true master key    : {key.hex()}\n")
            fh.write(f"result             : {'MATCH' if (ok and master==key) else 'NO MATCH'}\n")
    print(f"summary            : {rpt}")

    sys.exit(0 if (key is None or (ok and master == key)) else 1)

if __name__ == "__main__":
    main()
