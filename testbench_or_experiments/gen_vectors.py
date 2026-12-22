#!/usr/bin/env python3
"""Generate AES-128 test vectors for the clean-baseline testbench.

Vectors 0-1 are the official FIPS-197 examples (Appendix B and C.1).
The rest are random key/plaintext pairs whose expected ciphertext is computed
with an independent reference implementation (pycryptodome), so the Verilog
core is checked against code we did not write.

Output: testbench_or_experiments/vectors.hex, one line per vector:
    key(32 hex) | plaintext(32 hex) | ciphertext(32 hex)
"""
import argparse
import os
from pathlib import Path

from Crypto.Cipher import AES

FIPS_VECTORS = [
    # FIPS-197 Appendix B
    ("2b7e151628aed2a6abf7158809cf4f3c",
     "3243f6a8885a308d313198a2e0370734",
     "3925841d02dc09fbdc118597196a0b32"),
    # FIPS-197 Appendix C.1
    ("000102030405060708090a0b0c0d0e0f",
     "00112233445566778899aabbccddeeff",
     "69c4e0d86a7b0430d8cdb78070b4c55a"),
]


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("-n", type=int, default=200, help="number of random vectors")
    ap.add_argument("--seed", type=int, default=2026)
    args = ap.parse_args()

    import random
    rng = random.Random(args.seed)

    lines = []
    for k, p, c in FIPS_VECTORS:
        # Sanity-check the reference library against FIPS-197 too
        assert AES.new(bytes.fromhex(k), AES.MODE_ECB).encrypt(bytes.fromhex(p)).hex() == c
        lines.append(k + p + c)

    for _ in range(args.n):
        k = rng.randbytes(16)
        p = rng.randbytes(16)
        c = AES.new(k, AES.MODE_ECB).encrypt(p)
        lines.append(k.hex() + p.hex() + c.hex())

    out = Path(__file__).with_name("vectors.hex")
    out.write_text("\n".join(lines) + "\n")
    print(f"wrote {len(lines)} vectors to {out}")


if __name__ == "__main__":
    main()
