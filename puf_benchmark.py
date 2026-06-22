#!/usr/bin/env python3
"""
Execution-Time Benchmark of the SRAM PUF Fuzzy-Extractor (software proxy)
========================================================================
Split out of crypto_benchmark.py because a PUF is a HARDWARE ANCHOR, not a CPU
algorithm, so its timing is NOT comparable to the signature/KEM/primitive rows
in the main suite.

What this measures
------------------
ONLY the software fuzzy-extractor + KDF compute for the REP (reproduce) step:
take the noisy SRAM power-up response, error-correct it back to the enrolled
codeword with a repetition code, and derive the stable key.

CAVEAT: the real anchor latency on hardware is dominated by silicon-bound steps
a sandbox cannot time -- SRAM power-up/settling, helper-data fetch, the
SP 800-90B health tests. Treat this as an indicative *lower bound* on the
algorithmic portion, not the device's real reconstruction latency.

Construction
------------
Code-offset fuzzy extractor with a repetition inner code:
  seed length L_k = 256 bits, repetition r = 11 (corrects <=5 flips/block),
  raw response = 256*11 = 2816 bits; injected bit-error rate ~12%.

Like the main suite, the only reported metric is EXECUTION TIME: the operation
runs `iters` times and the per-call times are averaged (mean), with median and
stdev kept for context.

Run
---
    python puf_benchmark.py
    python puf_benchmark.py --iterations 5000
"""

import os
import csv
import time
import hmac
import hashlib
import secrets
import argparse
import statistics
from dataclasses import dataclass

# PUF fuzzy-extractor parameters
L_K = 256          # secret-seed bits
R = 11             # repetition factor (majority-corrects up to 5 flips/block)
N = L_K * R        # raw SRAM response bits
BER = 0.12         # per-bit error rate between enrollment and reconstruction


def time_op(fn, iters, warmup=3):
    """Run `fn` `iters` times; return (mean_ms, median_ms, stdev_ms).

    mean_ms is the headline metric: the average per-call execution time.
    """
    for _ in range(warmup):
        fn()
    samples = []
    for _ in range(iters):
        t0 = time.perf_counter_ns()
        fn()
        samples.append((time.perf_counter_ns() - t0) / 1e6)  # ns -> ms
    return (
        statistics.fmean(samples),
        statistics.median(samples),
        statistics.pstdev(samples) if len(samples) > 1 else 0.0,
    )


@dataclass
class OpResult:
    operation: str
    family: str
    impl: str
    avg_ms: float        # <-- headline: average execution time over `iters` runs
    median_ms: float
    stdev_ms: float
    iters: int
    detail: str = ""
    note: str = ""


def bench_puf(iters):
    def rep_decode(code_bits):
        seed = bytearray(L_K)
        for i in range(L_K):
            base = i * R
            s = sum(code_bits[base:base + R])
            seed[i] = 1 if s * 2 > R else 0
        return seed

    def hkdf(seed_bits):
        seed_bytes = bytes(
            sum(seed_bits[i + k] << (7 - k) for k in range(8))
            for i in range(0, L_K, 8)
        )
        return hmac.new(b"pauth-puf-salt", seed_bytes, hashlib.sha256).digest()

    # --- enrollment (GEN): build the helper data once, off the timed path ---
    k = [secrets.randbits(1) for _ in range(L_K)]
    codeword = bytearray(N)
    for i, b in enumerate(k):
        codeword[i * R:i * R + R] = bytes([b]) * R
    w_enroll = bytearray(b & 1 for b in secrets.token_bytes(N))
    helper = bytearray(w_enroll[i] ^ codeword[i] for i in range(N))
    key_ref = hkdf(k)

    # noisy reconstruction read of the same response
    noisy = bytearray(w_enroll)
    for _ in range(int(N * BER)):
        noisy[secrets.randbelow(N)] ^= 1

    # --- REP (reconstruction on power-up): the timed operation ---
    def rep():
        cprime = bytearray(noisy[i] ^ helper[i] for i in range(N))
        return hkdf(rep_decode(cprime))

    assert rep() == key_ref  # decoding recovers the enrolled key

    avg, median, stdev = time_op(rep, iters)
    return OpResult(
        "SRAM PUF FE reconstruct", "hardware-anchor", "software-proxy",
        avg, median, stdev, iters, detail=f"helper {N // 8} B",
        note="ANCHOR not signature; FE+KDF compute only, excludes silicon latency",
    )


def parse_args():
    p = argparse.ArgumentParser(
        description="Execution-time benchmark of the SRAM PUF fuzzy-extractor "
                    "reconstruct (average over N iterations).")
    p.add_argument("-n", "--iterations", type=int, default=2000, metavar="N",
                   help="Timed iterations; the operation runs N times and the "
                        "execution times are averaged (default: 2000).")
    p.add_argument("-w", "--warmup", type=int, default=3, metavar="K",
                   help="Untimed warmup calls before timing (default: 3).")
    p.add_argument("-o", "--out", default=None, metavar="PATH",
                   help="CSV output path (default: puf_benchmark_results.csv next "
                        "to this script, or $PUF_BENCHMARK_OUT).")
    return p.parse_args()


def main():
    args = parse_args()

    print("=" * 84)
    print("EXECUTION-TIME BENCHMARK OF THE SRAM PUF FUZZY-EXTRACTOR  (software proxy)")
    print("=" * 84)
    print(f"L_k={L_K} bits   r={R}   raw response={N} bits   BER={BER:.0%}   "
          f"|   {args.iterations} iters   |   warmup: {args.warmup}\n")

    r = bench_puf(args.iterations)
    tail = f"  | {r.detail}" if r.detail else ""
    print(f"  {r.operation:<32} avg {r.avg_ms:10.5f} ms   "
          f"(median {r.median_ms:9.5f}, sd {r.stdev_ms:8.5f})  x{r.iters}{tail}")
    print(f"\n  NOTE: {r.note}")

    out = args.out or os.environ.get(
        "PUF_BENCHMARK_OUT",
        os.path.join(os.path.dirname(os.path.abspath(__file__)), "puf_benchmark_results.csv"),
    )
    with open(out, "w", newline="") as f:
        wcsv = csv.writer(f)
        wcsv.writerow(["operation", "family", "impl", "avg_ms", "median_ms",
                       "stdev_ms", "iters", "detail", "note"])
        wcsv.writerow([r.operation, r.family, r.impl, f"{r.avg_ms:.6f}",
                       f"{r.median_ms:.6f}", f"{r.stdev_ms:.6f}", r.iters,
                       r.detail, r.note])
    print(f"\nWrote {out}")


if __name__ == "__main__":
    main()
