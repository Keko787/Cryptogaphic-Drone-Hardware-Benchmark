# MCU / Arduino Benchmark

Microcontroller companion to `../crypto_benchmark.py` for the Pauth Trust
Primitives comparison. Times the **hash-based** primitive on-device:

- **SHA-256** — the building block of every hash-based scheme
- **WOTS+** (n=32, w=16) — the raw one-time signature, same parameters and
  construction as the WOTS+ row in `crypto_benchmark.py` (verified byte-for-byte
  identical: same public key, signature, and base-w digits).

## Run it

1. Open `wots_benchmark/wots_benchmark.ino` in the Arduino IDE (or PlatformIO).
2. Select your board, upload.
3. Open Serial Monitor at **115200 baud**. Results print once, in the same
   layout as the Python harness (median over many trials + key/sig sizes).

No external libraries — the SHA-256 is self-contained, so it compiles on AVR,
ESP32, SAMD, RP2040, and Cortex-M cores.

## Board feasibility

| Board | RAM | WOTS+ / SHA-256 | ECDSA | ML-DSA / SLH-DSA |
|---|---|---|---|---|
| **ESP32** | 520 KB | ✅ runs as-is | ✅ via micro-ecc | ✅ feasible (pqm4-style) |
| **Cortex-M4** (STM32F4) | 128–192 KB | ✅ runs as-is | ✅ | ✅ **pqm4 reference target** |
| **RP2040 / SAMD51** | 264 / 192 KB | ✅ runs as-is | ✅ via micro-ecc | ⚠️ tight, large variants won't fit |
| **Arduino Uno / AVR** | 2 KB | ❌ see note | ⚠️ borderline | ❌ no room |

**Why the sketch needs a bigger board than an Uno:** it keeps the full secret
key, public key, and signature in RAM simultaneously — 3 × (67 × 32 B) ≈ 6.5 KB.
An Uno has 2 KB. To run on AVR you'd stream the chains (recompute `sk[i]` on the
fly and verify chain-by-chain without storing all of `pk`/`sig`), trading RAM for
recomputation. Ask if you want that variant.

## What's NOT in this sketch, and why

- **ECDSA P-256** — needs a bignum/EC library. Add
  [micro-ecc](https://github.com/kmackay/micro-ecc): include `uECC.h`, then time
  `uECC_make_key` / `uECC_sign` / `uECC_verify` with the same harness
  (warmup + median over N via `micros()`).
- **ML-DSA (FIPS 204) / SLH-DSA (FIPS 205)** — these need tens of KB for keys and
  signatures (an SLH-DSA-256f signature alone is ~50 KB) and a real PQC build.
  The established route is **[pqm4](https://github.com/mupq/pqm4)**, a PQC
  benchmark framework for Cortex-M4 that already includes Dilithium (ML-DSA) and
  SPHINCS+ (SLH-DSA). It uses its own Make/PlatformIO build and a cycle counter
  (`DWT->CYCCNT`) rather than the Arduino IDE. Methodology (median over trials,
  report key/sig sizes) carries straight over from the Python harness.

## Comparing MCU vs desktop numbers

The MCU and desktop WOTS+ use identical parameters and construction, so the
numbers are directly comparable — expect the MCU to be ~10–100× slower depending
on clock speed and whether the core has a hardware SHA accelerator (the ESP32's
hardware SHA, used via a vendor library, would close much of that gap).
