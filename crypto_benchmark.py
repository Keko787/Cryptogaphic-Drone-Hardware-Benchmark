#!/usr/bin/env python3
"""
Execution-Time Benchmark of Cryptographic Operations
====================================================
Companion benchmark for the Pauth "Trust Primitives" comparison
(SRAM PUF, WOTS+/SLH-DSA, ML-DSA/Dilithium, ML-KEM/Kyber, TPM 2.0, ECDSA).

The ONLY metric this tool reports is EXECUTION TIME: every operation is run
`iters` times and the per-call execution times are averaged (mean), with the
median and standard deviation kept alongside for context. Key/output sizes are
recorded only as a free-form `detail` note, never as a headline number.

Operations timed
-----------------
  symmetric / hash primitives (native, OpenSSL-backed via `cryptography`/stdlib)
    * SHA-256 hash
    * HMAC-SHA256
    * XOR (full-buffer combine, e.g. keystream / one-time-pad)
    * AES-256-GCM  (encrypt + decrypt)
    * ECC scalar multiplication  (k*P on secp256r1, via ECDH)
  hash-based structures (pure-Python)
    * Merkle hash tree  (build root + inclusion-proof verify, SHA-256)
    * XOR filter (xor8)  (build + membership query)
    * WOTS+ (Winternitz one-time signature)  (keygen / sign / verify)
  lattice / post-quantum (pure-Python reference implementations)
    * Lattice NTT polynomial multiply  (core ring arithmetic, R_q n=256 q=3329)
    * Dilithium / ML-DSA-65  (FIPS 204)  (keygen / sign / verify)
    * Kyber / ML-KEM-768     (FIPS 203)  (keygen / encapsulate / decapsulate)
  classical baseline (native)
    * ECDSA P-256  (FIPS 186-5)  (keygen / sign / verify)
  optional native PQC (only if liboqs is installed; skipped otherwise)
    * ML-DSA + SLH-DSA/SPHINCS+ via liboqs

Iterations
----------
Pass `-n / --iterations N` to force EVERY operation to run exactly N timed
iterations (the execution times are then averaged over those N runs). Without
the flag, each operation uses a per-operation default tuned so the whole suite
finishes quickly. Heavier ops (pure-Python Dilithium sign ~100 ms each) default
to few iterations; cheap native ops default to many.

Run
---
    Windows : python crypto_benchmark.py
    Windows : python crypto_benchmark.py --iterations 1000
    Linux   : python3 crypto_benchmark.py -n 500 -o results.csv

Dependencies
------------
    pip install cryptography kyber-py dilithium-py
`cryptography` powers the native rows; `kyber-py` / `dilithium-py` are pure-Python
PQC. Any missing dependency only skips its own rows; the rest still run. liboqs
is optional and used only for the extra *native* PQC rows.

The CSV is written next to this script (override with -o / --out or $BENCHMARK_OUT).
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

# ----------------------------------------------------------------------------
# Configuration / shared inputs
# ----------------------------------------------------------------------------

MESSAGE = b"Pauth tactical-edge authentication payload :: " + b"x" * 64  # ~110 B
XOR_BUFSIZE = 4096        # bytes per operand for the XOR combine benchmark
MERKLE_LEAVES = 1024      # leaves in the Merkle-tree benchmark
FILTER_KEYS = 10000       # keys inserted into the XOR filter
NTT_N, NTT_Q = 256, 3329  # lattice ring R_q = Z_q[x]/(x^n - 1)  (Kyber's modulus)
MASK64 = (1 << 64) - 1

# Set from CLI in main(); when not None it overrides every per-op default.
ITERS = None
WARMUP = 3


def n_iters(default):
    """Effective iteration count: the --iterations override if given, else the op default."""
    return ITERS if ITERS is not None else default


# ----------------------------------------------------------------------------
# Timing harness  --  execution time is the only thing measured
# ----------------------------------------------------------------------------

def time_op(fn, iters, warmup=None):
    """Run `fn` `iters` times; return (mean_ms, median_ms, stdev_ms).

    mean_ms is the headline metric: the average per-call execution time over the
    `iters` timed iterations.
    """
    warmup = WARMUP if warmup is None else warmup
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


results: list[OpResult] = []


def record(operation, family, impl, fn, iters, detail="", note=""):
    """Time `fn`, store an OpResult, and print the averaged execution time."""
    avg, median, stdev = time_op(fn, iters)
    results.append(OpResult(operation, family, impl, avg, median, stdev, iters, detail, note))
    tail = f"  | {detail}" if detail else ""
    print(f"  {operation:<32} avg {avg:10.5f} ms   (median {median:9.5f}, sd {stdev:8.5f})  x{iters}{tail}")
    return avg


# ----------------------------------------------------------------------------
# Symmetric / hash primitives  (native, OpenSSL-backed)
# ----------------------------------------------------------------------------

def bench_primitives():
    key = secrets.token_bytes(32)
    buf_a = int.from_bytes(secrets.token_bytes(XOR_BUFSIZE), "big")
    buf_b = int.from_bytes(secrets.token_bytes(XOR_BUFSIZE), "big")

    record("SHA-256", "hash", "native(openssl)",
           lambda: hashlib.sha256(MESSAGE).digest(),
           n_iters(20000), detail=f"input {len(MESSAGE)} B")

    record("HMAC-SHA256", "mac", "native(openssl)",
           lambda: hmac.new(key, MESSAGE, hashlib.sha256).digest(),
           n_iters(20000), detail=f"input {len(MESSAGE)} B")

    # Full-buffer XOR combine (keystream / one-time-pad style), done as one big
    # integer XOR -- the canonical fast way to XOR two byte buffers in Python.
    record("XOR (buffer combine)", "xor", "python-int",
           lambda: (buf_a ^ buf_b).to_bytes(XOR_BUFSIZE, "big"),
           n_iters(20000), detail=f"{XOR_BUFSIZE} B operands")


def bench_aesgcm():
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    except Exception as e:  # pragma: no cover
        print(f"  [skip] cryptography unavailable ({e}); AES-GCM not timed.")
        return

    aead = AESGCM(AESGCM.generate_key(bit_length=256))
    nonce = secrets.token_bytes(12)            # fixed for the microbenchmark only
    ct = aead.encrypt(nonce, MESSAGE, None)

    record("AES-256-GCM encrypt", "aead", "native(openssl)",
           lambda: aead.encrypt(nonce, MESSAGE, None),
           n_iters(20000), detail=f"pt {len(MESSAGE)} B",
           note="benchmark reuses one nonce; never reuse a GCM nonce in production")
    record("AES-256-GCM decrypt", "aead", "native(openssl)",
           lambda: aead.decrypt(nonce, ct, None),
           n_iters(20000), detail=f"ct {len(ct)} B")


def bench_ecc_scalarmult():
    try:
        from cryptography.hazmat.primitives.asymmetric import ec
    except Exception as e:  # pragma: no cover
        print(f"  [skip] cryptography unavailable ({e}); ECC scalar mult not timed.")
        return

    priv = ec.generate_private_key(ec.SECP256R1())
    peer_pub = ec.generate_private_key(ec.SECP256R1()).public_key()
    # ECDH computes the scalar multiplication k*P (private scalar * peer point).
    record("ECC scalar mult (P-256)", "ecc", "native(openssl)",
           lambda: priv.exchange(ec.ECDH(), peer_pub),
           n_iters(2000), detail="k*P on secp256r1 (ECDH)")


# ----------------------------------------------------------------------------
# ECDSA P-256  (FIPS 186-5)  --  classical baseline, OpenSSL-backed
# ----------------------------------------------------------------------------

def bench_ecdsa():
    try:
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives import hashes
    except Exception as e:  # pragma: no cover
        print(f"  [skip] cryptography unavailable ({e}); ECDSA not timed.")
        return

    curve = ec.SECP256R1()
    key = ec.generate_private_key(curve)
    pub = key.public_key()
    algo = ec.ECDSA(hashes.SHA256())
    sig = key.sign(MESSAGE, algo)

    record("ECDSA P-256 keygen", "classical-sig", "native(openssl)",
           lambda: ec.generate_private_key(curve), n_iters(2000),
           note="Quantum-broken (Shor); transitional/hybrid only")
    record("ECDSA P-256 sign", "classical-sig", "native(openssl)",
           lambda: key.sign(MESSAGE, algo), n_iters(2000), detail=f"sig {len(sig)} B")
    record("ECDSA P-256 verify", "classical-sig", "native(openssl)",
           lambda: pub.verify(sig, MESSAGE, algo), n_iters(2000))


# ----------------------------------------------------------------------------
# Merkle hash tree  (SHA-256)
# ----------------------------------------------------------------------------

def _merkle_levels(leaves):
    """Return all levels bottom-up; levels[-1] == [root]."""
    levels = [leaves]
    cur = leaves
    while len(cur) > 1:
        if len(cur) & 1:
            cur = cur + [cur[-1]]            # duplicate last node on odd width
        cur = [hashlib.sha256(cur[i] + cur[i + 1]).digest() for i in range(0, len(cur), 2)]
        levels.append(cur)
    return levels


def bench_merkle():
    leaves = [hashlib.sha256(i.to_bytes(4, "big")).digest() for i in range(MERKLE_LEAVES)]

    levels = _merkle_levels(leaves)
    root = levels[-1][0]

    # Inclusion (authentication) path for leaf 0.
    idx, path = 0, []
    for lvl in levels[:-1]:
        sib = lvl[idx ^ 1] if (idx ^ 1) < len(lvl) else lvl[idx]
        path.append((sib, idx & 1))
        idx >>= 1

    def verify_proof():
        h = leaves[0]
        for sib, right in path:
            h = hashlib.sha256((sib + h) if right else (h + sib)).digest()
        return h == root

    assert verify_proof()

    record("Merkle tree build", "merkle", "python+openssl-sha",
           lambda: _merkle_levels(leaves), n_iters(500),
           detail=f"{MERKLE_LEAVES} leaves, root over {len(leaves) - 1} nodes")
    record("Merkle proof verify", "merkle", "python+openssl-sha",
           verify_proof, n_iters(20000),
           detail=f"{len(path)} sibling hashes (log2 N)")


# ----------------------------------------------------------------------------
# XOR filter (xor8)  --  Graf & Lemire probabilistic membership structure
# ----------------------------------------------------------------------------

def _mix64(h):
    h &= MASK64
    h ^= h >> 33
    h = (h * 0xFF51AFD7ED558CCD) & MASK64
    h ^= h >> 33
    h = (h * 0xC4CEB9FE1A85EC53) & MASK64
    h ^= h >> 33
    return h


def _rotl64(x, c):
    return ((x << c) | (x >> (64 - c))) & MASK64


class XorFilter:
    """Minimal correct xor8 filter: 3 segments, 8-bit fingerprints (~0.39% FP)."""

    def __init__(self, keys):
        self.block = (int(1.23 * len(keys)) + 32) // 3 + 1
        self.size = self.block * 3
        seed = 1
        while not self._build(keys, seed):   # peeling can fail; retry with new seed
            seed += 1
        self.seed = seed

    def _slots(self, h):
        b = self.block
        return (h % b, (_rotl64(h, 21) % b) + b, (_rotl64(h, 42) % b) + 2 * b)

    @staticmethod
    def _fp(h):
        return (h ^ (h >> 32)) & 0xFF

    def _build(self, keys, seed):
        count = [0] * self.size
        xor_h = [0] * self.size
        for k in keys:
            h = _mix64(k + seed)
            for s in self._slots(h):
                count[s] += 1
                xor_h[s] ^= h
        queue = [i for i in range(self.size) if count[i] == 1]
        stack = []
        while queue:
            i = queue.pop()
            if count[i] != 1:
                continue
            h = xor_h[i]
            stack.append((h, i))
            for s in self._slots(h):
                count[s] -= 1
                xor_h[s] ^= h
                if count[s] == 1:
                    queue.append(s)
        if len(stack) != len(keys):
            return False
        fp = [0] * self.size
        for h, i in reversed(stack):
            s0, s1, s2 = self._slots(h)
            fp[i] = self._fp(h) ^ fp[s0] ^ fp[s1] ^ fp[s2]
        self.fp = fp
        return True

    def contains(self, key):
        h = _mix64(key + self.seed)
        s0, s1, s2 = self._slots(h)
        return self._fp(h) == (self.fp[s0] ^ self.fp[s1] ^ self.fp[s2])


def bench_xor_filter():
    keys = [(i * 0x9E3779B97F4A7C15) & MASK64 for i in range(FILTER_KEYS)]
    f = XorFilter(keys)
    assert all(f.contains(k) for k in keys)        # every member must be found
    probe = keys[len(keys) // 2]

    record("XOR filter build (xor8)", "filter", "pure-python",
           lambda: XorFilter(keys), n_iters(20),
           detail=f"{FILTER_KEYS} keys, {f.size} slots")
    record("XOR filter query (xor8)", "filter", "pure-python",
           lambda: f.contains(probe), n_iters(20000),
           detail="3 lookups + 2 XOR + compare")


# ----------------------------------------------------------------------------
# Lattice NTT polynomial multiply  --  core ring arithmetic of Kyber/Dilithium
#   Cyclic convolution in R_q = Z_q[x]/(x^n - 1), n=256, q=3329, via radix-2 NTT.
# ----------------------------------------------------------------------------

def _ntt_root(q, n):
    """A primitive n-th root of unity mod q."""
    for g in range(2, q):
        w = pow(g, (q - 1) // n, q)
        if pow(w, n // 2, q) != 1 and pow(w, n, q) == 1:
            return w
    raise RuntimeError("no n-th root of unity mod q")


def _ntt(a, w, q):
    a = a[:]
    n = len(a)
    j = 0                                   # bit-reversal permutation
    for i in range(1, n):
        bit = n >> 1
        while j & bit:
            j ^= bit
            bit >>= 1
        j |= bit
        if i < j:
            a[i], a[j] = a[j], a[i]
    length = 2
    while length <= n:
        wlen = pow(w, n // length, q)
        half = length >> 1
        for start in range(0, n, length):
            wn = 1
            for k in range(half):
                u = a[start + k]
                v = a[start + k + half] * wn % q
                a[start + k] = (u + v) % q
                a[start + k + half] = (u - v) % q
                wn = wn * wlen % q
        length <<= 1
    return a


def _intt(a, w, q):
    res = _ntt(a, pow(w, q - 2, q), q)      # inverse NTT uses w^-1
    ninv = pow(len(a), q - 2, q)
    return [x * ninv % q for x in res]


def _cyclic_conv(a, b, q):
    n = len(a)
    c = [0] * n
    for i in range(n):
        ai = a[i]
        for k in range(n):
            c[(i + k) % n] = (c[(i + k) % n] + ai * b[k]) % q
    return c


def bench_lattice_ntt():
    w = _ntt_root(NTT_Q, NTT_N)
    a = [(i * 7 + 3) % NTT_Q for i in range(NTT_N)]
    b = [(i * 5 + 11) % NTT_Q for i in range(NTT_N)]
    nb = _ntt(b, w, NTT_Q)                  # one operand pre-transformed (Kyber-style)

    # Verify the fast transform against the schoolbook ring product before timing.
    fast = _intt([x * y % NTT_Q for x, y in zip(_ntt(a, w, NTT_Q), nb)], w, NTT_Q)
    assert fast == _cyclic_conv(a, b, NTT_Q), "NTT does not match schoolbook convolution"

    def polymul():
        ta = _ntt(a, w, NTT_Q)
        c = [x * y % NTT_Q for x, y in zip(ta, nb)]
        return _intt(c, w, NTT_Q)

    record("Lattice NTT poly-mul", "lattice-pqc", "pure-python",
           polymul, n_iters(500),
           detail=f"R_q n={NTT_N} q={NTT_Q} (NTT + pointwise + iNTT)")


# ----------------------------------------------------------------------------
# WOTS+  (Winternitz One-Time Signature)  --  pure-Python REFERENCE
#   Parameters: n=32 (SHA-256), Winternitz w=16  ->  classic WOTS+.
# ----------------------------------------------------------------------------

class WOTSPlus:
    def __init__(self, n=32, w=16):
        self.n = n
        self.w = w
        self.lg_w = w.bit_length() - 1
        self.len1 = -(-(8 * n) // self.lg_w)            # ceil(8n / lg w)
        self.len2 = (self.len1 * (w - 1)).bit_length() // self.lg_w + 1
        self.len = self.len1 + self.len2

    def _H(self, *parts):
        h = hashlib.sha256()
        for p in parts:
            h.update(p)
        return h.digest()

    def _chain(self, x, start, steps, pub_seed, addr):
        for i in range(start, start + steps):
            x = self._H(pub_seed, addr, i.to_bytes(2, "big"), x)
        return x

    def _addr(self, chain):
        """Per-chain address so each hash chain is domain-separated."""
        return chain.to_bytes(8, "big")

    def keygen(self):
        sk_seed = secrets.token_bytes(self.n)
        pub_seed = secrets.token_bytes(self.n)
        sk = [self._H(sk_seed, i.to_bytes(2, "big")) for i in range(self.len)]
        pk = [self._chain(sk[i], 0, self.w - 1, pub_seed, self._addr(i)) for i in range(self.len)]
        return (sk, pub_seed), (pk, pub_seed)

    def _base_w(self, data, count):
        """Expand bytes into `count` base-w digits, MSB-first."""
        out, acc, bits = [], 0, 0
        for byte in data:
            acc = (acc << 8) | byte
            bits += 8
            while bits >= self.lg_w and len(out) < count:
                bits -= self.lg_w
                out.append((acc >> bits) & (self.w - 1))
        return out

    def _msg_to_base_w(self, msg):
        digest = hashlib.sha256(msg).digest()
        out = self._base_w(digest, self.len1)
        checksum = sum(self.w - 1 - d for d in out)
        # Left-align the checksum to a byte boundary so its low bits land in the
        # digits we read (RFC 8391 chksum); otherwise base_w reads leading zeros.
        shift = (8 - (self.len2 * self.lg_w) % 8) % 8
        checksum <<= shift
        cs_len = -(-(self.len2 * self.lg_w) // 8)            # ceil(len2*lg_w / 8)
        out += self._base_w(checksum.to_bytes(cs_len, "big"), self.len2)
        return out

    def sign(self, msg, sk):
        sk_list, pub_seed = sk
        b = self._msg_to_base_w(msg)
        return [self._chain(sk_list[i], 0, b[i], pub_seed, self._addr(i)) for i in range(self.len)]

    def verify(self, msg, sig, pk):
        pk_list, pub_seed = pk
        b = self._msg_to_base_w(msg)
        for i in range(self.len):
            val = self._chain(sig[i], b[i], self.w - 1 - b[i], pub_seed, self._addr(i))
            if val != pk_list[i]:
                return False
        return True


def bench_wots():
    wots = WOTSPlus(n=32, w=16)
    sk, pk = wots.keygen()
    sig = wots.sign(MESSAGE, sk)
    assert wots.verify(MESSAGE, sig, pk)
    sig_bytes = len(sig) * wots.n

    note = "ONE-TIME key; raw OTS inside XMSS/SLH-DSA. Pure-Python reference."
    record("WOTS+ keygen", "hash-pqc", "pure-python",
           lambda: wots.keygen(), n_iters(400), detail="n=32,w=16", note=note)
    record("WOTS+ sign", "hash-pqc", "pure-python",
           lambda: wots.sign(MESSAGE, sk), n_iters(400), detail=f"sig {sig_bytes} B", note=note)
    record("WOTS+ verify", "hash-pqc", "pure-python",
           lambda: wots.verify(MESSAGE, sig, pk), n_iters(400), note=note)


# ----------------------------------------------------------------------------
# Dilithium / ML-DSA-65  (FIPS 204)  --  pure-Python via dilithium-py
# ----------------------------------------------------------------------------

def bench_dilithium():
    try:
        from dilithium_py.ml_dsa import ML_DSA_65
    except Exception as e:
        print(f"  [skip] dilithium-py unavailable ({e}); Dilithium not timed. (pip install dilithium-py)")
        return

    pk, sk = ML_DSA_65.keygen()
    sig = ML_DSA_65.sign(sk, MESSAGE)
    assert ML_DSA_65.verify(pk, MESSAGE, sig)

    record("Dilithium (ML-DSA-65) keygen", "lattice-pqc", "pure-python",
           lambda: ML_DSA_65.keygen(), n_iters(50), detail=f"FIPS 204; pk {len(pk)} B")
    record("Dilithium (ML-DSA-65) sign", "lattice-pqc", "pure-python",
           lambda: ML_DSA_65.sign(sk, MESSAGE), n_iters(20), detail=f"sig {len(sig)} B")
    record("Dilithium (ML-DSA-65) verify", "lattice-pqc", "pure-python",
           lambda: ML_DSA_65.verify(pk, MESSAGE, sig), n_iters(50))


# ----------------------------------------------------------------------------
# Kyber / ML-KEM-768  (FIPS 203)  --  pure-Python via kyber-py
# ----------------------------------------------------------------------------

def bench_kyber():
    try:
        from kyber_py.ml_kem import ML_KEM_768
    except Exception as e:
        print(f"  [skip] kyber-py unavailable ({e}); Kyber KEM not timed. (pip install kyber-py)")
        return

    ek, dk = ML_KEM_768.keygen()
    shared, ct = ML_KEM_768.encaps(ek)
    assert ML_KEM_768.decaps(dk, ct) == shared

    record("Kyber (ML-KEM-768) keygen", "lattice-kem", "pure-python",
           lambda: ML_KEM_768.keygen(), n_iters(100), detail=f"FIPS 203; ek {len(ek)} B")
    record("Kyber (ML-KEM-768) encapsulate", "lattice-kem", "pure-python",
           lambda: ML_KEM_768.encaps(ek), n_iters(100), detail=f"ct {len(ct)} B")
    record("Kyber (ML-KEM-768) decapsulate", "lattice-kem", "pure-python",
           lambda: ML_KEM_768.decaps(dk, ct), n_iters(100))


# ----------------------------------------------------------------------------
# Optional NATIVE PQC via liboqs  (only if installed) -- bonus comparable rows
# ----------------------------------------------------------------------------

def bench_liboqs():
    try:
        import oqs
    except Exception as e:  # pragma: no cover
        print(f"  [skip] liboqs unavailable ({e}); native ML-DSA / SLH-DSA not timed.")
        return

    plan = [
        ("ML-DSA-65",                 "lattice-pqc", 2000, 2000, 2000),
        ("SPHINCS+-SHA2-128f-simple", "hash-pqc",     200,  120,  300),
    ]
    enabled = set(oqs.get_enabled_sig_mechanisms())
    for mech, family, kg_it, sg_it, vf_it in plan:
        if mech not in enabled:
            print(f"  [skip] {mech} not in liboqs build")
            continue
        signer = oqs.Signature(mech)
        pub = signer.generate_keypair()
        sig = signer.sign(MESSAGE)
        verifier = oqs.Signature(mech)
        display = mech.replace("SPHINCS+-SHA2-", "SLH-DSA-SHA2-").replace("-simple", "")

        def keygen():
            s = oqs.Signature(mech)
            s.generate_keypair()
            s.free()

        record(f"{display} keygen", family, "native(liboqs)",
               keygen, n_iters(kg_it), detail=f"pk {len(pub)} B")
        record(f"{display} sign", family, "native(liboqs)",
               lambda: signer.sign(MESSAGE), n_iters(sg_it), detail=f"sig {len(sig)} B")
        record(f"{display} verify", family, "native(liboqs)",
               lambda: verifier.verify(MESSAGE, sig, pub), n_iters(vf_it))
        signer.free()
        verifier.free()


# ----------------------------------------------------------------------------
# main
# ----------------------------------------------------------------------------

def parse_args():
    p = argparse.ArgumentParser(
        description="Execution-time benchmark of cryptographic operations "
                    "(average over N iterations).")
    p.add_argument("-n", "--iterations", type=int, default=None, metavar="N",
                   help="Timed iterations PER operation. Every operation runs N times "
                        "and the execution times are averaged. If omitted, each "
                        "operation uses its own tuned default.")
    p.add_argument("-w", "--warmup", type=int, default=3, metavar="K",
                   help="Untimed warmup calls before each operation (default: 3).")
    p.add_argument("-o", "--out", default=None, metavar="PATH",
                   help="CSV output path (default: benchmark_results.csv next to this "
                        "script, or $BENCHMARK_OUT).")
    return p.parse_args()


def main():
    global ITERS, WARMUP
    args = parse_args()
    ITERS = args.iterations
    WARMUP = args.warmup

    print("=" * 84)
    print("EXECUTION-TIME BENCHMARK OF CRYPTOGRAPHIC OPERATIONS  (Pauth trust primitives)")
    print("=" * 84)
    it_note = f"forced {ITERS} iters/op" if ITERS is not None else "per-operation default iters"
    print(f"message size: {len(MESSAGE)} B   |   {it_note}   |   warmup: {WARMUP}\n")

    print("[symmetric / hash primitives]")
    bench_primitives()
    bench_aesgcm()
    bench_ecc_scalarmult()

    print("\n[hash-based structures]")
    bench_merkle()
    bench_xor_filter()
    bench_wots()

    print("\n[lattice / post-quantum]")
    bench_lattice_ntt()
    bench_dilithium()
    bench_kyber()

    print("\n[classical baseline]")
    bench_ecdsa()

    print("\n[optional native PQC]")
    bench_liboqs()

    # The SRAM PUF is a hardware anchor, not a CPU algorithm, so it lives in its
    # own non-comparable benchmark: run `python puf_benchmark.py`.

    # ---- ranked summary (the only metric that matters: execution time) ----
    print("\n" + "-" * 84)
    print("SUMMARY  --  sorted by average execution time (fastest first)")
    print("-" * 84)
    for r in sorted(results, key=lambda r: r.avg_ms):
        print(f"  {r.operation:<32} {r.avg_ms:12.5f} ms   ({r.impl})")

    # ---- CSV ----
    out = args.out or os.environ.get(
        "BENCHMARK_OUT",
        os.path.join(os.path.dirname(os.path.abspath(__file__)), "benchmark_results.csv"),
    )
    with open(out, "w", newline="") as f:
        wcsv = csv.writer(f)
        wcsv.writerow(["operation", "family", "impl", "avg_ms", "median_ms",
                       "stdev_ms", "iters", "detail", "note"])
        for r in results:
            wcsv.writerow([r.operation, r.family, r.impl, f"{r.avg_ms:.6f}",
                           f"{r.median_ms:.6f}", f"{r.stdev_ms:.6f}", r.iters,
                           r.detail, r.note])
    print(f"\nWrote {out}  ({len(results)} operations)")


if __name__ == "__main__":
    main()
