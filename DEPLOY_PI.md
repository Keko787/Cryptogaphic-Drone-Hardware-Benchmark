# Deploying the crypto benchmark on a Raspberry Pi (Ubuntu CLI)

## The Python requirement

The benchmark and its dependencies require **Python ≥ 3.9** (`statistics.fmean`,
`list[...]` runtime annotations, and the `kyber-py` / `dilithium-py` /
`cryptography` wheels all need 3.9+).

[`setup_pi.sh`](setup_pi.sh) **detects an existing suitable Python and uses it**
— no compiling. It only falls back to building CPython from source when nothing
≥ 3.9 is present:

- **Ubuntu 22.04** (ships Python **3.10.12**) → detected and used → setup is
  ~1–2 min. *(If your `python3 --version` reports 3.10.12, you are here.)*
- **Ubuntu 20.04** (ships 3.8) → too old → source build.
- **Stock Ubuntu 18.04** (ships only 3.6, plus 2.7 as `python`) → source build,
  done **non-destructively** with `make altinstall` so `python` / `python3`
  (which the OS depends on) are never touched. There is no ARM deadsnakes PPA,
  so source is the only route there.

## One-shot setup

```bash
# copy the project to the Pi (scp, git clone, rsync, USB ... whatever you use)
cd Cry
chmod +x setup_pi.sh run_benchmark.sh
./setup_pi.sh
```

What it does:

1. Look for `python3.x` ≥ 3.9 already installed; pick the newest it finds.
2. `apt-get install` either just `python3-venv`/`python3-pip` (Python found) **or**
   the full CPython build deps (no suitable Python → source build).
3. On **32-bit ARM only**, install Rust (no `cryptography` wheel exists there).
4. Create a virtualenv at `./.venv` and install the pinned
   [`requirements.txt`](requirements.txt).
5. Import-check every dependency and print run instructions.

It is **idempotent** — re-running reuses the detected Python and the venv.

### Time / resources

| Situation                               | Setup time        |
|-----------------------------------------|-------------------|
| Python ≥ 3.9 already present (22.04)     | ~1–2 min          |
| Source build, Pi 4 (4 cores)            | ~15–20 min        |
| Source build, Pi 3 (4 cores)            | ~25–40 min        |
| Source build + `PY_OPTIMIZE=1` (PGO+LTO)| ~1 hr to several  |

A source build defaults to **unoptimized**; `PY_OPTIMIZE=1` yields a faster
interpreter (better absolute timings) but compiles far longer.

### Options

```bash
./setup_pi.sh --with-liboqs     # also build liboqs for the NATIVE ML-DSA/SLH-DSA rows
./setup_pi.sh --help

# these matter ONLY when no Python >=3.9 is found and a source build happens:
PY_OPTIMIZE=1 ./setup_pi.sh     # faster interpreter, much slower compile
JOBS=2 ./setup_pi.sh            # fewer parallel compile jobs (low-RAM Pi / avoid OOM)
PYVER=3.12.6 ./setup_pi.sh      # build a specific CPython version (>=3.9)
```

Other overridable env vars: `PREFIX` (install prefix, default `/usr/local`),
`VENV_DIR` (default `./.venv`), `BUILD_DIR` (default `/tmp/py-build`).

## Running

```bash
./run_benchmark.sh                 # main suite, per-operation default iterations
./run_benchmark.sh -n 1000         # force 1000 timed iterations/op, averaged
./run_benchmark.sh puf -n 5000     # the separate SRAM-PUF benchmark

# equivalently, call the venv interpreter directly:
.venv/bin/python crypto_benchmark.py -n 1000
.venv/bin/python puf_benchmark.py
```

`--iterations / -n` makes every operation run exactly N times and reports the
**average** execution time (the headline metric). Results are written to
`benchmark_results.csv` (and `puf_benchmark_results.csv`).

## Notes & troubleshooting

- **Architecture.** A 64-bit (**arm64 / aarch64**) Pi image installs
  `cryptography` from a prebuilt wheel — no compiler needed. On a 32-bit
  **armv7l** image there is no wheel, so the script installs Rust and
  `cryptography` is compiled from source (slower; needs `libssl-dev`, which the
  script installs). Check with `uname -m`.
- **Out-of-memory during compile.** Only relevant if a source build happens
  (no Python ≥ 3.9 found). On a 512 MB / 1 GB Pi, use `JOBS=1` or `JOBS=2`; the
  unoptimized build is the safe default.
- **liboqs is optional.** Without it the benchmark simply skips the *native*
  PQC rows; Kyber and Dilithium still run via the pure-Python `kyber-py` /
  `dilithium-py`. `run_benchmark.sh` exports `LD_LIBRARY_PATH=/usr/local/lib`
  so a liboqs built with `--with-liboqs` is found at runtime.
- **Pure-Python PQC is slow.** Dilithium sign is ~100 ms/call and varies (its
  rejection-sampling loop); raise `-n` for a steadier average. These pure-Python
  rows are **not** comparable to the native OpenSSL rows — that is by design.
- **Line endings.** `.gitattributes` forces `*.sh` to LF so the shebang works
  after a checkout; if you transferred the scripts some other way and see
  `bad interpreter: ^M`, run `sed -i 's/\r$//' *.sh`.
