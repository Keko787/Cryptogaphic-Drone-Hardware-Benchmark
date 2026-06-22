#!/usr/bin/env bash
#
# setup_pi.sh -- Deploy the cryptographic benchmark on a Raspberry Pi (Ubuntu CLI).
#
# The benchmark needs Python >= 3.9. This script FIRST looks for a suitable
# Python already on the system and uses it (e.g. Ubuntu 22.04 ships 3.10) --
# in that case it just creates a virtualenv and installs the deps, no compiling.
# ONLY if no Python >= 3.9 is found (e.g. stock Ubuntu 18.04, which has just 3.6)
# does it build CPython from source, non-destructively via `make altinstall`,
# leaving the system `python`/`python3` untouched.
#
# Usage:
#   ./setup_pi.sh                  # detect Python >=3.9 (or build it), venv, deps
#   PY_OPTIMIZE=1 ./setup_pi.sh    # if building: PGO+LTO (slower compile, faster runtime)
#   JOBS=2 ./setup_pi.sh           # if building: limit compile parallelism (low-RAM Pis)
#   ./setup_pi.sh --with-liboqs    # also build liboqs for the native PQC rows
#   ./setup_pi.sh --help
#
# Env overrides: PYVER (version built if none found), PREFIX, VENV_DIR,
#                BUILD_DIR, JOBS, PY_OPTIMIZE. Safe to re-run.
#
set -euo pipefail

# ---- configuration --------------------------------------------------------
PYVER="${PYVER:-3.11.9}"                    # built ONLY if no suitable Python exists
MIN_MINOR=9                                 # require Python 3.MIN_MINOR or newer
PREFIX="${PREFIX:-/usr/local}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VENV_DIR="${VENV_DIR:-${SCRIPT_DIR}/.venv}"
BUILD_DIR="${BUILD_DIR:-/tmp/py-build}"
JOBS="${JOBS:-$(nproc)}"
WITH_LIBOQS=0

usage() {
  sed -n '3,18p' "$0" | sed 's/^#\{0,1\} \{0,1\}//'
}
for arg in "$@"; do
  case "$arg" in
    --with-liboqs) WITH_LIBOQS=1 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown argument: $arg (try --help)" >&2; exit 2 ;;
  esac
done

log()  { printf '\n\033[1;36m==> %s\033[0m\n' "$*"; }
warn() { printf '\033[1;33m[warn]\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[1;31m[error]\033[0m %s\n' "$*" >&2; exit 1; }

# ---- sanity checks --------------------------------------------------------
[ "$(uname -s)" = "Linux" ] || die "This script targets Linux (Raspberry Pi / Ubuntu)."
command -v apt-get >/dev/null 2>&1 || die "apt-get not found; this script targets Debian/Ubuntu."
if [ "$(id -u)" -eq 0 ]; then
  SUDO=""
else
  command -v sudo >/dev/null 2>&1 || die "Run as root or install sudo."
  SUDO="sudo"
fi

ARCH="$(uname -m)"
export DEBIAN_FRONTEND=noninteractive

# cryptography ships prebuilt wheels for 64-bit ARM/x86 but NOT 32-bit ARM, so
# only there do we need a Rust toolchain to build it from source.
case "$ARCH" in
  aarch64|arm64|x86_64|amd64) NEED_RUST=0 ;;
  *) NEED_RUST=1 ;;
esac

# ---- 1. find a suitable Python, else plan a source build ------------------
log "Host: $(uname -srm)  |  arch=${ARCH}  |  require Python >= 3.${MIN_MINOR}"
PYBIN=""
for cand in python3.13 python3.12 python3.11 python3.10 python3.9 python3 \
            "${PREFIX}/bin/python${PYVER%.*}"; do
  cpath="$(command -v "$cand" 2>/dev/null || true)"
  [ -n "$cpath" ] || continue
  if "$cpath" -c "import sys; sys.exit(0 if sys.version_info[:2] >= (3, ${MIN_MINOR}) else 1)" 2>/dev/null; then
    PYBIN="$cpath"; break
  fi
done

if [ -n "$PYBIN" ]; then
  BUILD=0
  log "Found existing Python: $("$PYBIN" -V 2>&1) at ${PYBIN} (no compile needed)"
else
  BUILD=1
  PYBIN="${PREFIX}/bin/python${PYVER%.*}"
  warn "No Python >= 3.${MIN_MINOR} found; will build CPython ${PYVER} from source."
fi

# ---- 2. apt dependencies (minimal if a Python already exists) -------------
log "Installing apt dependencies"
$SUDO apt-get update -y
if [ "$BUILD" -eq 1 ]; then
  $SUDO apt-get install -y --no-install-recommends \
    build-essential pkg-config wget curl ca-certificates \
    libssl-dev zlib1g-dev libbz2-dev libffi-dev liblzma-dev \
    libreadline-dev libsqlite3-dev libncurses5-dev libncursesw5-dev \
    libgdbm-dev libgdbm-compat-dev uuid-dev tk-dev
else
  # Just what's needed to create a venv from the existing interpreter.
  $SUDO apt-get install -y --no-install-recommends \
    python3-venv python3-pip curl ca-certificates
fi

# ---- 3. build CPython from source (only if none was found) ----------------
if [ "$BUILD" -eq 1 ]; then
  log "Building CPython ${PYVER} from source -- this can take 15-40 min on a Pi"
  mkdir -p "$BUILD_DIR"; cd "$BUILD_DIR"
  tarball="Python-${PYVER}.tgz"
  [ -f "$tarball" ] || wget -q "https://www.python.org/ftp/python/${PYVER}/${tarball}"
  rm -rf "Python-${PYVER}"; tar -xf "$tarball"; cd "Python-${PYVER}"
  CONFIG_OPTS=( "--prefix=${PREFIX}" "--with-ensurepip=install" )
  if [ "${PY_OPTIMIZE:-0}" = "1" ]; then
    warn "PY_OPTIMIZE=1: PGO+LTO build -- compilation will be much slower"
    CONFIG_OPTS+=( "--enable-optimizations" "--with-lto" )
  fi
  ./configure "${CONFIG_OPTS[@]}"
  make -j"$JOBS"
  $SUDO make altinstall
  cd "$SCRIPT_DIR"
  [ -x "$PYBIN" ] || die "Build did not produce ${PYBIN}"
fi

# ---- 4. Rust toolchain (only on 32-bit ARM, for cryptography source build) -
if [ "$NEED_RUST" -eq 1 ]; then
  if ! command -v cargo >/dev/null 2>&1 && [ ! -x "${HOME}/.cargo/bin/cargo" ]; then
    log "32-bit ARM (${ARCH}): installing Rust (no cryptography wheel for this arch)"
    $SUDO apt-get install -y --no-install-recommends libssl-dev libffi-dev pkg-config
    curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
  fi
  # shellcheck disable=SC1091
  [ -f "${HOME}/.cargo/env" ] && . "${HOME}/.cargo/env"
fi

# ---- 5. virtualenv + Python dependencies ----------------------------------
if [ ! -x "${VENV_DIR}/bin/python" ]; then
  log "Creating virtualenv at ${VENV_DIR}"
  rm -rf "$VENV_DIR"                         # clears any stale (e.g. Windows) venv
  "$PYBIN" -m venv "$VENV_DIR"
else
  log "Reusing virtualenv at ${VENV_DIR}"
fi
VPY="${VENV_DIR}/bin/python"

log "Installing Python dependencies"
"$VPY" -m pip install --upgrade pip setuptools wheel
"$VPY" -m pip install -r "${SCRIPT_DIR}/requirements.txt"

# ---- 6. optional: liboqs for native PQC rows (best-effort) ----------------
build_liboqs() {
  $SUDO apt-get install -y --no-install-recommends cmake ninja-build git \
    && rm -rf "${BUILD_DIR}/liboqs" \
    && git clone --depth 1 https://github.com/open-quantum-safe/liboqs "${BUILD_DIR}/liboqs" \
    && cmake -S "${BUILD_DIR}/liboqs" -B "${BUILD_DIR}/liboqs/build" -GNinja \
         -DBUILD_SHARED_LIBS=ON -DOQS_BUILD_ONLY_LIB=ON -DCMAKE_INSTALL_PREFIX="${PREFIX}" \
    && cmake --build "${BUILD_DIR}/liboqs/build" --parallel "$JOBS" \
    && $SUDO cmake --install "${BUILD_DIR}/liboqs/build" \
    && $SUDO ldconfig \
    && "$VPY" -m pip install liboqs-python
}
if [ "$WITH_LIBOQS" -eq 1 ]; then
  log "Optional: building liboqs + liboqs-python (best-effort)"
  if build_liboqs; then
    log "liboqs installed; native ML-DSA / SLH-DSA rows will be available."
  else
    warn "liboqs setup failed -- the benchmark just skips those native rows. Continuing."
  fi
fi

# ---- 7. verify + summary --------------------------------------------------
log "Verifying the install"
"$VPY" - <<'PY'
import importlib, sys
print("python:", sys.version.split()[0])
for mod, label in [("cryptography","cryptography"),("kyber_py","kyber-py"),
                   ("dilithium_py","dilithium-py")]:
    try:
        importlib.import_module(mod); print(f"  ok   {label}")
    except Exception as e:
        print(f"  FAIL {label}: {e}"); sys.exit(1)
try:
    importlib.import_module("oqs"); print("  ok   liboqs (optional, native PQC)")
except Exception:
    print("  --   liboqs not installed (optional; native PQC rows skipped)")
PY

log "Done. Run the benchmark with:"
cat <<EOF
  ${VENV_DIR}/bin/python ${SCRIPT_DIR}/crypto_benchmark.py
  ${VENV_DIR}/bin/python ${SCRIPT_DIR}/crypto_benchmark.py -n 1000   # 1000 iters/op, averaged
  ${VENV_DIR}/bin/python ${SCRIPT_DIR}/puf_benchmark.py
  -- or --
  ${SCRIPT_DIR}/run_benchmark.sh -n 1000
EOF
