#!/usr/bin/env bash
#
# run_benchmark.sh -- convenience runner for the deployed benchmark.
#
#   ./run_benchmark.sh                 # main suite, per-op default iterations
#   ./run_benchmark.sh -n 1000         # force 1000 iterations/op (averaged)
#   ./run_benchmark.sh puf [-n N]      # run the separate SRAM-PUF benchmark
#
# Any extra arguments are passed through to the underlying benchmark script.
#
set -euo pipefail
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VENV_DIR="${VENV_DIR:-${DIR}/.venv}"
PY="${VENV_DIR}/bin/python"

[ -x "$PY" ] || { echo "venv not found at ${VENV_DIR} -- run ./setup_pi.sh first" >&2; exit 1; }

# If liboqs was installed under the default prefix, make it loadable at runtime.
export LD_LIBRARY_PATH="/usr/local/lib:${LD_LIBRARY_PATH:-}"

if [ "${1:-}" = "puf" ]; then
  shift
  exec "$PY" "${DIR}/puf_benchmark.py" "$@"
fi
exec "$PY" "${DIR}/crypto_benchmark.py" "$@"
