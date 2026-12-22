#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

if [ -x "./cairn/.venv/bin/python" ]; then
  PYTHON=("./cairn/.venv/bin/python")
else
  PYTHON=(uv run --project cairn python)
fi

"${PYTHON[@]}" benchmarks/thoroughness_bench.py "$@"
