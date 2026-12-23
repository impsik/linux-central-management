#!/usr/bin/env bash
set -euo pipefail
umask 077

repo_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"

if [[ ! -v GUARDIAN_UI_IMAGE ]]; then
  echo "Set GUARDIAN_UI_IMAGE to a local Linux Guardian server image." >&2
  exit 2
fi
python_bin="${GUARDIAN_UI_PYTHON:-}"
if [[ -z "$python_bin" ]]; then
  if [[ -x "${HOME}/.local/bin/selenium-python" ]]; then
    python_bin="${HOME}/.local/bin/selenium-python"
  else
    python_bin=python3
  fi
fi

report_base="${GUARDIAN_UI_REPORT_DIR:-${XDG_STATE_HOME:-${HOME}/.local/state}/linux-guardian/selenium}"
if [[ -n "${GUARDIAN_UI_REPORT_RUN_DIR:-}" ]]; then
  report_dir="$GUARDIAN_UI_REPORT_RUN_DIR"
  test -d "$report_dir"
else
  mkdir -p -- "$report_base"
  report_dir="$(mktemp -d "$report_base/run.XXXXXXXX")"
fi
export GUARDIAN_UI_ARTIFACTS="$report_dir"
printf 'Test reports: %s\n' "$report_dir"

cd -- "$repo_dir"
"$python_bin" tests/selenium/lab.py "$@" 2>&1 | tee "$report_dir/results.txt"
