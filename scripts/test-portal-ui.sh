#!/usr/bin/env bash
set -euo pipefail
umask 077

repo_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"

: "${GUARDIAN_UI_URL:?Set GUARDIAN_UI_URL to the HTTPS portal URL}"
: "${GUARDIAN_UI_USER:?Set GUARDIAN_UI_USER to a portal test account}"
: "${GUARDIAN_UI_HOST_IP:?Set GUARDIAN_UI_HOST_IP to a visible test host}"

if [[ -z "${GUARDIAN_UI_PASSWORD:-}" ]]; then
  if [[ -n "${GUARDIAN_UI_PASSWORD_FILE:-}" ]]; then
    GUARDIAN_UI_PASSWORD="$(<"$GUARDIAN_UI_PASSWORD_FILE")"
    : "${GUARDIAN_UI_PASSWORD:?The portal password credential is empty}"
  elif [[ ! -t 0 ]]; then
    printf '%s\n' 'Provide GUARDIAN_UI_PASSWORD through the test runner environment.' >&2
    exit 2
  else
    read -r -s -p "Portal password for ${GUARDIAN_UI_USER}: " GUARDIAN_UI_PASSWORD
    printf '\n'
  fi
fi
export GUARDIAN_UI_PASSWORD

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
"$python_bin" -m pytest tests/selenium -ra -v --tb=short --junitxml="$report_dir/junit.xml" "$@" 2>&1 | tee "$report_dir/results.txt"
