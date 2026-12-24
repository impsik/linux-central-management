#!/usr/bin/env bash
set -euo pipefail
umask 077

repo_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
: "${GUARDIAN_UI_URL:?Set GUARDIAN_UI_URL to the HTTPS test portal URL}"
: "${GUARDIAN_UI_PORTAL_SSH:?Set GUARDIAN_UI_PORTAL_SSH to the test portal SSH destination}"
compose_dir="${GUARDIAN_UI_PORTAL_COMPOSE_DIR:-}"
report_base="${GUARDIAN_UI_DEPLOYMENT_REPORT_DIR:-${XDG_STATE_HOME:-${HOME}/.local/state}/linux-guardian/selenium/automatic}"
mkdir -p -- "$report_base"

exec 9>"$report_base/.lock"
flock -n 9 || exit 0

running_deployment() {
  local command
  if [[ -n "$compose_dir" ]]; then
    printf -v command 'cd -- %q && sudo -n docker compose ps --status running -q server' "$compose_dir"
  else
    command='cd -- "$HOME/linux-central-management/deploy/docker" && sudo -n docker compose ps --status running -q server'
  fi
  ssh -T -oBatchMode=yes -oStrictHostKeyChecking=yes -oConnectTimeout=5 \
    -oServerAliveInterval=5 -oServerAliveCountMax=2 -- "$GUARDIAN_UI_PORTAL_SSH" bash -s <<< "$command"
}

container_id="$(running_deployment)" || exit 0
[[ "$container_id" =~ ^[0-9a-f]{64}$ ]] || exit 0
# Manual --rerun uses the same lock, completeness checks and report as a deployment.
if [[ "${1:-}" != --rerun && -r "$report_base/latest/container-id" ]] && [[ "$(<"$report_base/latest/container-id")" == "$container_id" ]]; then
  exit 0
fi

tls_options=()
if [[ -n "${GUARDIAN_UI_CA:-}" ]]; then
  tls_options+=(--cacert "$GUARDIAN_UI_CA")
fi
curl --fail --silent --show-error --connect-timeout 5 --max-time 10 "${tls_options[@]}" \
  "${GUARDIAN_UI_URL%/}/health" >/dev/null || exit 0
[[ "$(running_deployment)" == "$container_id" ]] || exit 0

# The isolated lab receives only the immutable image. The separate post-run
# check reads counts inside the deployment without exporting database access.
remote_docker() {
  ssh -T -oBatchMode=yes -oStrictHostKeyChecking=yes -oConnectTimeout=5 \
    -- "$GUARDIAN_UI_PORTAL_SSH" sudo -n docker "$@"
}
image_id="$(remote_docker inspect --format '{{.Image}}' "$container_id")"
[[ "$image_id" =~ ^sha256:[0-9a-f]{64}$ ]]
# An OCI manifest digest and a Docker config ID can identify the same image.
format='{{json .Config}} {{json .RootFS.Layers}}'
digest="$(remote_docker image inspect --format "'$format'" "$image_id" | sha256sum | cut -d' ' -f1)"
local_digest() {
  docker image inspect --format "$format" "$1" 2>/dev/null | sha256sum | cut -d' ' -f1
}
cached="guardian-selenium:$digest"
if [[ "$(local_digest "$cached")" != "$digest" ]]; then
  if [[ -n "${GUARDIAN_UI_IMAGE:-}" && "$(local_digest "${GUARDIAN_UI_IMAGE:-}")" == "$digest" ]]; then
    docker tag "$GUARDIAN_UI_IMAGE" "$cached"
  else
    loaded="$(remote_docker save "$image_id" | docker load)"
    ref="$(printf '%s\n' "$loaded" | sed -nE 's/^Loaded image( ID)?: //p')"
    [[ -n "$ref" && "$(local_digest "$ref")" == "$digest" ]]
    docker tag "$ref" "$cached"
  fi
fi
export GUARDIAN_UI_IMAGE="$cached"

report_dir="$(mktemp -d "$report_base/run.XXXXXXXX")"
printf '%s\n' "$container_id" > "$report_dir/container-id"
printf 'Testing portal container %s. Report directory %s\n' "${container_id:0:12}" "$report_dir"
unset PYTEST_ADDOPTS
status=0
GUARDIAN_UI_REPORT_RUN_DIR="$report_dir" bash "$repo_dir/scripts/test-portal-ui.sh" > "$report_dir/runner.log" 2>&1 || status=$?
if [[ -s "$report_dir/results.txt" ]]; then
  unlink "$report_dir/runner.log"
else
  mv -- "$report_dir/runner.log" "$report_dir/results.txt"
fi

if [[ "$status" -eq 0 ]]; then
  python3 - "$report_dir/junit.xml" >> "$report_dir/results.txt" 2>&1 <<'PY' || status=1
import sys
from xml.etree import ElementTree

try:
    cases = list(ElementTree.parse(sys.argv[1]).iter("testcase"))
except (OSError, ElementTree.ParseError):
    raise SystemExit("The full suite did not produce a readable JUnit report.")
skipped = sum(case.find("skipped") is not None for case in cases)
if len(cases) < 105 or skipped or any(case.find("failure") is not None or case.find("error") is not None for case in cases):
    raise SystemExit(f"Full suite incomplete: {len(cases)} collected, {skipped} skipped.")
PY
fi

# The lab process has exited, including its teardown. Run even on test failure.
# Only this trusted runner supplies the probe. No lab output is executed.
checker="$repo_dir/scripts/portal_isolation.py"
probe_status=0
remote_docker exec -i "$container_id" python -I -B - --probe < "$checker" \
  > "$report_dir/portal-isolation.json" 2>> "$report_dir/results.txt" || probe_status=$?
python3 "$checker" --record "$report_dir" "$probe_status" >> "$report_dir/results.txt" 2>&1 || status=1

if [[ "$(running_deployment)" != "$container_id" ]]; then
  printf '\nThe portal deployment could not be confirmed after testing.\n' >> "$report_dir/results.txt"
  status=1
fi
printf '\nDeployment trigger %s\nServer container %s\nFinished %s\nExit status %s\n' \
  "$GUARDIAN_UI_URL" "$container_id" "$(date -Is)" "$status" >> "$report_dir/results.txt"
# The latest link doubles as the last run's deployment marker. Publish it only
# after the report is complete so an interrupted run is retried.
ln -s -- "${report_dir##*/}" "$report_dir.latest"
mv -Tf -- "$report_dir.latest" "$report_base/latest"
printf 'Selenium exit status %s. Report %s/latest/results.txt\n' "$status" "$report_base"
exit "$status"
