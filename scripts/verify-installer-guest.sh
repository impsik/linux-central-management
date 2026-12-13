#!/usr/bin/env bash
# Run only in the blank disposable guest created by test-installer-vms.sh.
set -euo pipefail
[[ "$USER" == guardianqa && $(hostname -s) == guardian-qa-* ]]
export FLEET_TELEMETRY_ENABLED=false
stage() {
  tar xf "$1"
  git add -f --pathspec-from-file=<(tar tf "$1" | grep -v '/$')
  git -c user.email=qa@example.invalid -c user.name=QA commit -qm snapshot --allow-empty
}
sql() {
  sudo docker compose --project-directory deploy/docker exec -T db psql -v ON_ERROR_STOP=1 -At -U fleet -d fleet -c "$1"
}
check_login() {
  python3 - <<'PYTHON'
import json
from pathlib import Path
import ssl
import urllib.request

def values(path):
    return dict(line.split("=", 1) for line in Path(path).read_text().splitlines()
                if "=" in line and not line.startswith("#"))

app = values("deploy/docker/.env")
host = values(".env")
context = ssl.create_default_context(cafile=host["FLEET_CA_CERT"])
payload = {"username": app["BOOTSTRAP_USERNAME"], "password": app["BOOTSTRAP_PASSWORD"]}
req = urllib.request.Request(host["SERVER_URL"] + "/auth/login",
                             data=json.dumps(payload).encode(),
                             headers={"Content-Type": "application/json"})
with urllib.request.urlopen(req, context=context, timeout=30) as reply:
    if reply.status != 200 or not json.load(reply)["mfa_setup_required"]:
        raise SystemExit("HTTPS login or MFA check failed")
print("Verified HTTPS login and MFA requirement")
PYTHON
}
if [[ "${2:-}" == after-reboot ]]; then
  cd guardian
  # Only observe startup. No installer or compose up until both services are healthy.
  for service in db server; do
    status=""
    for _ in {1..60}; do
      id=$(sudo docker compose --project-directory deploy/docker ps -q "$service" 2>/dev/null || :)
      if [[ -n "$id" ]]; then
        status=$(sudo docker inspect -f '{{.State.Health.Status}}' "$id" 2>/dev/null || :)
        [[ "$status" == healthy ]] && break
      fi
      sleep 3
    done
    [[ "$status" == healthy ]] || { echo "$service did not recover after reboot"; exit 1; }
  done
  echo "Both containers healthy after reboot"
else
  [[ ! -e guardian ]]
  . /etc/os-release
  echo "$PRETTY_NAME"
  if ! command -v git >/dev/null; then
    if command -v apt-get >/dev/null; then
      sudo apt-get update
      sudo apt-get install -y git
    else
      sudo dnf install -y git
    fi
  fi
  git init -q guardian
  cd guardian
  stage ../base.tar
  ./install.sh --check --express --local-checkout
  ./install.sh --express --local-checkout
  ./install.sh --doctor
  check_login
  sql 'CREATE TABLE installer_probe(id integer); INSERT INTO installer_probe VALUES(42);'
  sudo sha256sum /etc/fleet-pki/{fleet-ca,terminal-ca}.key >../keys
  git ls-files -z | xargs -0 git rm -q --
  stage ../target.tar
  ./install.sh --upgrade --local-checkout
fi
./install.sh --doctor
check_login
sudo sha256sum -c ../keys
[[ "$(sql 'SELECT id FROM installer_probe')" == 42 ]]
sudo docker compose --project-directory deploy/docker exec -T server python -c \
  'import sys;from app.version import APP_VERSION;assert APP_VERSION == sys.argv[1]' "$1"
[[ "${2:-}" == after-reboot ]] || exit 0
sudo systemctl start linux-guardian-backup.service
./install.sh --list-backups | grep '^daily-.*\.gdb$'
./install.sh --support-bundle
./install.sh --rollback
./install.sh --doctor
check_login
[[ "$(sql 'SELECT id FROM installer_probe')" == 42 ]]
