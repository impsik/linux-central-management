#!/usr/bin/env bash
# Run only in the blank disposable guest created by test-installer-vms.sh.
set -euo pipefail
[[ "$USER" == guardianqa && $(hostname -s) == guardian-qa.* && ! -e guardian ]]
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
export FLEET_TELEMETRY_ENABLED=false
git init -q guardian
cd guardian
stage() {
  tar xf "$1"
  git add -f --pathspec-from-file=<(tar tf "$1" | grep -v '/$')
  git -c user.email=qa@example.invalid -c user.name=QA commit -qm snapshot --allow-empty
}
sql() {
  sudo docker compose --project-directory deploy/docker exec -T db psql -v ON_ERROR_STOP=1 -At -U fleet -d fleet -c "$1"
}
stage ../base.tar
./install.sh --check --express --local-checkout
./install.sh --express --local-checkout
./install.sh --doctor
sql 'CREATE TABLE installer_probe(id integer); INSERT INTO installer_probe VALUES(42);'
sudo sha256sum /etc/fleet-pki/{fleet-ca,terminal-ca}.key >../keys
git ls-files -z | xargs -0 git rm -q --
stage ../target.tar
./install.sh --upgrade --local-checkout
./install.sh --doctor
sudo sha256sum -c ../keys
[[ "$(sql 'SELECT id FROM installer_probe')" == 42 ]]
sudo docker compose --project-directory deploy/docker exec -T server python -c \
  'import sys;from app.version import APP_VERSION;assert APP_VERSION == sys.argv[1]' "$1"
sudo systemctl start linux-guardian-backup.service
./install.sh --list-backups | grep '^daily-.*\.gdb$'
./install.sh --support-bundle
./install.sh --rollback
./install.sh --doctor
[[ "$(sql 'SELECT id FROM installer_probe')" == 42 ]]
