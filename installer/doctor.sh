# Loaded only by the explicit diagnostic operation from an installed checkout.
# Keep output limited to statuses and counts. Never dump .env or compose config.
diagnostic_check() {
  check_name="$1"
  shift
  if "$@" </dev/null >/dev/null 2>&1; then
    say "[OK]   $check_name"
  else
    say "[FAIL] $check_name"
    issues=$((issues + 1))
  fi
}

check_portal_database() {
  docker_compose exec -T server python -c '
from app.db import SessionLocal
from sqlalchemy import text
from alembic.config import Config
from alembic.script import ScriptDirectory
with SessionLocal() as db:
    current = db.execute(text("select version_num from alembic_version")).scalar_one()
    if current != ScriptDirectory.from_config(Config("alembic.ini")).get_current_head():
        raise SystemExit(1)
'
}

portal_doctor() (
  cd "$APP_DIR/deploy/docker"
  issues=0
  [ -f "$docker_env" ] && [ -f "$root_env" ] || err "Missing portal configuration"
  url="$(get_env_value "$root_env" SERVER_URL)"
  case "$url" in https://*) ;; *) err "Expected an HTTPS portal URL" ;; esac
  ca="$(get_env_value "$root_env" FLEET_CA_CERT)"
  directory="$(dirname "$ca")"
  info "Linux Guardian diagnostics"
  diagnostic_check "Docker Engine" sudo_cmd docker info
  diagnostic_check "Compose configuration" docker_compose config -q
  diagnostic_check "Database connection and schema" check_portal_database
  diagnostic_check "Portal HTTPS health" wait_for_health "$url" "$ca" 1
  if [ -f "$APP_DIR/server/app/routers/terminal_ws.py" ]; then
    diagnostic_check "WebSocket upgrade" websocket_check
  fi
  if [ "$(df -Pk /var/lib | awk \x27END {print $4}\x27)" -lt 5000000 ]; then say "[WARN] Low disk space"; fi
  if [ "$(get_env_value "$root_env" FLEET_DAILY_BACKUP)" = true ]; then
    diagnostic_check "Backup timer" systemctl is-active --quiet linux-guardian-backup.timer
    if ! sudo_cmd find /var/backups/linux-guardian -maxdepth 1 -name "*.gdb" -type f -mmin -2160 -print -quit 2>/dev/null | grep -q .; then
      say "[WARN] No verified backup within 36 hours"
    fi
  fi
  if [ "$(get_env_value "$root_env" INSTALL_NGINX)" = true ]; then
    diagnostic_check "nginx configuration" sudo_cmd nginx -t
    diagnostic_check "Server certificate valid for 30 more days" openssl x509 -in "$directory/fleet-server.crt" -noout -checkend 2592000
  fi
  diagnostic_check "Separate Console signing key" sudo_cmd sh -ec '
    a=$(openssl pkey -in "$1" -pubout)
    b=$(openssl pkey -in "$2" -pubout)
    [ "$a" != "$b" ]
  ' sh "${ca%.crt}.key" "$directory/enrollment/terminal-ca.key"
  for key in update-signing evidence-signing; do
    diagnostic_check "$key key pair" sudo_cmd sh -ec '
      actual=$(openssl pkey -in "$1.key" -pubout)
      expected=$(cat "$1.pub")
      [ "$actual" = "$expected" ]
    ' sh "$directory/enrollment/$key"
  done
  counts="$(docker_compose exec -T server python -c '
from app.db import SessionLocal
from sqlalchemy import text
with SessionLocal() as db:
    active, total = db.execute(text("SELECT count(*) FILTER (WHERE last_seen > now() - make_interval(secs => 120)), count(*) FROM hosts")).one()
    print(f"{active}/{total}")
' </dev/null 2>/dev/null)" || counts=""
  if [ -n "$counts" ]; then
    say "Agents seen in the last 120 seconds: $counts"
  else
    say "[FAIL] Agent heartbeat summary"
    issues=$((issues + 1))
  fi
  say "Failed checks: $issues"
  [ "$issues" -eq 0 ]
)

websocket_check() {
  # Exercise the actual Upgrade route without sending credentials or opening a terminal.
  curl --proto '=https' -s --http1.1 --max-time 6 --cacert "$ca" -o /dev/null \
    -H "Origin: $url" -H 'Connection: Upgrade' -H 'Upgrade: websocket' \
    -H "Sec-WebSocket-Key: $(openssl rand -base64 16)" -H 'Sec-WebSocket-Version: 13' \
    -w '%{http_code}' "$url/ws/terminal/guardian-doctor" | grep -qx 101
}

support_bundle() (
  umask 077
  dir="$(mktemp -d)"
  trap 'rm -rf "$dir"' EXIT
  # Only deterministic check labels and statuses. Never bundle raw command output.
  if portal_doctor >"$dir/result" 2>/dev/null; then result=passed; else result=failed; fi
  {
    printf 'Guardian diagnostics: %s\n' "$result"
    grep -E '^\[(OK|FAIL|WARN)\] +[A-Za-z0-9 -]+$' "$dir/result" || :
  } >"$dir/checks.txt"
  bundle="$(mktemp ./guardian-support.XXXXXXXX.tar.gz)"
  tar -czf "$bundle" --owner=0 --group=0 --numeric-owner --mtime=@0 -C "$dir" checks.txt
  say "Private support bundle: $bundle"
)
