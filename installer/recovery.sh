backup_portal() (
  cd "$APP_DIR/deploy/docker"
  [ -f "$docker_env" ] && [ -f "$root_env" ] || err "No existing portal configuration to back up."
  case "$(get_env_value "$docker_env" DATABASE_URL)" in
    ""|postgresql+psycopg://fleet:*@db:5432/fleet) ;;
    *)
      case "${FLEET_BACKUP_HOOK:-}" in
        /*) info "Verifying a backup via the configured external database hook"
            "$FLEET_BACKUP_HOOK"
            return ;;
        *) err "Set FLEET_BACKUP_HOOK to the absolute path of a verified backup program for this custom DATABASE_URL." ;;
      esac ;;

  esac
  database="$(docker_compose ps -q db)"
  server="$(docker_compose ps -q server)"
  [ -n "$database" ] || err "Cannot back up the existing database. Start the db service and retry."
  saved_ca="$(get_env_value "$root_env" FLEET_CA_CERT)"
  saved_ca="${saved_ca:-/etc/fleet-pki/fleet-ca.crt}"
  saved_terminal="$(get_env_value "$root_env" FLEET_TERMINAL_CA_CERT)"
  saved_terminal="${saved_terminal:-$saved_ca}"
  info "Creating a private backup and rehearsing a restore in an isolated database"
  kind="${1:-manual}"
  if [ ! -f "$APP_DIR/installer/vault.py" ]; then
    sudo_cmd python3 -IB "$APP_DIR/installer/backup.py" "$database" "$server" "$saved_ca" "$saved_terminal" "$previous_revision"
    return
  fi
  point="$(sudo_cmd python3 -IB "$APP_DIR/installer/backup.py" "$database" "$server" \
    "$saved_ca" "$saved_terminal" "$previous_revision" "$kind")"
  if [ "$kind" = upgrade ]; then
    case "$point" in upgrade-*.gdb) set_env_value "$resume_file" RECOVERY_POINT "$point" ;;
      *) err "Backup did not return a recovery point" ;; esac
  fi
)

list_backups() {
  sudo_cmd find /var/backups/linux-guardian -maxdepth 1 -type f -name '*.gdb' -printf '%f\n'
}

recover_portal() (
  cd "$APP_DIR/deploy/docker" || exit 1
  database="$(docker_compose ps -q db)" || exit 1
  [ -n "$database" ] || err "Start the database before restoring."
  point="$1"
  shift
  sudo_cmd python3 -IB "$APP_DIR/installer/recover.py" "$point" "$database" "$@"
)

configure_daily() (
  [ -f "$APP_DIR/installer/daily.py" ] || return 0
  daily="${FLEET_DAILY_BACKUP:-$(get_env_value "$root_env" FLEET_DAILY_BACKUP)}"
  if [ "${bundled_db:-true}" != true ]; then daily=false; fi
  daily="${daily:-true}"
  if [ "$daily" = true ]; then
    cd "$APP_DIR/deploy/docker"
    sudo_cmd python3 -IB "$APP_DIR/installer/daily.py" "$APP_DIR" "$(docker_compose ps -q db)" \
      "$fleet_ca_cert" "$terminal_ca_cert" "$(git rev-parse HEAD)"
    sudo_cmd systemctl daemon-reload
    sudo_cmd systemctl enable --now linux-guardian-backup.timer
    info "Daily encrypted backups enabled. Escrow /etc/linux-guardian/recovery/key separately after the first backup."
  elif [ -f /etc/systemd/system/linux-guardian-backup.timer ]; then
    sudo_cmd systemctl disable --now linux-guardian-backup.timer
  fi
  set_env_value "$root_env" FLEET_DAILY_BACKUP "$daily"
)
