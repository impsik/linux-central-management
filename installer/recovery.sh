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
  sudo_cmd python3 -IB "$APP_DIR/installer/backup.py" "$database" "$server" \
    "$saved_ca" "$saved_terminal" "$previous_revision"
)
