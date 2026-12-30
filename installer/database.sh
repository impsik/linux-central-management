configure_database() {
  current_postgres_password="$(get_env_value "$docker_env" "POSTGRES_PASSWORD")"
  current_database_url="$(get_env_value "$docker_env" "DATABASE_URL")"
  bundled_db=true
  case "$current_database_url" in
    ""|postgresql+psycopg://fleet:*@db:5432/fleet) ;;
    *) bundled_db=false ;;
  esac
  postgres_password="$current_postgres_password"
  database_url="$current_database_url"
  if [ "$bundled_db" = false ]; then
    # Compose still requires a password for its own database container.
    [ -n "$postgres_password" ] || postgres_password="$(random_hex 24)"
    info "Preserved custom DATABASE_URL. Manage its credentials independently."
    return
  fi
  if is_placeholder_value "$current_postgres_password" ||
     advanced_confirm "Rotate the bundled Postgres password and update its connection URL?" "n"; then
    postgres_password="$(random_hex 24)"
  fi
  if [ "$postgres_password" != "$current_postgres_password" ] || [ -z "$current_database_url" ] ||
     [ "$current_database_url" = 'postgresql+psycopg://fleet:fleet@db:5432/fleet' ] ||
     [ "$current_database_url" = 'postgresql+psycopg://fleet:change-me-postgres-password@db:5432/fleet' ]; then
    url_password="$(printf '%s' "$postgres_password" | python3 -c 'from urllib.parse import quote; import sys; print(quote(sys.stdin.read(), safe=""))')"
    database_url="postgresql+psycopg://fleet:${url_password}@db:5432/fleet"
  fi
}

sync_postgres_password() {
  password="$1"
  escaped_password="$(printf '%s' "$password" | sed "s/'/''/g")"
  info "Synchronizing bundled Postgres role password"
  i=0
  while [ "$i" -lt 60 ]; do
    if docker_compose exec -T db pg_isready -h 127.0.0.1 -U fleet -d fleet >/dev/null 2>&1; then
      break
    fi
    i=$((i + 1))
    sleep 2
  done

  if [ "$i" -ge 60 ]; then
    warn "Bundled Postgres did not become ready; skipping password sync"
    return 1
  fi

  if printf "ALTER USER fleet WITH PASSWORD '%s';\n" "$escaped_password" | docker_compose exec -T db psql -v ON_ERROR_STOP=1 -U fleet -d fleet >/dev/null; then
    info "Bundled Postgres role password is in sync"
  else
    warn "Could not synchronize bundled Postgres password. Check: cd $APP_DIR/deploy/docker && docker compose logs db"
    return 1
  fi
}

wait_for_health() {
  url="$1"
  ca_cert="${2:-}"
  info "Waiting for $url/health"
  attempts="${3:-60}"
  i=0
  while [ "$i" -lt "$attempts" ]; do
    if [ -n "$ca_cert" ]; then
      health_ok="$(curl --connect-timeout 5 --max-time 10 --max-filesize 65536 -fsS --cacert "$ca_cert" "$url/health" 2>/dev/null)" || health_ok=""
    else
      health_ok="$(curl --connect-timeout 5 --max-time 10 --max-filesize 65536 -fsS "$url/health" 2>/dev/null)" || health_ok=""
    fi
    if printf '%s' "$health_ok" | python3 -c '
import json, sys
try:
    reply = json.load(sys.stdin)
    sys.exit(0 if isinstance(reply, dict) and reply.get("ok") is True
             and reply.get("service") == "fleet-server" else 1)
except ValueError:
    sys.exit(1)
'; then
      info "Server health check passed"
      return 0
    fi
    i=$((i + 1))
    if [ "$i" -lt "$attempts" ]; then sleep 2; fi
  done
  warn "Expected Linux Guardian health JSON (service fleet-server, ok true). Server did not answer $url/health yet. Check: cd $APP_DIR/deploy/docker && docker compose logs server"
  warn "TLS/connectivity diagnostic:"
  # Keep certificate verification enabled and expose the actual final error.
  if [ -n "$ca_cert" ]; then
    curl -sS --cacert "$ca_cert" --connect-timeout 10 --max-time 15 "$url/health" >/dev/null || true
  else
    curl -sS --connect-timeout 10 --max-time 15 "$url/health" >/dev/null || true
  fi
  return 1
}
