installation_fingerprint() (
  # Include local changes and saved configuration, without saving their contents.
  cd "$APP_DIR"
  fingerprint_work="$(mktemp -d)"
  trap 'rm -rf "$fingerprint_work"' EXIT
  git ls-files --cached --others --exclude-standard -z -- .dockerignore install.sh package.json package-lock.json agent server deploy scripts > "$fingerprint_work/files" || exit 1
  xargs -0 sha256sum < "$fingerprint_work/files" > "$fingerprint_work/hashes" || exit 1
  sha256sum "$root_env" "$docker_env" >> "$fingerprint_work/hashes" || exit 1
  sha256sum "$fingerprint_work/hashes" | awk '{print $1}'
)

start_server_stack() {
  stack_fingerprint="$(installation_fingerprint)"
  if [ "$resume" = "true" ] &&
     [ "$(get_env_value "$resume_file" STACK_FINGERPRINT)" = "$stack_fingerprint" ] &&
     wait_for_health "$server_url" "$fleet_ca_cert" 1; then
    info "Resuming: unchanged Master is healthy; skipping Docker rebuild"
    return
  fi
  if [ "${1:-false}" != true ]; then
    # Failed probes must never invoke recover_portal (which stops the live server).
    restore_on_failure="${rollback_armed:-false}"
    rollback_armed=false
    record_install_stage "image-check"
    prepare_server_image
    rollback_armed="$restore_on_failure"
  fi
  record_install_stage "server-start"
  info "Starting server with Docker Compose"
  (
    cd "$APP_DIR/deploy/docker"
    progress_step db
    run_logged "Starting database" docker_compose up -d db
    if [ "${bundled_db:-true}" = true ]; then sync_postgres_password "$postgres_password"; fi
    progress_step launch
    run_logged "Starting application" docker_compose up -d --no-build --remove-orphans
  )
  set_env_value "$resume_file" "STACK_FINGERPRINT" "$stack_fingerprint"
}

install_exit_hint() {
  install_exit_status=$?
  progress_stop "$install_exit_status"
  if [ "$install_exit_status" -ne 0 ] && [ -f "$resume_file" ]; then
    warn "Installation stopped during: $(get_env_value "$resume_file" STAGE)"
    if [ "${rollback_armed:-false}" = true ]; then
      warn "Reverting the application without replacing the live database"
      recover_portal "$recovery_point" || warn "Recovery incomplete. Inspect the database revision and logs before --restore $recovery_point."
      set_env_value "$resume_file" NEED_BACKUP true
      set_env_value "$resume_file" STACK_FINGERPRINT ""
    fi
    case "$(get_env_value "$resume_file" STAGE)" in
      image-check) warn "Candidate image failed verification. The live services were not replaced. Check the build and startup logs." ;;
      server-start|server-health) warn "Check Docker disk space, Compose logs and proxy availability." ;;
      OS-packages) warn "Check enabled repositories, package locks and internet access." ;;
      backup) warn "Check database availability, backup space and recovery key permissions." ;;
      certificates) warn "Check the CA key pair, proxy listeners and certificate paths." ;;
    esac
    warn "After correcting the problem, continue with: $APP_DIR/install.sh --resume"
  fi
}

# Check the running application, not just a successful response from an old proxy.
verify_running_release() (
  cd "$APP_DIR/deploy/docker"
  release="$(cat "$APP_DIR/VERSION")"
  docker_compose exec -T server python -c '
import sys
from app.version import APP_VERSION
from app.db import SessionLocal
from sqlalchemy import text
from alembic.config import Config
from alembic.script import ScriptDirectory

if APP_VERSION != sys.argv[1]:
    sys.exit("Unexpected running server version")
with SessionLocal() as db:
    revision = db.execute(text("select version_num from alembic_version")).scalar_one()
    if revision != ScriptDirectory.from_config(Config("alembic.ini")).get_current_head():
        sys.exit("Incomplete database migration")
    active, total = db.execute(text("SELECT count(*) FILTER (WHERE last_seen > now() - make_interval(secs => 120)), count(*) FROM hosts")).one()
    print(f"Running version {APP_VERSION}, schema {revision}, recent heartbeats {active}/{total}")
    if db.execute(text("SELECT rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls FROM pg_roles WHERE rolname = current_user")).scalar():
        print("WARNING: Portal database account has cluster-wide privileges. See docs/security-baseline.md before migrating.")
    if active < total:
        print("Review offline hosts in Host Inventory.")
' "$release"
)
