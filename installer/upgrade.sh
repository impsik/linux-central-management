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
  record_install_stage "server-start"
  info "Starting server with Docker Compose"
  (
    cd "$APP_DIR/deploy/docker"
    # Do not rotate credentials under a running server during a long build.
    run_logged "Building application" docker_compose build server
    run_logged "Starting database" docker_compose up -d db
    if [ "${bundled_db:-true}" = true ]; then sync_postgres_password "$postgres_password"; fi
    run_logged "Starting application" docker_compose up -d --no-build --remove-orphans
  )
  set_env_value "$resume_file" "STACK_FINGERPRINT" "$stack_fingerprint"
}

install_exit_hint() {
  install_exit_status=$?
  if [ "$install_exit_status" -ne 0 ] && [ -f "$resume_file" ]; then
    warn "Installation stopped during: $(get_env_value "$resume_file" STAGE)"
    if [ "${rollback_armed:-false}" = true ]; then
      warn "Reverting the application without replacing the live database"
      recover_portal "$recovery_point" || warn "Recovery incomplete. Inspect the database revision and logs before --restore $recovery_point."
      set_env_value "$resume_file" NEED_BACKUP true
      set_env_value "$resume_file" STACK_FINGERPRINT ""
    fi
    warn "After correcting the problem, continue with: $APP_DIR/install.sh --resume"
  fi
}
