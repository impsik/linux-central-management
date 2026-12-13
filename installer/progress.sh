init_install_log() {
  if [ -z "${FLEET_INSTALL_LOG:-}" ]; then
    log_dir="$APP_DIR.install-logs"
    (umask 077; mkdir -p "$log_dir")
    FLEET_INSTALL_LOG="$(mktemp "$log_dir/install-XXXXXXXX.log")"
  fi
  chmod 600 "$FLEET_INSTALL_LOG"
  export FLEET_INSTALL_LOG
  info "Detailed installation log: $FLEET_INSTALL_LOG"
}

run_logged() (
  # A subshell keeps log bookkeeping out of callers' shell variables. Calling
  # commands directly preserves errexit, including inside shell functions.
  log_label="$1"
  shift
  if [ -z "${FLEET_INSTALL_LOG:-}" ]; then
    "$@"
    exit
  fi
  info "$log_label..."
  printf '\n--- %s ---\n' "$log_label" >> "$FLEET_INSTALL_LOG"
  log_first_line=$(( $(wc -l < "$FLEET_INSTALL_LOG") + 1 ))
  watch_pid=""
  if [ -t 1 ] && [ "${TERM:-}" != dumb ]; then
    (
      started=$(date +%s)
      while sleep 1; do
        elapsed=$(($(date +%s) - started))
        printf '\r[%02d:%02d] %s ...' "$((elapsed/60))" "$((elapsed%60))" "$log_label"
      done
    ) &
    watch_pid=$!
  fi
  trap '
    log_status=$?
    if [ -n "$watch_pid" ]; then
      kill "$watch_pid" 2>/dev/null || :
      wait "$watch_pid" 2>/dev/null || :
      printf "\r\033[K"
    fi
    if [ "$log_status" -eq 0 ]; then
      info "$log_label: done"
    else
      warn "$log_label: failed (exit $log_status)"
      sed -n "${log_first_line},\$p" "$FLEET_INSTALL_LOG" | tail -n 25 >&2
      warn "Full log: $FLEET_INSTALL_LOG"
    fi
    exit "$log_status"
  ' EXIT
  trap 'exit 130' INT
  trap 'exit 143' HUP TERM
  "$@" >> "$FLEET_INSTALL_LOG" 2>&1
)

progress() {
  # Count completed stages, never guess duration or display 100% on failure.
  [ -t 1 ] || return 0
  [ "${TERM:-}" != dumb ] || return 0
  completed="$1"
  total=7
  if [ -n "$deploy_hosts" ] || [ "$update_agents" != false ]; then total=8; fi
  filled=$((24 * completed / total))
  bar="$(printf '%*s' "$filled" '' | tr ' ' '=')"
  printf '[%-24s] %s/%s  %s\n' "$bar" "$completed" "$total" "$2"
}

record_install_stage() {
  set_env_value "$resume_file" "STAGE" "$1"
  info "Installation stage: $1"
}
