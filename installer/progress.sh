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
  trap '
    log_status=$?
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

# The fixed header leaves a scrolling area below it for prompts and diagnostics.
# No cursor escapes or timer processes in logs, pipes or unattended installations.
progress_start() {
  progress_active=false
  progress_summary=""
  [ -t 1 ] && [ "${TERM:-dumb}" != dumb ] && [ "${INSTALL_PROGRESS:-auto}" != plain ] || return 0
  set -- $(stty size <&3 2>/dev/null || :)
  [ "$#" = 2 ] && [ "$1" -ge 9 ] && [ "$2" -ge 32 ] || return 0
  progress_rows=$1
  progress_cols=$2
  progress_title=Preflight
  progress_steps="system network registry"
  if [ "$check_only" != true ]; then
    progress_title=Installation
    if [ "$docker_env_existing" = true ]; then
      progress_title=Upgrade
      progress_steps="$progress_steps backup"
    fi
    if [ "$docker_env_existing" = true ] && [ "$resume" != true ]; then
      progress_steps="$progress_steps packages source build config tls db launch health verify"
    else
      progress_steps="$progress_steps packages source config tls build db launch health verify"
    fi
    if [ -n "$deploy_hosts" ] || [ "$update_agents" != false ]; then
      progress_steps="$progress_steps agents"
    fi
  fi
  set -- $progress_steps
  progress_total=$#
  progress_height=$((progress_total + 5))
  if [ "$progress_rows" -lt "$((progress_height + 5))" ] || [ "$progress_cols" -lt 44 ]; then
    progress_height=5
  fi
  progress_utf=0
  case "${LC_ALL:-${LC_CTYPE:-${LANG:-}}}" in *[Uu][Tt][Ff]*8*) progress_utf=1 ;; esac
  progress_color=0
  [ -n "${NO_COLOR:-}" ] || progress_color=1
  progress_started=$(date +%s)
  # A checkout update can exec the new installer midway through the run.
  case "${FLEET_PROGRESS_START:-}" in
    ""|*[!0-9]*) ;;
    *) if [ "${FLEET_INSTALL_REEXEC:-0}" = 1 ] && [ "$FLEET_PROGRESS_START" -le "$progress_started" ]; then
         progress_started=$FLEET_PROGRESS_START
       fi ;;
  esac
  progress_active=true
  progress_timer=""
  trap 'progress_stop "$?"' EXIT
  trap 'exit 130' INT
  trap 'exit 143' HUP TERM
  # Scroll previous output into history. DECSTBM reserves the top lines.
  printf '%*s' "$progress_rows" '' | tr ' ' '\n'
  printf '\033[%d;r\033[%d;1H' "$((progress_height+1))" "$((progress_height+1))"
  progress_step system
  progress_clock
  (
    while sleep 1 && kill -0 "$$" 2>/dev/null; do
      progress_clock
    done
  ) &
  progress_timer=$!
} 3>&1

progress_clock() {
  seconds=$(( $(date +%s) - progress_started ))
  case $((seconds % 4)) in 0) glyph='|' ;; 1) glyph='/' ;; 2) glyph='-' ;; *) glyph='\' ;; esac
  printf '\0337\033[%d;1H  %s  Elapsed time  %02d:%02d\0338' "$progress_height" "$glyph" "$((seconds/60))" "$((seconds%60))"
}

progress_step() {
  [ "${progress_active:-false}" = true ] || return 0
  progress_version=""
  if [ "$local_checkout" != true ] && valid_tag "$INSTALL_REF"; then
    progress_version=" $INSTALL_REF"
  elif [ -r "$APP_DIR/VERSION" ]; then
    progress_version=" v$(head -n 1 "$APP_DIR/VERSION" | tr -cd 'a-zA-Z0-9.-')"
  fi
  if [ "$1" = complete ] && [ "$check_only" != true ]; then
    # The portal URLs and configuration paths can scroll the header away.
    progress_seconds=$(( $(date +%s) - progress_started ))
    progress_summary=$(printf '%s complete   100%%  %s/%s   Elapsed time  %02d:%02d' \
      "$progress_title" "$progress_total" "$progress_total" "$((progress_seconds/60))" "$((progress_seconds%60))")
  fi
  # Only fixed labels are rendered. Never put command arguments or log data here.
  awk -v steps="$progress_steps" -v current="$1" -v title="$progress_title" \
      -v version="$progress_version" -v height="$progress_height" -v cols="$progress_cols" \
      -v color="$progress_color" -v utf="$progress_utf" -v checkout="$local_checkout" '
    function line(row, text) { printf "\033[%d;1H\033[2K%s", row, text }
    BEGIN {
      label["system"]="System requirements"
      label["network"]="Network connectivity"
      label["registry"]="Docker registry"
      label["backup"]="Backup and restore verification"
      label["packages"]="Docker Engine and Compose"
      label["source"]=checkout=="true" ? "Local application source" : "Application download"
      label["config"]="Portal configuration"
      label["tls"]="TLS certificates and HTTPS"
      label["build"]="Building application container"
      label["db"]="PostgreSQL database"
      label["launch"]="Startup and database migrations"
      label["health"]="HTTPS health check"
      label["verify"]="Database schema and final checks"
      label["agents"]="Agent requests"
      n=split(steps, id, " ")
      for (i=1; i<=n; i++) if (id[i]==current) active=i
      if (current=="complete") active=n+1
      if (!active) exit
      if (color) { ok="\033[32m"; blue="\033[1;36m"; muted="\033[90m"; reset="\033[0m" }
      printf "\0337"
      heading="Linux Guardian" version "  /  " title
      if (length(heading)>cols-3) heading="Linux Guardian  /  " title
      line(1,"  " blue heading reset)
      for (i=1; i<=n; i++) {
        if (height==5 && i!=active) continue
        if (i<active) mark=ok (utf ? "✓" : "+") reset
        else if (i==active) mark=blue (utf ? "▶" : ">")
        else mark=muted (utf ? "○" : "o")
        line(i==active && height==5 ? 2 : i+2,"  " mark "  " substr(label[id[i]],1,cols-7) reset)
      }
      if (height==5 && active>n) line(2,"  " ok "Complete" reset)
      width=cols<52 ? cols-17 : 34
      for (i=1;i<=width;i++) bar=bar (i<=int(width*(active-1)/n) ? (utf ? "█" : "#") : (utf ? "░" : "-"))
      line(height-1, sprintf("  %s%s%s  %3d%%  %d/%d",blue,bar,reset,100*(active-1)/n,active-1,n))
      printf "\0338"
    }'
}

progress_stop() {
  [ "${progress_active:-false}" = true ] || return 0
  if [ -n "$progress_timer" ]; then
    kill "$progress_timer" 2>/dev/null || :
    wait "$progress_timer" 2>/dev/null || :
  fi
  progress_active=false
  seconds=$(( $(date +%s) - progress_started ))
  progress_result=""
  if [ "${1:-0}" != 0 ]; then progress_result="Stopped   "; fi
  printf '\0337\033[%d;1H\033[2K  %sElapsed time  %02d:%02d\033[r\0338' "$progress_height" "$progress_result" "$((seconds/60))" "$((seconds%60))"
}

record_install_stage() {
  set_env_value "$resume_file" "STAGE" "$1"
  info "Installation stage: $1"
}
