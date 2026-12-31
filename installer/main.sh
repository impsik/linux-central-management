acquire_lock() {
  if [ "${lock_acquired:-false}" = true ]; then return 0; fi
  if have flock && [ "${FLEET_INSTALL_REEXEC:-0}" != 1 ]; then
    [ ! -L "$APP_DIR.install-lock" ] || err "Refusing a symbolic link for the installer lock"
    exec 8>>"$APP_DIR.install-lock"
    flock -n 8 || err "Another installer is already running for $APP_DIR"
    lock_acquired=true
  fi
}

main() {
  say "Linux Guardian installer"
  say "----------------------------------"

  if [ "${1:-}" = --wizard ] || { [ "$#" = 0 ] && [ -t 0 ] && [ -t 1 ] && is_tty &&
     [ "${FLEET_INSTALL_REEXEC:-0}" = 0 ] && [ -z "${INSTALL_CHECK_ONLY:-}${INSTALL_RESUME:-}${INSTALL_ADVANCED:-}${FLEET_HOSTNAME:-}" ]; }; then
    is_tty || err "The wizard needs an interactive terminal"
    [ "$#" -le 1 ] || err "Use --wizard separately"
    choice="$(wizard_choice)"
    case "$choice" in
      exit|"") return 0 ;;
      express|advanced|upgrade|check|doctor|resume|backup|repair|rollback|restore|uninstall) set -- "--$choice" ;;
      *) err "Invalid menu selection" ;;
    esac
  fi

  advanced="${INSTALL_ADVANCED:-false}"
  check_only="${INSTALL_CHECK_ONLY:-false}"
  resume="${INSTALL_RESUME:-false}"
  local_checkout=""
  express="${INSTALL_EXPRESS:-false}"
  upgrade_only="${INSTALL_UPGRADE_ONLY:-false}"
  operation=""
  snapshot=""
  yes=false
  doctor=false
  backup_only=false
  check_updates=false
  explicit_target=false
  while [ "$#" -gt 0 ]; do
    option="$1"
    shift
    case "$option" in
      --rollback|--list-backups|--restore|--repair|--uninstall|--support-bundle)
        [ -z "$operation" ] || err "Choose one maintenance operation"
        operation=$option
        if [ "$operation" = --restore ] && [ "$#" -gt 0 ]; then
          case "$1" in --*) ;; *) snapshot="$1"; shift ;; esac
        fi ;;
      --yes) yes=true ;;
      --express) express=true ;;
      --upgrade) upgrade_only=true ;;
      --doctor) doctor=true ;;
      --backup) backup_only=true ;;
      --check-updates) check_updates=true ;;
      --channel|--version)
        [ "$explicit_target" = false ] || err "Select one installation target"
        [ "$#" -gt 0 ] || err "$option needs a value"
        explicit_target=true
        INSTALL_REF_WAS_SET=true
        case "$option:$1" in
          --channel:stable) INSTALL_REF_WAS_SET="" ;;
          --channel:preview) INSTALL_REF=@preview ;;
          --channel:development) INSTALL_REF=main ;;
          --version:*) valid_tag "$1" || err "Use --version vX.Y.Z"; INSTALL_REF="$1" ;;
          *) err "Use --channel stable, preview or development" ;;
        esac
        shift ;;
      --advanced) advanced="true" ;;
      --check) check_only="true" ;;
      --resume) resume="true" ;;
      --local-checkout) local_checkout="true" ;;
      --help|-h)
        say "Usage: sh install.sh [--check] [--advanced] [--resume] [--local-checkout]"
        say "  --wizard    Interactive menu (automatic in a terminal with no options)"
        say "  --express   New portal with managed HTTPS and Console off"
        say "  --upgrade   Upgrade an existing portal, keeping its Console setting"
        say "  --channel stable|preview|development  Use the latest release (default) or main"
        say "  --version vX.Y.Z  Pin an exact release tag"
        say "  --check-updates   Compare the local and published versions"
        say "  --doctor    Check an installed portal, TLS, migrations, keys and agents"
        say "  --support-bundle  Save a private archive of diagnostic statuses only"
        say "  --repair    Rebuild locally and repair managed services"
        say "  --uninstall Stop the portal after backup, retaining data (confirm or pass --yes)"
        say "  --rollback  Revert the last upgrade without replacing the live database"
        say "  --list-backups  List verified encrypted snapshots"
        say "  --restore FILE  Restore an encrypted snapshot (confirm or pass --yes)"
        say "  --backup    Create and verify a local recovery point without upgrading"
        say "  --check     Run preflight only; do not install or write configuration"
        say "  --advanced  Include CA/IP and token rotation options"
        say "  --resume    Reuse saved answers/ref and skip rebuilding an unchanged healthy Master"
        say "  --local-checkout  Install the existing checkout without fetching or changing Git files"
        say "  Add hosts over HTTPS from Connect a Linux host in the web UI."
        say "  Optional SSH/Ansible attachment: ./add-host.sh or ATTACH_HOSTS=host ./install.sh"
        say "  Queue signed HTTPS agent updates: UPDATE_AGENTS=true ./install.sh"
        say "  Legacy SSH agent updates: UPDATE_AGENTS=ssh ./install.sh"
        return 0 ;;
      *) err "Unknown option: $option. Run sh install.sh --help." ;;
    esac
  done
  if [ "$resume" = "true" ]; then
    [ "$advanced" != "true" ] || err "Use --resume or --advanced separately; resume preserves existing credentials."
  fi
  case "${FLEET_OPEN_HTTPS:-true}" in true|false) ;; *) err "FLEET_OPEN_HTTPS must be true or false" ;; esac
  case "${FLEET_DAILY_BACKUP:-true}" in true|false) ;; *) err "FLEET_DAILY_BACKUP must be true or false" ;; esac
  export INSTALL_EXPRESS="$express" INSTALL_UPGRADE_ONLY="$upgrade_only"
  export INSTALL_ADVANCED="$advanced" INSTALL_CHECK_ONLY="$check_only" INSTALL_RESUME="$resume"
  case "$INSTALL_DIR" in
    /*) ;;
    *) INSTALL_DIR="$(pwd)/$INSTALL_DIR" ;;
  esac
  APP_DIR="$INSTALL_DIR"
  script_dir="$(CDPATH='' cd "$(dirname -- "$0")" && pwd -P)"
  if is_application_checkout "$script_dir"; then
    APP_DIR="$script_dir"
  elif is_application_checkout .; then
    APP_DIR="$(pwd)"
  fi
  docker_env="$APP_DIR/deploy/docker/.env"
  root_env="$APP_DIR/.env"
  resume_file="$APP_DIR.install-progress"
  if [ "$yes" = true ]; then
    case "$operation" in --restore|--uninstall) ;; *) err "Use --yes only for restore or uninstall" ;; esac
  fi
  if [ -n "$operation" ]; then
    for flag in "$doctor" "$backup_only" "$check_only" "$check_updates" "$resume" "$express" "$upgrade_only" "$advanced" "$explicit_target" "$local_checkout"; do
      [ "$flag" != true ] || err "Run maintenance options separately"
    done
    [ -f "$docker_env" ] && [ -f "$root_env" ] || err "Expected an existing installation"
  fi
  if [ "$doctor" = true ]; then
    [ "$backup_only" = false ] && [ "$check_updates" = false ] && [ "$check_only" = false ] || err "Use --doctor separately"
    [ -r "$APP_DIR/installer/doctor.sh" ] || err "Run --doctor in an installed Linux Guardian checkout."
    . "$APP_DIR/installer/doctor.sh"
    portal_doctor
    return
  fi
  if [ "$check_updates" = true ]; then
    [ "$backup_only" = false ] || err "Choose one operation"
    if [ -f "$APP_DIR/VERSION" ]; then say "Checkout version: $(cat "$APP_DIR/VERSION")"; fi
    say_tag="$(latest_release)"
    say "Latest stable release: $say_tag"
    return 0
  fi
  previous_revision="${FLEET_PREVIOUS_REVISION:-$(git -C "$APP_DIR" rev-parse --verify HEAD 2>/dev/null || echo unknown)}"
  case "$operation" in
    --list-backups) list_backups; return ;;
    --restore|--rollback)
      acquire_lock
      if [ "$operation" = --restore ]; then
        if [ -z "$snapshot" ]; then
          list_backups
          snapshot="$(prompt "Backup filename" "")"
        fi
        [ -n "$snapshot" ] || err "Specify the backup filename"
        [ "$yes" = true ] || { is_tty && confirm "Replace the active database and configuration with $snapshot?" no; } || err "Restore cancelled"
        recover_portal "$snapshot" --restore-db
      else
        snapshot="$(get_env_value "$resume_file" RECOVERY_POINT)"
        [ -n "$snapshot" ] || err "No application rollback point recorded"
        recover_portal "$snapshot"
      fi
      set_env_value "$resume_file" STACK_FINGERPRINT ""
      set_env_value "$resume_file" NEED_BACKUP true
      return ;;
    --support-bundle)
      . "$APP_DIR/installer/doctor.sh"
      support_bundle
      return ;;
    --uninstall) uninstall_portal; return ;;
    --repair)
      local_checkout=true
      upgrade_only=true
      acquire_lock
      sudo_cmd systemctl start docker
      (cd "$APP_DIR/deploy/docker" && docker_compose up -d db &&
        docker_compose exec -T db sh -c 'for i in $(seq 1 60); do pg_isready -h 127.0.0.1 -U fleet -d fleet && exit 0; sleep 1; done; exit 1')
      ;;
  esac
  if [ "$backup_only" = true ]; then
    [ "$check_only" = false ] && [ "$resume" = false ] || err "Use --backup separately"
    acquire_lock
    backup_portal
    return
  fi
  if [ "$resume" = "true" ]; then
    [ -f "$resume_file" ] || err "No saved installation progress. Run ./install.sh normally first."
    saved_stage="$(get_env_value "$resume_file" STAGE)"
    info "Resuming installation from: $saved_stage"
    [ -n "$local_checkout" ] || local_checkout="$(get_env_value "$resume_file" LOCAL_CHECKOUT)"
    if [ -z "$INSTALL_REF_WAS_SET" ] && [ "$explicit_target" = false ]; then
      saved_ref="$(get_env_value "$resume_file" INSTALL_REF)"
      INSTALL_REF="${saved_ref:-$INSTALL_REF}"
      INSTALL_REF_WAS_SET="${saved_ref:+true}"
    fi
    FLEET_HOSTNAME="${FLEET_HOSTNAME:-$(get_env_value "$resume_file" FLEET_HOSTNAME)}"
    FLEET_SERVER_IP="${FLEET_SERVER_IP:-$(get_env_value "$resume_file" FLEET_SERVER_IP)}"
    FLEET_CA_CERT="${FLEET_CA_CERT:-$(get_env_value "$resume_file" FLEET_CA_CERT)}"
    INSTALL_NGINX="${INSTALL_NGINX:-$(get_env_value "$resume_file" INSTALL_NGINX)}"
    ANSIBLE_USER="${ANSIBLE_USER:-$(get_env_value "$resume_file" ANSIBLE_USER)}"
    if [ "$saved_stage" != "complete" ]; then
      ATTACH_HOSTS="${ATTACH_HOSTS-$(get_env_value "$resume_file" ATTACH_HOSTS)}"
      UPDATE_AGENTS="${UPDATE_AGENTS-$(get_env_value "$resume_file" UPDATE_AGENTS)}"
    fi
  fi
  local_checkout="${local_checkout:-false}"
  if [ "$local_checkout" = true ] && [ "$explicit_target" = true ]; then
    err "--local-checkout cannot select a different release"
  fi
  select_release
  deploy_hosts="${ATTACH_HOSTS:-}"
  case "${UPDATE_AGENTS:-false}" in
    false|no|0) update_agents="false" ;;
    true|yes|1|https) update_agents="https" ;;
    ssh) update_agents="ssh" ;;
    *) err "UPDATE_AGENTS must be true (HTTPS), ssh, or false" ;;
  esac
  docker_env_existing="false"
  [ -f "$docker_env" ] && docker_env_existing="true"
  if [ "$upgrade_only" = true ] && [ "$docker_env_existing" != true ]; then
    err "--upgrade requires an installed portal"
  fi
  if [ "$express" = true ]; then
    [ "$docker_env_existing" = false ] || err "Use --upgrade for an existing portal"
    [ "$advanced" = false ] && [ "$resume" = false ] && [ "$upgrade_only" = false ] || err "Use --express for a new installation only"
    INSTALL_NGINX="${INSTALL_NGINX:-yes}"
  fi

  existing_url="$(get_env_value "$root_env" "SERVER_URL")"
  default_host="$(url_host "$existing_url")"
  if [ "$upgrade_only" = true ] && [ -n "$default_host" ]; then FLEET_HOSTNAME="${FLEET_HOSTNAME:-$default_host}"; fi
  [ -n "$default_host" ] || default_host="${FLEET_SERVER_IP:-$(primary_ip)}"
  application_host="${FLEET_HOSTNAME:-$(prompt "Application hostname (without https:// or a path)" "$default_host")}"
  validate_hostname "$application_host"
  server_url="https://$application_host"

  fleet_server_ip="$(get_env_value "$root_env" "FLEET_SERVER_IP")"
  [ -n "$fleet_server_ip" ] || fleet_server_ip="$(primary_ip)"
  if [ "$advanced" = "true" ]; then
    fleet_server_ip="${FLEET_SERVER_IP:-$(prompt "Fleet server IPv4 address" "$fleet_server_ip")}"
  else
    fleet_server_ip="${FLEET_SERVER_IP:-$fleet_server_ip}"
  fi
  validate_ipv4 "$fleet_server_ip"

  fleet_ca_cert="$(get_env_value "$root_env" "FLEET_CA_CERT")"
  [ -n "$fleet_ca_cert" ] || fleet_ca_cert="/etc/fleet-pki/fleet-ca.crt"
  if [ "$advanced" = "true" ]; then
    fleet_ca_cert="${FLEET_CA_CERT:-$(prompt "Internal CA certificate path" "$fleet_ca_cert")}"
  else
    fleet_ca_cert="${FLEET_CA_CERT:-$fleet_ca_cert}"
  fi

  select_terminal_ca

  proxy_default="yes"
  if [ "$docker_env_existing" = "true" ]; then
    proxy_default="$(get_env_value "$root_env" "INSTALL_NGINX")"
    if [ -z "$proxy_default" ]; then
      proxy_default="no"
      if have systemctl && systemctl is-active --quiet nginx; then proxy_default="yes"; fi
    fi
  fi
  if [ "$upgrade_only" = true ]; then INSTALL_NGINX="${INSTALL_NGINX:-$proxy_default}"; fi
  install_nginx="false"
  if [ -n "${INSTALL_NGINX:-}" ]; then
    case "$(printf '%s' "$INSTALL_NGINX" | tr '[:upper:]' '[:lower:]')" in
      y|yes|true|1) install_nginx="true" ;;
      n|no|false|0) install_nginx="false" ;;
      *) err "INSTALL_NGINX must be yes/no, true/false, or 1/0" ;;
    esac
  elif confirm "Let the installer configure HTTPS with nginx? (no = existing reverse proxy)" "$proxy_default"; then
    install_nginx="true"
  else
    warn "nginx setup skipped; you must configure a reverse proxy before attaching agents."
  fi

  say ""
  say "Installation endpoint summary:"
  say "  Application URL: $server_url"
  say "  Server IP:       $fleet_server_ip"
  say "  Internal CA:     $fleet_ca_cert"
  if [ "$install_nginx" = "true" ]; then
    say "  Reverse proxy:   nginx (installer managed)"
    if [ "$docker_env_existing" = false ] && [ "${FLEET_OPEN_HTTPS:-true}" = true ]; then
      say "  Firewall: allow TCP/443 on active UFW or firewalld. Opt out with FLEET_OPEN_HTTPS=false."
    fi
  else
    say "  Reverse proxy:   externally managed"
  fi
  stats="${FLEET_TELEMETRY_ENABLED:-$(get_env_value "$docker_env" FLEET_TELEMETRY_ENABLED)}"
  case "${stats:-true}" in
    false|no|0) say "  Usage statistics: disabled" ;;
    true|yes|1) say "  Usage statistics: random portal ID and VM count daily. Opt out with FLEET_TELEMETRY_ENABLED=false." ;;
    *) err "FLEET_TELEMETRY_ENABLED must be true or false" ;;
  esac
  say ""

  progress_start
  preflight
  if [ "$check_only" = "true" ]; then
    progress_step complete
    progress_stop
    info "Check complete. Rerun without --check to install."
    return 0
  fi

  if [ "$docker_env_existing" = true ]; then progress_step backup; fi
  mkdir -p "$(dirname "$resume_file")"
  previous_umask="$(umask)"
  umask 077
  acquire_lock
  [ ! -L "$resume_file" ] || err "Refusing a symbolic link for installer state"
  touch "$resume_file"
  chmod 600 "$resume_file"
  # Do not impose the state file's restrictive umask on public Git sources:
  # those files also have to be readable by the non-root container user.
  umask "$previous_umask"
  if [ "$resume" != true ] && [ "${FLEET_INSTALL_REEXEC:-0}" != 1 ]; then
    set_env_value "$resume_file" NEED_BACKUP "$docker_env_existing"
  fi
  set_env_value "$resume_file" INSTALL_REF "$INSTALL_REF"
  set_env_value "$resume_file" LOCAL_CHECKOUT "$local_checkout"
  set_env_value "$resume_file" FLEET_HOSTNAME "$application_host"
  set_env_value "$resume_file" FLEET_SERVER_IP "$fleet_server_ip"
  set_env_value "$resume_file" FLEET_CA_CERT "$fleet_ca_cert"
  set_env_value "$resume_file" INSTALL_NGINX "$install_nginx"
  set_env_value "$resume_file" ATTACH_HOSTS "$deploy_hosts"
  set_env_value "$resume_file" UPDATE_AGENTS "$update_agents"
  trap install_exit_hint EXIT
  trap 'exit 130' INT
  trap 'exit 143' HUP TERM
  init_install_log
  # A failed backup is always retried, including on --resume. On a first
  # installation a half-written .env does not imply a database already exists.
  need_backup="$(get_env_value "$resume_file" NEED_BACKUP)"
  if [ "$docker_env_existing" = true ] && { [ "$need_backup" != false ] || [ "${saved_stage:-}" = complete ]; }; then
    set_env_value "$resume_file" NEED_BACKUP true
    if [ -f "$APP_DIR/installer/backup.py" ] && { [ "$local_checkout" = true ] || [ -f "$APP_DIR/installer/vault.py" ]; }; then
      record_install_stage "backup"
      set_env_value "$resume_file" RECOVERY_POINT ""
      backup_portal upgrade
      set_env_value "$resume_file" NEED_BACKUP false
    fi
  fi
  progress_step packages
  if [ "${FLEET_INSTALL_REEXEC:-0}" != 1 ]; then
    record_install_stage "OS-packages"
    install_packages
  fi
  progress_step source
  # Preserve validated endpoint answers if ensure_repo restarts the updated
  # installer. Environment overrides skip only these already answered prompts.
  export FLEET_HOSTNAME="$application_host" FLEET_SERVER_IP="$fleet_server_ip"
  export FLEET_CA_CERT="$fleet_ca_cert" INSTALL_NGINX="$install_nginx"
  export INSTALL_REF FLEET_PREVIOUS_REVISION="$previous_revision"
  record_install_stage "checkout-update"
  ensure_repo
  cd "$APP_DIR"
  if [ "$(get_env_value "$resume_file" NEED_BACKUP)" = true ]; then
    record_install_stage "backup"
    backup_portal upgrade
    set_env_value "$resume_file" NEED_BACKUP false
  fi
  recovery_point="$(get_env_value "$resume_file" RECOVERY_POINT)"
  image_ready=false
  rollback_armed=false
  # Check upgrades before rewriting configuration or arming destructive recovery.
  # Resume may skip a rebuild only after verifying the saved fingerprint.
  if [ "$docker_env_existing" = true ] && [ "$resume" != true ]; then
    progress_step build
    record_install_stage "image-check"
    prepare_server_image
    image_ready=true
  fi
  if [ "$docker_env_existing" = true ] && [ -n "$recovery_point" ]; then
    rollback_armed=true
    if [ "$install_nginx" != true ] && wait_for_health "$server_url" "$fleet_ca_cert" 1; then require_proxy=true; fi
    info "Target version $(cat VERSION). Recovery point: $recovery_point"
    if git cat-file -e "$previous_revision^{commit}" 2>/dev/null; then
      info "Changed migration files: $(git diff --name-only "$previous_revision" HEAD -- server/alembic/versions | wc -l)"
    fi
  fi
  progress_step config
  record_install_stage "configuration"
  docker_env="$APP_DIR/deploy/docker/.env"
  root_env="$APP_DIR/.env"
  umask 077
  [ -f "$docker_env" ] || cp "$APP_DIR/deploy/docker/env.example" "$docker_env"
  [ -f "$root_env" ] || cp "$APP_DIR/env.example" "$root_env"
  if [ -n "${FLEET_TELEMETRY_ENABLED:-}" ]; then
    set_env_value "$docker_env" FLEET_TELEMETRY_ENABLED "$FLEET_TELEMETRY_ENABLED"
  fi

  current_bootstrap_user="$(get_env_value "$docker_env" "BOOTSTRAP_USERNAME")"
  [ -n "$current_bootstrap_user" ] || current_bootstrap_user="admin"
  bootstrap_user="$current_bootstrap_user"
  if [ "$docker_env_existing" != "true" ]; then
    bootstrap_user="$(prompt "Admin username" "$current_bootstrap_user")"
  fi

  current_bootstrap_password="$(get_env_value "$docker_env" "BOOTSTRAP_PASSWORD")"
  bootstrap_password_display=""
  if is_placeholder_value "$current_bootstrap_password"; then
    generated_password="$(random_password)"
    bootstrap_password="$(prompt_secret_or_generate "Bootstrap admin password" "$generated_password")"
    # Never echo an operator-supplied password.
    if [ "$bootstrap_password" = "$generated_password" ]; then bootstrap_password_display="$bootstrap_password"; fi
  else
    bootstrap_password="$current_bootstrap_password"
    bootstrap_password_display=""
    info "Preserved bootstrap credentials. Manage existing user passwords in the portal."
  fi

  current_agent_token="$(get_env_value "$docker_env" "AGENT_SHARED_TOKEN")"
  if is_placeholder_value "$current_agent_token"; then
    agent_token="$(random_hex 32)"
  elif advanced_confirm "Agent shared token already exists. Rotate it now? Existing agents must be redeployed if rotated." "n"; then
    agent_token="$(random_hex 32)"
  else
    agent_token="$current_agent_token"
    info "Preserved existing AGENT_SHARED_TOKEN"
  fi

  current_mfa_key="$(get_env_value "$docker_env" "MFA_ENCRYPTION_KEY")"
  if is_placeholder_value "$current_mfa_key"; then
    mfa_key="$(fernet_key)"
  elif advanced_confirm "MFA encryption key already exists. Rotate it now? Existing MFA enrollments may need to be reset." "n"; then
    mfa_key="$(fernet_key)"
  else
    mfa_key="$current_mfa_key"
    info "Preserved existing MFA_ENCRYPTION_KEY"
  fi

  current_terminal_token="$(get_env_value "$docker_env" "AGENT_TERMINAL_TOKEN")"
  terminal_token=""
  if is_placeholder_value "$current_terminal_token"; then
    if [ "$resume" != "true" ] && [ "$express" != true ] && [ "$upgrade_only" != true ] && confirm "Enable browser Console now? (yes/no)" "no"; then
      terminal_token="$(random_hex 32)"
    fi
  elif advanced_confirm "Browser terminal proxy token already exists. Rotate it now? Existing agents must be redeployed if rotated." "n"; then
    terminal_token="$(random_hex 32)"
  else
    terminal_token="$current_terminal_token"
    info "Console is already enabled; preserved existing AGENT_TERMINAL_TOKEN"
  fi

  configure_database
  ansible_user=""
  if [ -n "$deploy_hosts" ]; then
    ansible_user="${ANSIBLE_USER:-$(prompt "SSH username for managed hosts" "$(id -un 2>/dev/null || printf ubuntu)")}"
  fi

  set_env_value "$resume_file" ANSIBLE_USER "$ansible_user"

  case "$server_url" in
    https://*)
      ui_cookie_secure="true"
      agent_terminal_scheme="wss"
      allow_insecure_no_agent_token="false"
      db_auto_create_tables="false"
      ;;
    *)
      ui_cookie_secure="false"
      agent_terminal_scheme="ws"
      allow_insecure_no_agent_token="true"
      db_auto_create_tables="true"
      warn "Using HTTP/LAN mode. For internet-facing installs, use HTTPS so production guardrails stay enabled."
      ;;
  esac

  set_env_value "$docker_env" "BOOTSTRAP_USERNAME" "$bootstrap_user"
  set_env_value "$docker_env" "BOOTSTRAP_PASSWORD" "$bootstrap_password"
  set_env_value "$docker_env" "AGENT_SHARED_TOKEN" "$agent_token"
  set_env_value "$docker_env" "AGENT_SHARED_TOKEN_ALLOW_RUNTIME" "false"
  set_env_value "$docker_env" "AGENT_SHARED_TOKEN_ALLOW_REBIND" "false"
  set_env_value "$docker_env" "AGENT_HMAC_REQUIRED" "true"
  set_env_value "$docker_env" "AGENT_HMAC_MAX_SKEW_SECONDS" "300"
  set_env_value "$docker_env" "MFA_ENCRYPTION_KEY" "$mfa_key"
  set_env_value "$docker_env" "UI_COOKIE_SECURE" "$ui_cookie_secure"
  set_env_value "$docker_env" "ALLOW_INSECURE_NO_AGENT_TOKEN" "$allow_insecure_no_agent_token"
  set_env_value "$docker_env" "DB_AUTO_CREATE_TABLES" "$db_auto_create_tables"
  set_env_value "$docker_env" "DB_REQUIRE_MIGRATIONS_UP_TO_DATE" "true"
  set_env_value "$docker_env" "POSTGRES_PASSWORD" "$postgres_password"
  set_env_value "$docker_env" "DATABASE_URL" "$database_url"
  set_env_value "$docker_env" "AGENT_TERMINAL_TOKEN" "$terminal_token"
  set_env_value "$docker_env" "AGENT_TERMINAL_SCHEME" "$agent_terminal_scheme"
  if [ -z "$(get_env_value "$docker_env" HIGH_RISK_APPROVAL_ENABLED)" ]; then
    set_env_value "$docker_env" "HIGH_RISK_APPROVAL_ENABLED" "true"
  fi
  if [ -z "$(get_env_value "$docker_env" HIGH_RISK_APPROVAL_ACTIONS)" ]; then
    set_env_value "$docker_env" "HIGH_RISK_APPROVAL_ACTIONS" "dist-upgrade,security-campaign"
  fi

  final_agent_token="$(get_env_value "$docker_env" "AGENT_SHARED_TOKEN")"
  final_terminal_token="$(get_env_value "$docker_env" "AGENT_TERMINAL_TOKEN")"
  set_env_value "$root_env" "INSTALL_NGINX" "$install_nginx"
  set_env_value "$root_env" "SERVER_URL" "$server_url"
  set_env_value "$root_env" "FLEET_HOSTNAME" "$application_host"
  set_env_value "$root_env" "FLEET_SERVER_IP" "$fleet_server_ip"
  set_env_value "$root_env" "FLEET_CA_CERT" "$fleet_ca_cert"
  set_env_value "$root_env" "FLEET_LEGACY_TERMINAL_CA" "$legacy_terminal_ca"
  set_env_value "$root_env" "FLEET_TERMINAL_CA_CERT" "$terminal_ca_cert"
  set_env_value "$root_env" "AGENT_TOKEN" "$final_agent_token"
  set_env_value "$root_env" "TERM_TOKEN" "$final_terminal_token"
  saved_ssh_user="${ANSIBLE_USER:-$ansible_user}"
  [ -z "$saved_ssh_user" ] || set_env_value "$root_env" "ANSIBLE_USER" "$saved_ssh_user"
  [ -z "${FLEET_SSH_IDENTITY:-}" ] || set_env_value "$root_env" "FLEET_SSH_IDENTITY" "$FLEET_SSH_IDENTITY"

  progress_step tls
  record_install_stage "certificates"
  prepare_https "$server_url" "$fleet_server_ip" "$fleet_ca_cert" "$install_nginx"
  if [ "$install_nginx" = true ]; then
    if uses_apt; then site=/etc/nginx/sites-enabled/fleet; else site=/etc/nginx/conf.d/fleet.conf; fi
    if [ -f "$site" ]; then set_env_value "$root_env" NGINX_SHA256 "$(sha256sum "$site" | awk '{print $1}')"; fi
  fi
  run_logged "Preparing separate Console certificate authority" prepare_terminal_ca
  enrollment_pki_dir="$(dirname "$fleet_ca_cert")/enrollment"
  # Match the dedicated portal GID in server/Dockerfile. Private CA source
  # files stay root-only outside the read-only container mount.
  sudo_cmd install -d -o 0 -g 10001 -m 0750 "$enrollment_pki_dir"
  sudo_cmd install -m 0644 "$fleet_ca_cert" "$enrollment_pki_dir/master-ca.crt"
  sudo_cmd install -m 0644 "$terminal_ca_cert" "$enrollment_pki_dir/terminal-ca.crt"
  sudo_cmd install -o 0 -g 10001 -m 0640 "${terminal_ca_cert%.crt}.key" "$enrollment_pki_dir/terminal-ca.key"
  prepare_agent_signing_key "$enrollment_pki_dir"
  sudo_cmd chgrp 10001 "$enrollment_pki_dir/update-signing.key"
  sudo_cmd chmod 0640 "$enrollment_pki_dir/update-signing.key"
  sudo_cmd chgrp 10001 "$enrollment_pki_dir/evidence-signing.key"
  sudo_cmd chmod 0640 "$enrollment_pki_dir/evidence-signing.key"
  [ ! -L "$APP_DIR/ansible_logs" ] || err "Ansible log directory must not be a symbolic link"
  sudo_cmd install -d -o 10001 -g 10001 -m 0750 "$APP_DIR/ansible_logs"
  set_env_value "$docker_env" FLEET_ENROLLMENT_PKI_DIR "$enrollment_pki_dir"
  set_env_value "$docker_env" FLEET_ENROLLMENT_MASTER_IP "$fleet_server_ip"
  set_env_value "$docker_env" FLEET_PUBLIC_URL "$server_url"
  # Trust the previous issuer for existing agent leaves, without mounting its key.
  set -- "$terminal_ca_cert"
  if [ -n "$legacy_terminal_ca" ]; then set -- "$@" "$legacy_terminal_ca"; fi
  trust_bundle="$(sudo_cmd cat "$@")"
  terminal_ca_b64="$(printf '%s\n' "$trust_bundle" | base64 | tr -d '\r\n')"
  set_env_value "$docker_env" "AGENT_TERMINAL_TLS_CA_B64" "$terminal_ca_b64"

  chmod 600 "$docker_env" "$root_env"

  [ -z "$deploy_hosts" ] || write_inventory "$deploy_hosts" "$ansible_user"

  if [ "$image_ready" != true ]; then progress_step build; fi
  start_server_stack "$image_ready"
  progress_step health
  server_ready="true"
  health_attempts=60
  # An external proxy may still need configuration; return the setup instructions promptly.
  if [ "$install_nginx" != true ] && [ "${require_proxy:-false}" != true ]; then health_attempts=1; fi
  if ! wait_for_health "$server_url" "$fleet_ca_cert" "$health_attempts"; then
    if [ "$install_nginx" = "true" ] || [ "${require_proxy:-false}" = true ]; then
      record_install_stage "server-health"
      err "Master did not pass the HTTPS health check at $server_url. Check the application and nginx logs."
    fi
    server_ready="false"
    warn "Agent deployment is deferred until $server_url is reachable with a trusted certificate."
  fi

  if [ "$server_ready" = true ]; then
    progress_step verify
    if [ -f "$APP_DIR/installer/vault.py" ] && [ -f "$APP_DIR/VERSION" ]; then
      verify_running_release
    fi
    rollback_armed=false
    configure_daily
    progress_step agents
  fi
  node_attach_deferred="false"
  if [ -n "$deploy_hosts" ]; then
    if [ "$server_ready" != "true" ]; then
      warn "Skipped agent deployment. Finish the reverse proxy setup, then run: cd $APP_DIR && ./add-host.sh"
    else
      attach_hosts_with_recovery
      [ "$node_attach_deferred" = "true" ] || set_env_value "$resume_file" ATTACH_HOSTS ""
    fi
  fi

  agent_update_failed="false"
  if [ "$server_ready" = "true" ] && [ "$update_agents" != "false" ]; then
    if { [ "$update_agents" = "https" ] && queue_https_agent_updates; } ||
       { [ "$update_agents" = "ssh" ] && update_existing_agents; }; then
      if [ "$update_agents" = "https" ]; then
        info "HTTPS scheduling finished. Follow the job and per-host results in Jobs."
      else
        info "Existing agent update stage completed"
      fi
      set_env_value "$resume_file" UPDATE_AGENTS false
    else
      agent_update_failed="true"
      warn "Some agents could not be updated. Master remains installed; rerun ./install.sh --resume after resolving the reported errors."
      if [ "$update_agents" = "ssh" ]; then
        warn "Agent update results (when available): $APP_DIR/agent-update-results.json"
      fi
    fi
  fi

  say ""
  if [ "$agent_update_failed" = "true" ]; then
    record_install_stage "agent-update-pending"
  elif [ "$server_ready" = "true" ] && [ "$node_attach_deferred" = "true" ]; then
    record_install_stage "node-attach-deferred"
  elif [ "$server_ready" = "true" ]; then
    record_install_stage "complete"
    progress_step complete
  else
    record_install_stage "waiting-for-proxy"
  fi
  progress_stop
  say "Linux Guardian installation summary"
  if [ "$server_ready" = "true" ]; then
    if [ "$agent_update_failed" = "true" ]; then
      say "Status: Master ready; agent updates pending"
    elif [ "$node_attach_deferred" = "true" ]; then
      say "Status: Master ready; node attachment pending"
    else
      say "Status: ready"
    fi
    say "Open: $server_url/"
  else
    say "Status: waiting for reverse proxy configuration"
    say "Expected URL: $server_url/"
    say "Proxy upstream: http://127.0.0.1:18000"
  fi
  if [ "$server_ready" = true ]; then
    say "Next: sign in, complete MFA setup, then open Connect a Linux host and create a join command."
  fi
  if [ -n "$final_terminal_token" ]; then
    say "Console: enabled on Master; managed hosts also need Console configured."
  else
    say "Console: disabled. Rerun ./install.sh to enable it later."
  fi
  say "Trust this CA on your browser machine: $fleet_ca_cert"
  say "Optional SSH/Ansible attachment: cd $APP_DIR && ./add-host.sh"
  say "Advanced setup remains available with: ./install.sh --advanced"
  say "Initial account: $bootstrap_user"
  if is_tty && [ -n "$bootstrap_password_display" ]; then
    printf 'Password: %s\n' "$bootstrap_password_display" > /dev/tty
  else
    say "Bootstrap credentials are only used for initial account creation. Protected configuration: $docker_env"
  fi
  say ""
  say "Installation log: ${FLEET_INSTALL_LOG:-not enabled}"
  say "Config files:"
  say "  $docker_env"
  say "  $root_env"
  say "  CA certificate: $(dirname "$fleet_ca_cert")/$(basename "$fleet_ca_cert")"
  say "  Server certificate: $(dirname "$fleet_ca_cert")/fleet-server.crt"
  say "  Server private key: $(dirname "$fleet_ca_cert")/fleet-server.key"
  [ -n "$deploy_hosts" ] && say "  $APP_DIR/hosts"
  if [ -n "$progress_summary" ]; then
    say ""
    say "$progress_summary"
  fi
  [ "$agent_update_failed" != "true" ] || return 1
  return 0
}
