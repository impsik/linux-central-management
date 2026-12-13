preflight_fail() {
  warn "$*"
  preflight_errors=$((preflight_errors + 1))
}

port_in_use() {
  ss -H -ltn | awk -v port=":$1" '$4 ~ (port "$") {found=1} END {exit !found}'
}

port_owned_by_nginx() {
  sudo_cmd ss -H -ltnp | awk -v port=":$1" '
    $4 ~ (port "$") {found=1; if ($0 !~ /"nginx"/) other=1}
    END {exit !(found && !other)}'
}

systemd_running() {
  case "$(systemctl show --property=SystemState --value 2>/dev/null)" in
    running|degraded|starting) return 0 ;;
    *) return 1 ;;
  esac
}

preflight() {
  info "Preflight: checking this admin node before making changes"
  preflight_errors=0
  [ "$(uname -s)" = "Linux" ] || preflight_fail "Linux is required. Run the installer on a Linux admin node."
  if [ -r /etc/os-release ]; then
    info "Operating system: $(. /etc/os-release; printf '%s' "${PRETTY_NAME:-Linux}")"
  fi
  if [ "$(id -u)" -ne 0 ]; then
    if ! have sudo; then
      preflight_fail "sudo is missing. Install sudo or run the installer as root."
    elif ! { sudo -n true 2>/dev/null || sudo -v; }; then
      preflight_fail "Cannot obtain sudo privileges. Ask your administrator for sudo access, then rerun."
    fi
  fi
  if ! have systemctl || ! systemd_running; then
    preflight_fail "A running systemd host is required. Use a Linux server or VM, not a container without systemd."
  fi
  for tool in curl timeout getent ss; do
    have "$tool" || preflight_fail "Missing $tool. Install curl, coreutils, libc utilities and iproute2 (iproute on RPM systems), then rerun."
  done
  ram_kb="$(awk '/MemTotal/ {print $2}' /proc/meminfo)"
  free_kb="$(df -Pk /var/lib | awk 'END {print $4}')"
  [ "$ram_kb" -ge 1500000 ] || preflight_fail "At least 1.5 GB RAM is needed for the build."
  [ "$free_kb" -ge 5000000 ] || preflight_fail "Free at least 5 GB under /var/lib for Docker and backups."
  if ! uses_apt && rpm_target >/dev/null; then
    rpm_checks
  elif ! uses_apt; then
    set -- git python3 openssl docker
    [ -z "$deploy_hosts" ] || set -- "$@" ansible go
    [ "$update_agents" != "ssh" ] || set -- "$@" ansible-inventory
    for tool in "$@"; do
      have "$tool" || preflight_fail "Missing $tool. Follow README > Red Hat / Rocky Linux / AlmaLinux preparation, then rerun."
    done
    if have docker; then
      if ! sudo_cmd docker compose version >/dev/null 2>&1 && ! have docker-compose; then
        preflight_fail "Docker Compose is missing. Install the Docker Compose plugin, then rerun."
      fi
      sudo_cmd docker info >/dev/null 2>&1 || preflight_fail "Docker is not available. Start it with sudo systemctl enable --now docker, then rerun."
    fi
    if [ "$install_nginx" = "true" ] && ! have nginx; then
      preflight_fail "nginx is missing. Install nginx first or choose the existing reverse proxy option (INSTALL_NGINX=no)."
    fi
    if [ "$install_nginx" = "true" ] && have nginx; then
      default_servers="$(sudo_cmd nginx -T 2>/dev/null | awk '/^# configuration file / {source=$0} /listen.*default_server/ {if (source !~ /\/fleet[.:]/) print source}')"
      if [ -n "$default_servers" ]; then
        preflight_fail "nginx already has a non-Fleet default server. Use INSTALL_NGINX=no and configure the existing proxy, or remove its conflicting default listener before rerunning."
      fi
    fi
    have update-ca-trust || preflight_fail "update-ca-trust is missing. Install ca-certificates before continuing."
  else
    info "APT prerequisites will be installed after preflight passes"
  fi
  case "$fleet_server_ip" in
    127.*|0.0.0.0) preflight_fail "No reachable admin-node IPv4 address detected. Rerun with FLEET_SERVER_IP set to the address agents will use." ;;
  esac
  case "$fleet_ca_cert" in
    /*.crt) ;;
    *) preflight_fail "FLEET_CA_CERT must be an absolute path ending in .crt." ;;
  esac
  if [ -f "$fleet_ca_cert" ] && ! sudo_cmd test -f "${fleet_ca_cert%.crt}.key"; then
    preflight_fail "The existing CA has no matching private key (${fleet_ca_cert%.crt}.key). Restore the key before rerunning."
  fi
  if [ "$local_checkout" = "true" ]; then
    if ! have git || ! [ -e "$APP_DIR/.git" ] || ! is_application_checkout "$APP_DIR" ||
       ! git -C "$APP_DIR" rev-parse --verify HEAD >/dev/null 2>&1; then
      preflight_fail "--local-checkout requires a complete Git checkout at $APP_DIR. Run that checkout's install.sh or set INSTALL_DIR."
    else
      info "Using the existing checkout at $APP_DIR without Git network access"
    fi
  elif [ -e "$APP_DIR/.git" ] && have git; then
    if ! git -C "$APP_DIR" diff --quiet || ! git -C "$APP_DIR" diff --cached --quiet; then
      preflight_fail "Tracked changes exist in $APP_DIR. Commit or stash them before installation; preflight has not changed them."
    fi
  fi
  if have ss; then
    if [ "$install_nginx" = "true" ]; then
      for port in 80 443; do
        if port_in_use "$port" && { ! systemctl is-active --quiet nginx || ! port_owned_by_nginx "$port"; }; then
          preflight_fail "Port $port is already occupied. Stop the conflicting service or use INSTALL_NGINX=no for your existing proxy."
        fi
      done
    fi
    # An existing installation owns its upstream port; fresh installs must not take it over.
    if [ "$docker_env_existing" != "true" ] && port_in_use 18000; then
      preflight_fail "Port 18000 is already occupied. Free the application upstream port before installing."
    fi
  fi
  if [ "$preflight_errors" -eq 0 ]; then progress_step network; fi
  if have getent && have timeout; then
    resolved_ips="$(timeout 10 getent ahostsv4 "$application_host" | awk '{print $1}' | sort -u)" || resolved_ips=""
    if [ -z "$resolved_ips" ]; then
      warn "DNS: $application_host does not resolve yet. Setup will add a local hosts-file fallback; configure DNS or a hosts entry on your browser machine too."
    elif ! printf '%s\n' "$resolved_ips" | grep -Fxq "$fleet_server_ip"; then
      preflight_fail "DNS: $application_host resolves to $resolved_ips, not $fleet_server_ip. Correct DNS or FLEET_SERVER_IP, then rerun."
    else
      info "DNS: $application_host resolves to $fleet_server_ip"
    fi
  fi
  if [ "$local_checkout" = "true" ]; then
    :
  elif have timeout && have git; then
    if [ -e "$APP_DIR/.git" ]; then
      git_check_dir="$APP_DIR"
      git_check_remote="origin"
    else
      git_check_dir="."
      git_check_remote="$REPO_URL"
    fi
    check_ref="$INSTALL_REF"
    if valid_tag "$INSTALL_REF"; then check_ref="refs/tags/$INSTALL_REF"; fi
    if ! GIT_TERMINAL_PROMPT=0 timeout 20 git -C "$git_check_dir" ls-remote --exit-code "$git_check_remote" "$check_ref" >/dev/null 2>&1; then
      preflight_fail "Cannot reach repository/ref $INSTALL_REF. Check REPO_URL, network access and Git credentials, then rerun."
    else
      info "Git repository and installation ref are reachable"
    fi
  elif have curl; then
    case "$REPO_URL" in
      https://*)
        curl -fsSL --connect-timeout 5 --max-time 20 "$REPO_URL/info/refs?service=git-upload-pack" >/dev/null 2>&1 \
          || preflight_fail "Cannot reach the Git repository. Check network access and REPO_URL, then rerun." ;;
      *) preflight_fail "Install git to verify this repository before continuing." ;;
    esac
  fi
  if [ "$preflight_errors" -eq 0 ]; then progress_step registry; fi
  if have curl; then
    registry_status="$(curl -sS -o /dev/null -w '%{http_code}' --connect-timeout 5 --max-time 15 https://registry-1.docker.io/v2/ 2>/dev/null)" || registry_status=""
    case "$registry_status" in
      200|401) info "Docker Hub registry is reachable" ;;
      *) preflight_fail "Cannot reach Docker Hub over HTTPS. Check DNS, proxy and firewall settings before rerunning." ;;
    esac
  fi
  [ "$preflight_errors" -eq 0 ] || err "Preflight found $preflight_errors problem(s). Resolve the messages above and rerun the same command. No installation changes were made."
  info "Preflight passed. Package-repository access will be checked when installing dependencies."
}
