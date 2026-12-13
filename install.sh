#!/bin/sh
set -eu

REPO_URL="${REPO_URL:-https://github.com/impsik/linux-central-management.git}"
INSTALL_DIR="${INSTALL_DIR:-$HOME/linux-central-management}"
INSTALL_REF_WAS_SET="${INSTALL_REF:+true}"
INSTALL_REF="${INSTALL_REF:-main}"

say() { printf '%s\n' "$*"; }
if [ -z "${NO_COLOR:-}" ] && [ "${TERM:-}" != "dumb" ]; then
  [ -t 1 ] && INFO_COLOR='\033[32m' || INFO_COLOR=''
  [ -t 2 ] && WARN_COLOR='\033[33m' ERROR_COLOR='\033[31m' || {
    WARN_COLOR=''
    ERROR_COLOR=''
  }
else
  INFO_COLOR=''
  WARN_COLOR=''
  ERROR_COLOR=''
fi
[ -n "$INFO_COLOR" ] && INFO_RESET='\033[0m' || INFO_RESET=''
[ -n "$WARN_COLOR" ] && WARN_RESET='\033[0m' || WARN_RESET=''
[ -n "$ERROR_COLOR" ] && ERROR_RESET='\033[0m' || ERROR_RESET=''
info() { printf '%b[INFO]%b %s\n' "$INFO_COLOR" "$INFO_RESET" "$*"; }
warn() { printf '%b[WARNING]%b %s\n' "$WARN_COLOR" "$WARN_RESET" "$*" >&2; }
err() { printf '%b[ERROR]%b %s\n' "$ERROR_COLOR" "$ERROR_RESET" "$*" >&2; exit 1; }
have() { command -v "$1" >/dev/null 2>&1; }

uses_apt() (
  have apt-get || return 1
  if [ -r /etc/os-release ]; then
    . /etc/os-release
  fi
  for family in ${ID:-} ${ID_LIKE:-}; do
    case "$family" in
      debian|ubuntu|linuxmint|pop|raspbian|kali|devuan) return 0 ;;
      rhel|redhat|fedora|centos|rocky|almalinux|ol|oracle|amzn|scientific|suse|opensuse) return 1 ;;
    esac
  done
  ! have rpm
)
is_tty() { ( : < /dev/tty ) 2>/dev/null; }

prompt() {
  question="$1"
  default="$2"
  if is_tty; then
    if [ -n "$default" ]; then
      printf '%s [%s]: ' "$question" "$default" > /dev/tty
    else
      printf '%s: ' "$question" > /dev/tty
    fi
    IFS= read -r answer < /dev/tty || answer=""
    if [ -n "$answer" ]; then printf '%s' "$answer"; else printf '%s' "$default"; fi
  else
    printf '%s' "$default"
  fi
}

prompt_secret_or_generate() {
  question="$1"
  generated="$2"
  if is_tty; then
    printf '%s [leave blank to generate]: ' "$question" > /dev/tty
    old_stty="$(stty -g < /dev/tty 2>/dev/null || true)"
    stty -echo < /dev/tty 2>/dev/null || true
    IFS= read -r answer < /dev/tty || answer=""
    [ -n "$old_stty" ] && stty "$old_stty" < /dev/tty 2>/dev/null || true
    printf '\n' > /dev/tty
    if [ -n "$answer" ]; then printf '%s' "$answer"; else printf '%s' "$generated"; fi
  else
    printf '%s' "$generated"
  fi
}

confirm() {
  question="$1"
  default="${2:-n}"
  answer="$(prompt "$question" "$default")"
  case "$(printf '%s' "$answer" | tr '[:upper:]' '[:lower:]')" in
    y|yes|true|1) return 0 ;;
    *) return 1 ;;
  esac
}

sudo_cmd() {
  if [ "$(id -u)" -eq 0 ]; then
    "$@"
  elif have sudo; then
    sudo "$@"
  else
    err "This step needs root privileges. Install sudo or run as root."
  fi
}

random_hex() {
  bytes="${1:-32}"
  if have openssl; then
    openssl rand -hex "$bytes"
  else
    python3 -c 'import secrets,sys; print(secrets.token_hex(int(sys.argv[1])))' "$bytes"
  fi
}

random_password() {
  python3 -c 'import secrets,string; a=string.ascii_letters+string.digits+"-_.!"; print("".join(secrets.choice(a) for _ in range(28)))'
}

fernet_key() {
  python3 -c 'import base64, os; print(base64.urlsafe_b64encode(os.urandom(32)).decode())'
}

primary_ip() {
  if have hostname; then
    ip="$(hostname -I 2>/dev/null | awk '{for (i=1;i<=NF;i++) if ($i ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/) {print $i; exit}}')"
    [ -n "$ip" ] && { printf '%s' "$ip"; return; }
  fi
  printf '127.0.0.1'
}

url_host() {
  value="$1"
  value="${value#http://}"
  value="${value#https://}"
  value="${value%%/*}"
  value="${value%%:*}"
  printf '%s' "$value"
}

validate_hostname() {
  value="$1"
  printf '%s' "$value" | grep -Eq '^([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)(\.([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?))*$' \
    || err "Invalid application hostname: $value"
}

validate_ipv4() {
  value="$1"
  printf '%s\n' "$value" | awk -F. '
    NF != 4 {exit 1}
    {for (i=1; i<=4; i++) if ($i !~ /^[0-9]+$/ || $i < 0 || $i > 255) exit 1}
  ' || err "Invalid Fleet server IPv4 address: $value"
}

advanced_confirm() {
  [ "$advanced" = "true" ] && confirm "$@"
}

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
  if ! uses_apt; then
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
    if valid_release "$INSTALL_REF"; then check_ref="refs/tags/$INSTALL_REF"; fi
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

install_packages() {
  if ! uses_apt; then
    info "Using the OS packages checked during preflight"
    return
  fi

  info "Installing OS packages"
  run_logged "Updating package indexes" sudo_cmd apt-get update

  compose_pkg=""
  if apt-cache show docker-compose-v2 >/dev/null 2>&1; then
    compose_pkg="docker-compose-v2"
  elif apt-cache show docker-compose-plugin >/dev/null 2>&1; then
    compose_pkg="docker-compose-plugin"
  elif apt-cache show docker-compose >/dev/null 2>&1; then
    compose_pkg="docker-compose"
  fi

  set -- git curl openssh-client ca-certificates openssl python3
  if ! have docker; then set -- "$@" docker.io; fi
  if ! sudo_cmd docker compose version >/dev/null 2>&1 && ! have docker-compose; then
    [ -n "$compose_pkg" ] || err "No Compose package found. Install the Docker Compose plugin and retry."
    set -- "$@" "$compose_pkg"
  fi
  if [ -n "$deploy_hosts" ] || [ "$update_agents" = "ssh" ]; then
    ansible_pkg="ansible-core"
    if ! apt-cache show ansible-core >/dev/null 2>&1 && apt-cache show ansible >/dev/null 2>&1; then
      ansible_pkg="ansible"
    fi
    set -- "$@" "$ansible_pkg"
  fi
  [ -z "$deploy_hosts" ] || set -- "$@" golang-go
  run_logged "Installing required packages" sudo_cmd apt-get install -y "$@"

  if have systemctl; then
    sudo_cmd systemctl enable --now docker >/dev/null 2>&1 || err "Cannot start Docker. Check systemctl status docker."
  fi
}

ensure_repo() {
  if [ "$local_checkout" = "true" ]; then
    return 0
  elif [ -e "$APP_DIR/.git" ]; then
    update_existing_checkout
    return
  fi

  info "Cloning $REPO_URL to $INSTALL_DIR"
  mkdir -p "$(dirname "$INSTALL_DIR")"
  run_logged "Downloading application code" git clone --branch "$INSTALL_REF" "$REPO_URL" "$INSTALL_DIR"
  APP_DIR="$INSTALL_DIR"
  if valid_release "$INSTALL_REF"; then
    # clone --branch can also match a branch with the same name.
    run_logged "Selecting release tag" git -C "$APP_DIR" checkout --detach "refs/tags/$INSTALL_REF"
  fi
}

is_application_checkout() {
  [ -f "$1/server/app/main.py" ] && [ -f "$1/deploy/docker/docker-compose.yml" ]
}

update_existing_checkout() {
  info "Checking for updates in: $APP_DIR"
  if ! git -C "$APP_DIR" diff --quiet || ! git -C "$APP_DIR" diff --cached --quiet; then
    err "Tracked local changes found in $APP_DIR. Commit or stash them before updating."
  fi

  previous_head="$(git -C "$APP_DIR" rev-parse HEAD)"
  run_logged "Checking repository updates" git -C "$APP_DIR" fetch origin --prune
  if valid_release "$INSTALL_REF"; then
    run_logged "Fetching release" git -C "$APP_DIR" fetch origin "refs/tags/$INSTALL_REF:refs/tags/$INSTALL_REF"
    run_logged "Selecting release" git -C "$APP_DIR" checkout --detach "refs/tags/$INSTALL_REF"
  else
    run_logged "Selecting installation branch" git -C "$APP_DIR" checkout "$INSTALL_REF"
    run_logged "Updating application code" git -C "$APP_DIR" pull --ff-only origin "$INSTALL_REF"
  fi
  current_head="$(git -C "$APP_DIR" rev-parse HEAD)"

  if [ "$previous_head" = "$current_head" ]; then
    info "Application checkout is already up to date"
    return
  fi

  info "Updated application checkout: $previous_head -> $current_head"
  if [ "${FLEET_INSTALL_REEXEC:-0}" != "1" ]; then
    info "Restarting with the updated installer"
    FLEET_INSTALL_REEXEC=1 exec "$APP_DIR/install.sh" "$@"
  fi
}

get_env_value() {
  file="$1"
  key="$2"
  awk -F= -v key="$key" '$0 !~ /^[[:space:]]*#/ && $1 == key {print substr($0, index($0, "=") + 1); exit}' "$file" 2>/dev/null || true
}

is_placeholder_value() {
  value="$1"
  case "$value" in
    ""|change-me*|changeme|fleet|password|admin|token) return 0 ;;
    *) return 1 ;;
  esac
}

set_env_value() (
  # Keep both the temporary file and the replacement private, including on resume.
  # Pass values on stdin, not via argv or awk -v (which interprets escapes).
  umask 077
  file="$1"
  key="$2"
  [ ! -L "$file" ] || err "Refusing to overwrite a configuration symlink: $file"
  tmp="$(mktemp "$file.XXXXXXXX")"
  trap 'rm -f "$tmp"' EXIT
  [ -f "$file" ] || touch "$file"
  printf '%s\n' "$3" | awk -v key="$key" '
    BEGIN { if ((getline val < "/dev/stdin") != 1) exit 1 }
    $0 ~ "^[[:space:]]*" key "=" { if (!done++) print key "=" val; next }
    {print}
    END {if (!done) print key "=" val}
  ' "$file" > "$tmp"
  mv -f "$tmp" "$file"
)

write_inventory() {
  hosts_input="$1"
  inventory_user="$2"
  hosts_file="$APP_DIR/hosts"
  inventory_file="$APP_DIR/ansible/inventory.yml"
  mkdir -p "$APP_DIR/ansible"
  touch "$hosts_file"
  if [ ! -f "$inventory_file" ]; then
    printf 'all:\n  hosts:\n' > "$inventory_file"
  fi
  for inventory_host in $(printf '%s' "$hosts_input" | tr ',;' '  '); do
    case "$inventory_host" in [!A-Za-z0-9]*|*[!A-Za-z0-9._-]*) err "Invalid managed host: $inventory_host" ;; esac
    case "$inventory_user" in -*|*[!A-Za-z0-9_.-]*) err "Invalid SSH username" ;; esac
    if ! awk -v host="$inventory_host" '$1 == host {found=1} END {exit !found}' "$hosts_file"; then
      if [ -n "$inventory_user" ]; then
        printf '%s ansible_user=%s\n' "$inventory_host" "$inventory_user" >> "$hosts_file"
      else
        printf '%s\n' "$inventory_host" >> "$hosts_file"
      fi
    fi
    if ! awk -v host="$inventory_host:" '$1 == host {found=1} END {exit !found}' "$inventory_file"; then
      if [ -n "$inventory_user" ]; then
        printf '    %s:\n      ansible_user: %s\n' "$inventory_host" "$inventory_user" >> "$inventory_file"
      else
        printf '    %s: {}\n' "$inventory_host" >> "$inventory_file"
      fi
    fi
  done
}

docker_compose() {
  if [ "$(id -u)" -eq 0 ] && docker compose version >/dev/null 2>&1; then
    docker compose "$@"
  elif [ "$(id -u)" -eq 0 ] && have docker-compose; then
    docker-compose "$@"
  elif docker ps >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then
    docker compose "$@"
  elif docker ps >/dev/null 2>&1 && have docker-compose; then
    docker-compose "$@"
  elif have sudo && sudo docker compose version >/dev/null 2>&1; then
    sudo docker compose "$@"
  elif have sudo && sudo docker-compose version >/dev/null 2>&1; then
    sudo docker-compose "$@"
  else
    err "Cannot access Docker. Add your user to the docker group or run with sudo."
  fi
}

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
    if docker_compose exec -T db pg_isready -U fleet -d fleet >/dev/null 2>&1; then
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

prepare_https() (
  server_url="$1"
  server_ip="$2"
  ca_cert="$3"
  install_nginx="$4"

  case "$server_url" in
    https://*) ;;
    *) return 0 ;;
  esac

  server_host="${server_url#https://}"
  server_host="${server_host%%/*}"
  server_host="${server_host%%:*}"
  ca_key="${ca_cert%.crt}.key"
  pki_dir="$(dirname "$ca_cert")"
  work_dir="$(mktemp -d)"
  trap 'rm -rf "$work_dir"' EXIT
  trap 'exit 130' INT
  trap 'exit 143' HUP TERM

  sudo_cmd mkdir -p -m 755 "$pki_dir"
  if ! sudo_cmd test -f "$ca_cert"; then
    if sudo_cmd test -e "$ca_key"; then err "Restore the missing CA certificate before continuing"; fi
    info "Creating the fleet internal CA"
    run_logged "Creating internal CA" sudo_cmd openssl req -x509 -newkey rsa:4096 -nodes -sha256 -days 3650 \
      -keyout "$ca_key" -out "$ca_cert" -subj '/CN=Fleet Internal CA' \
      -addext 'basicConstraints=critical,CA:TRUE' \
      -addext 'keyUsage=critical,keyCertSign,cRLSign'
    sudo_cmd chmod 600 "$ca_key"
    sudo_cmd chmod 644 "$ca_cert"
  fi
  sudo_cmd test -f "$ca_key" || err "CA private key is required to issue the server certificate: $ca_key"

  if have update-ca-certificates; then
    sudo_cmd install -m 0644 "$ca_cert" /usr/local/share/ca-certificates/fleet-internal-ca.crt
    sudo_cmd update-ca-certificates
  else
    sudo_cmd install -m 0644 "$ca_cert" /etc/pki/ca-trust/source/anchors/fleet-internal-ca.crt
    sudo_cmd update-ca-trust extract
  fi
  if [ "$server_host" != "$server_ip" ]; then
    info "Persisting local fallback resolution for $server_host"
    sudo_cmd python3 -c "$(cat "$APP_DIR/server/app/templates/master-hosts.py")
import sys
ensure_master_hosts(sys.argv[1], sys.argv[2])" "$server_host" "$server_ip"
  fi

  cat > "$work_dir/server-ext.cnf" <<EOF
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:$server_host,IP:$server_ip
EOF
  info "Issuing an HTTPS certificate for $server_host"
  run_logged "Creating server certificate request" sudo_cmd openssl req -new -newkey rsa:3072 -nodes \
    -keyout "$pki_dir/fleet-server.key" -out "$work_dir/fleet-server.csr" \
    -subj "/CN=$server_host"
  run_logged "Signing server certificate" sudo_cmd openssl x509 -req -sha256 -days 397 \
    -in "$work_dir/fleet-server.csr" -CA "$ca_cert" -CAkey "$ca_key" -CAcreateserial \
    -out "$pki_dir/fleet-server.crt" -extfile "$work_dir/server-ext.cnf"
  sudo_cmd chmod 600 "$pki_dir/fleet-server.key"
  sudo_cmd chmod 644 "$pki_dir/fleet-server.crt"

  say "HTTPS certificate files:"
  say "  CA certificate:     $ca_cert"
  say "  Server certificate: $pki_dir/fleet-server.crt"
  say "  Server private key: $pki_dir/fleet-server.key"

  if [ "$install_nginx" != "true" ]; then
    warn "Automatic nginx setup was declined. Configure Apache, nginx, Caddy, or another reverse proxy to terminate HTTPS for $server_url and proxy to http://127.0.0.1:18000."
    warn "After the HTTPS endpoint works, run: cd $APP_DIR && ./add-host.sh"
    return 0
  fi

  info "Installing and configuring nginx"
  if have ss && ss -ltn 2>/dev/null | awk '$4 ~ /:443$/ {found=1} END {exit !found}'; then
    if ! have systemctl || ! systemctl is-active --quiet nginx 2>/dev/null; then
      err "TCP port 443 is already in use by another service. Choose the externally managed reverse proxy option."
    fi
  fi
  if uses_apt; then
    run_logged "Installing nginx" sudo_cmd apt-get install -y nginx
  elif ! have nginx; then
    err "Install nginx with your distribution's package manager, then rerun the installer"
  fi
  if uses_apt; then
    sudo_cmd mkdir -p /etc/nginx/sites-available /etc/nginx/sites-enabled
  else
    sudo_cmd mkdir -p /etc/nginx/conf.d
  fi

  cat > "$work_dir/nginx-fleet" <<EOF
map \$http_upgrade \$connection_upgrade {
    default upgrade;
    '' close;
}

server {
    listen 80 default_server;
    listen [::]:80 default_server;
    server_name $server_host $server_ip _;
    return 301 https://\$host\$request_uri;
}

server {
    listen 443 ssl default_server;
    listen [::]:443 ssl default_server;
    server_name $server_host $server_ip _;

    ssl_certificate $pki_dir/fleet-server.crt;
    ssl_certificate_key $pki_dir/fleet-server.key;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_session_timeout 1d;
    ssl_session_cache shared:FleetTLS:10m;
    ssl_session_tickets off;

    client_max_body_size 20m;
    location / {
        proxy_pass http://127.0.0.1:18000;
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header Upgrade \$http_upgrade;
        proxy_set_header Connection \$connection_upgrade;
        proxy_read_timeout 3600s;
        proxy_send_timeout 3600s;
    }
}
EOF
  if uses_apt; then
    sudo_cmd install -m 0644 "$work_dir/nginx-fleet" /etc/nginx/sites-available/fleet
    [ ! -L /etc/nginx/sites-enabled/default ] || sudo_cmd unlink /etc/nginx/sites-enabled/default
    if [ -e /etc/nginx/sites-enabled/fleet ] || [ -L /etc/nginx/sites-enabled/fleet ]; then
      active_target="$(readlink /etc/nginx/sites-enabled/fleet 2>/dev/null || true)"
      if [ "$active_target" != "/etc/nginx/sites-available/fleet" ]; then
        backup_path="/etc/nginx/sites-available/fleet.previous.$(date +%Y%m%d%H%M%S)"
        info "Backing up existing active nginx site to $backup_path"
        sudo_cmd cp -a /etc/nginx/sites-enabled/fleet "$backup_path"
        sudo_cmd unlink /etc/nginx/sites-enabled/fleet
        sudo_cmd ln -s /etc/nginx/sites-available/fleet /etc/nginx/sites-enabled/fleet
      fi
    else
      sudo_cmd ln -s /etc/nginx/sites-available/fleet /etc/nginx/sites-enabled/fleet
    fi
  else
    sudo_cmd install -m 0644 "$work_dir/nginx-fleet" /etc/nginx/conf.d/fleet.conf
  fi
  sudo_cmd nginx -t
  sudo_cmd systemctl enable --now nginx
  sudo_cmd systemctl reload nginx
)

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
    warn "After correcting the problem, continue with: $APP_DIR/install.sh --resume"
  fi
}

attach_hosts_with_recovery() {
  node_attach_deferred="false"
  while :; do
    record_install_stage "node-attach"
    info "Deploying agents with add-host.sh"
    # Run a separate script: testing its exit status must not disable errexit
    # inside the deployment workflow.
    if (cd "$APP_DIR" && ATTACH_HOSTS="$deploy_hosts" ANSIBLE_USER="$ansible_user" FLEET_SERVER_IP="$fleet_server_ip" FLEET_CA_CERT="$fleet_ca_cert" ./add-host.sh); then
      info "Node attachment completed"
      return 0
    else
      attach_status=$?
    fi
    case "$attach_status" in 130|143) return "$attach_status" ;; esac
    warn "Node attachment failed (exit $attach_status). The Master remains installed."
    is_tty || return "$attach_status"
    while :; do
      say "  1) Retry after correcting the problem"
      say "  2) Change node address or SSH username"
      say "  3) Add nodes later"
      recovery_choice="$(prompt 'Next action' '3')"
      case "$recovery_choice" in
        1) break ;;
        2)
          deploy_hosts="$(prompt 'Managed host(s), space/comma separated' "$deploy_hosts")"
          ansible_user="$(prompt 'SSH username' "$ansible_user")"
          set_env_value "$resume_file" ATTACH_HOSTS "$deploy_hosts"
          set_env_value "$resume_file" ANSIBLE_USER "$ansible_user"
          break ;;
        3)
          node_attach_deferred="true"
          record_install_stage "node-attach-deferred"
          warn "Node attachment deferred. Continue later with: $APP_DIR/install.sh --resume"
          return 0 ;;
        *) warn "Choose 1, 2 or 3." ;;
      esac
    done
  done
}

update_existing_agents() (
  record_install_stage "agent-update"
  update_work="$(mktemp -d)" || return 1
  trap 'rm -rf "$update_work"' EXIT
  trap 'exit 130' INT
  trap 'exit 143' HUP TERM
  cd "$APP_DIR/deploy/docker" || return 1
  # Read registered hosts, including offline nodes, so failures stay visible.
  # Inventory files alone do not include hosts joined through enrollment.
  docker_compose exec -T server python -c '
import json
from sqlalchemy import select
from app.db import SessionLocal
from app.models import Host
with SessionLocal() as db:
    print(json.dumps([dict(row._mapping) for row in db.execute(
        select(Host.agent_id, Host.hostname, Host.fqdn, Host.ip_address).order_by(Host.agent_id))]))
' > "$update_work/hosts.json" || return 1
  update_count="$(python3 -c 'import json,sys; print(len(json.load(open(sys.argv[1]))))' "$update_work/hosts.json")" || return 1
  if [ "$update_count" = 0 ]; then
    info "No registered agents to update"
    return 0
  fi
  for update_arch in amd64 arm64; do
    docker_compose exec -T server cat "/app/enrollment-agents/fleet-agent-$update_arch" > "$update_work/fleet-agent-$update_arch" || return 1
  done
  # Reuse saved per-host SSH usernames, ports, keys and inventory aliases.
  set --
  [ ! -s "$APP_DIR/hosts" ] || set -- "$@" -i "$APP_DIR/hosts"
  [ ! -s "$APP_DIR/ansible/inventory.yml" ] || set -- "$@" -i "$APP_DIR/ansible/inventory.yml"
  if [ "$#" -gt 0 ]; then
    ansible-inventory "$@" --list > "$update_work/inventory.json" || return 1
    set -- --inventory "$update_work/inventory.json"
  fi
  update_identity="${FLEET_SSH_IDENTITY:-$(get_env_value "$root_env" FLEET_SSH_IDENTITY)}"
  if [ -n "$update_identity" ]; then set -- "$@" --identity "$update_identity"; fi
  update_user="${ANSIBLE_USER:-$(get_env_value "$root_env" ANSIBLE_USER)}"
  update_user="${update_user:-${SUDO_USER:-$(id -un)}}"
  update_report="$APP_DIR/agent-update-results.json"
  # The report contains host diagnostics, never credentials or configuration.
  umask 077
  python3 "$APP_DIR/scripts/update-agents.py" --hosts "$update_work/hosts.json" \
    --artifacts "$update_work" --ssh-user "$update_user" \
    --workers "${AGENT_UPDATE_WORKERS:-4}" --report "$update_report" "$@"
)

queue_https_agent_updates() (
  record_install_stage "agent-update"
  cd "$APP_DIR/deploy/docker" || return 1
  docker_compose exec -T server python -c '
import json
from app.db import SessionLocal
from app.services.agent_releases import queue_agent_update
with SessionLocal() as db:
    print(json.dumps(queue_agent_update(db), indent=2))
'
)

select_terminal_ca() {
  terminal_ca_cert="$(get_env_value "$root_env" FLEET_TERMINAL_CA_CERT)"
  legacy_terminal_ca="$(get_env_value "$root_env" FLEET_LEGACY_TERMINAL_CA)"
  default_terminal_ca="$(dirname "$fleet_ca_cert")/terminal-ca.crt"
  if [ "$default_terminal_ca" = "$fleet_ca_cert" ]; then
    default_terminal_ca="$(dirname "$fleet_ca_cert")/console-ca.crt"
  fi
  if [ "$terminal_ca_cert" = "$fleet_ca_cert" ] || [ -z "$terminal_ca_cert" ]; then
    if [ "$docker_env_existing" = true ] && [ -n "$(get_env_value "$docker_env" AGENT_TERMINAL_TOKEN)" ] &&
       { [ "$terminal_ca_cert" = "$fleet_ca_cert" ] || [ ! -f "$default_terminal_ca" ]; }; then
      legacy_terminal_ca="$fleet_ca_cert"
    fi
    terminal_ca_cert="$default_terminal_ca"
  fi
  case "$terminal_ca_cert" in /*.crt) ;; *) err "Invalid Console CA certificate path" ;; esac
  case "$legacy_terminal_ca" in ""|"$fleet_ca_cert") ;; *) err "Check the legacy Console trust path before changing the portal CA" ;; esac
}

prepare_terminal_ca() (
  # Only the dedicated Console issuer goes into the enrollment mount.
  sudo_cmd sh -eu -c '
    umask 077
    cert=$1
    key=${cert%.crt}.key
    if [ ! -e "$cert" ] && [ ! -e "$key" ] && [ "$cert" = "$3" ]; then
      work=$(mktemp -d "$(dirname "$cert")/.console-ca.XXXXXXXX")
      trap '\''rm -rf "$work"'\'' EXIT
      openssl req -x509 -newkey rsa:3072 -nodes -sha256 -days 3650 \
        -subj "/CN=Linux Guardian Console CA" \
        -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
        -addext "keyUsage=critical,keyCertSign,cRLSign" \
        -keyout "$work/key" -out "$work/cert"
      chmod 644 "$work/cert"
      ln "$work/key" "$key"
      ln "$work/cert" "$cert"
    fi
    test -f "$key" && test -f "$cert" || { echo "Restore the missing Console CA certificate/key pair" >&2; exit 1; }
    master=$(openssl pkey -in "${2%.crt}.key" -pubout)
    signing=$(openssl pkey -in "$key" -pubout)
    public=$(openssl x509 -in "$cert" -pubkey -noout)
    [ "$public" = "$signing" ] && [ "$master" != "$signing" ] || {
      echo "Console CA must have its own matching private key" >&2
      exit 1
    }
    openssl x509 -in "$cert" -checkend 0 -noout
  ' sh "$terminal_ca_cert" "$fleet_ca_cert" "$default_terminal_ca"
)

prepare_agent_signing_key() {
  sudo_cmd sh -eu -c '
    umask 077
    cd "$1"
    if [ ! -f update-signing.key ]; then
      k=$(mktemp .update-signing.XXXXXX)
      trap '\''rm -f "$k"'\'' EXIT
      openssl genpkey -algorithm ED25519 -out "$k"
      ln "$k" update-signing.key || test -s update-signing.key
    fi
    chmod 600 update-signing.key
    p=$(mktemp .update-public.XXXXXX)
    trap '\''rm -f "${k:-}" "$p"'\'' EXIT
    openssl pkey -in update-signing.key -pubout -out "$p"
    chmod 644 "$p"
    mv -f "$p" update-signing.pub
    if [ ! -f evidence-signing.key ]; then
      tmp=$(mktemp .evidence.XXXXXX)
      openssl genpkey -algorithm ED25519 -out "$tmp"
      ln "$tmp" evidence-signing.key || test -s evidence-signing.key
      rm -- "$tmp"
    fi
    chmod 0600 evidence-signing.key
    pub=$(mktemp .evidence-pub.XXXXXX)
    openssl pkey -in evidence-signing.key -pubout -out "$pub"
    chmod 0644 "$pub"
    mv "$pub" evidence-signing.pub
  ' sh "$1"
}

latest_release() (
  release_url="$(curl --proto '=https' -fsS --connect-timeout 5 --max-time 20 -o /dev/null \
    -w '%{redirect_url}' https://github.com/impsik/linux-central-management/releases/latest)" ||
      err "Could not resolve the stable release. Check connectivity or specify --version."
  prefix=https://github.com/impsik/linux-central-management/releases/tag/
  case "$release_url" in
    "$prefix"*) tag="${release_url#"$prefix"}" ;;
    *) err "Unexpected release response. Specify --version vX.Y.Z." ;;
  esac
  valid_release "$tag" || err "Invalid stable release tag."
  printf '%s' "$tag"
)

valid_release() {
  case "$1" in *[!v0-9.]*) return 1 ;; esac
  printf '%s\n' "$1" | grep -Exq 'v[0-9]+\.[0-9]+\.[0-9]+'
}

select_release() {
  [ "$local_checkout" != true ] || return 0
  if [ -z "$INSTALL_REF_WAS_SET" ]; then
    case "${explicit_target:-false}:$REPO_URL" in
      true:*|*:https://github.com/impsik/linux-central-management.git)
        INSTALL_REF="$(latest_release)"
        if [ -f "$APP_DIR/VERSION" ] && [ -f "$docker_env" ]; then
          installed="v$(cat "$APP_DIR/VERSION")"
          if valid_release "$installed" && [ "$(printf '%s\n' "$installed" "$INSTALL_REF" | sort -V | head -1)" != "$installed" ]; then
            err "Checkout $installed is newer than stable $INSTALL_REF. Use --local-checkout to keep this checkout."
          fi
        fi ;;
    esac
  fi
  case "$INSTALL_REF" in -*|*..*|*[!a-zA-Z0-9./_-]*|"") err "Invalid installation ref" ;; esac
  info "Installation target: $INSTALL_REF"
}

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

main() {
  say "Linux Guardian installer"
  say "----------------------------------"

  advanced="${INSTALL_ADVANCED:-false}"
  check_only="${INSTALL_CHECK_ONLY:-false}"
  resume="${INSTALL_RESUME:-false}"
  local_checkout=""
  express="${INSTALL_EXPRESS:-false}"
  upgrade_only="${INSTALL_UPGRADE_ONLY:-false}"
  doctor=false
  backup_only=false
  check_updates=false
  explicit_target=false
  while [ "$#" -gt 0 ]; do
    option="$1"
    shift
    case "$option" in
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
          --channel:development) INSTALL_REF=main ;;
          --version:*) valid_release "$1" || err "Use --version vX.Y.Z"; INSTALL_REF="$1" ;;
          *) err "Use --channel stable or --channel development" ;;
        esac
        shift ;;
      --advanced) advanced="true" ;;
      --check) check_only="true" ;;
      --resume) resume="true" ;;
      --local-checkout) local_checkout="true" ;;
      --help|-h)
        say "Usage: sh install.sh [--check] [--advanced] [--resume] [--local-checkout]"
        say "  --express   New portal with managed HTTPS and Console off"
        say "  --upgrade   Upgrade an existing portal, keeping its Console setting"
        say "  --channel stable|development  Use the latest release (default) or main"
        say "  --version vX.Y.Z  Pin an exact release tag"
        say "  --check-updates   Compare the local and published versions"
        say "  --doctor    Check an installed portal, TLS, migrations, keys and agents"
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
  if [ "$backup_only" = true ]; then
    [ "$check_only" = false ] && [ "$resume" = false ] || err "Use --backup separately"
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

  preflight
  if [ "$check_only" = "true" ]; then
    info "Check complete. Rerun without --check to install."
    return 0
  fi

  progress 1 "System checks passed"
  mkdir -p "$(dirname "$resume_file")"
  previous_umask="$(umask)"
  umask 077
  if have flock && [ "${FLEET_INSTALL_REEXEC:-0}" != 1 ]; then
    [ ! -L "$APP_DIR.install-lock" ] || err "Refusing a symbolic link for the installer lock"
    exec 8>>"$APP_DIR.install-lock"
    flock -n 8 || err "Another installer is already running for $APP_DIR"
  fi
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
    if [ -f "$APP_DIR/installer/backup.py" ]; then
      record_install_stage "backup"
      backup_portal
      set_env_value "$resume_file" NEED_BACKUP false
    fi
  fi
  if [ "${FLEET_INSTALL_REEXEC:-0}" != 1 ]; then
    record_install_stage "OS-packages"
    install_packages
  fi
  progress 2 "Dependencies ready"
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
    backup_portal
    set_env_value "$resume_file" NEED_BACKUP false
  fi
  progress 3 "Application source ready"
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

  progress 4 "Configuration ready"
  record_install_stage "certificates"
  prepare_https "$server_url" "$fleet_server_ip" "$fleet_ca_cert" "$install_nginx"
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

  progress 5 "Certificates ready"
  start_server_stack
  progress 6 "Application started"
  server_ready="true"
  health_attempts=60
  # An external proxy may still need configuration; return the setup instructions promptly.
  [ "$install_nginx" = "true" ] || health_attempts=1
  if ! wait_for_health "$server_url" "$fleet_ca_cert" "$health_attempts"; then
    if [ "$install_nginx" = "true" ]; then
      record_install_stage "server-health"
      err "Master did not pass the HTTPS health check at $server_url. Check the application and nginx logs."
    fi
    server_ready="false"
    warn "Agent deployment is deferred until $server_url is reachable with a trusted certificate."
  fi

  if [ "$server_ready" = true ]; then progress 7 "HTTPS health verified"; fi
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
    if [ -n "$deploy_hosts" ] || [ "$update_agents" != false ]; then
      progress 8 "Agent requests submitted"
    fi
  else
    record_install_stage "waiting-for-proxy"
  fi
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
  [ "$agent_update_failed" != "true" ] || return 1
  return 0
}

main "$@"
