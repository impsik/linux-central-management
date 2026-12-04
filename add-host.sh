#!/bin/sh
set -eu

ROOT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
DOCKER_ENV_FILE="$ROOT_DIR/deploy/docker/.env"
ROOT_ENV_FILE="$ROOT_DIR/.env"
HOSTS_FILE="$ROOT_DIR/hosts"
INVENTORY_FILE="$ROOT_DIR/ansible/inventory.yml"

say() { printf '%s\n' "$*"; }
info() { say "[INFO] $*"; }
warn() { say "[WARN] $*" >&2; }
err() { say "[ERROR] $*" >&2; exit 1; }
have() { command -v "$1" >/dev/null 2>&1; }
is_tty() { ( : < /dev/tty ) 2>/dev/null; }

as_root() {
  if [ "$(id -u)" -eq 0 ]; then
    "$@"
  elif have sudo; then
    sudo "$@"
  else
    err "This step needs root privileges. Install sudo or run as root."
  fi
}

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

prompt_secret() {
  question="$1"
  if is_tty; then
    printf '%s: ' "$question" > /dev/tty
    old_stty="$(stty -g < /dev/tty 2>/dev/null || true)"
    trap '[ -z "$old_stty" ] || stty "$old_stty" < /dev/tty 2>/dev/null' EXIT
    trap 'exit 130' INT
    trap 'exit 143' HUP TERM
    stty -echo < /dev/tty 2>/dev/null || true
    IFS= read -r answer < /dev/tty || answer=""
    [ -n "$old_stty" ] && stty "$old_stty" < /dev/tty 2>/dev/null || true
    printf '\n' > /dev/tty
    printf '%s' "$answer"
  else
    printf ''
  fi
}

run_ansible() {
  if [ -n "${ssh_identity:-}" ]; then
    set -- --private-key "$ssh_identity" "$@"
  fi
  ansible "$target_pattern" -i "$HOSTS_FILE" -b -u "$ansible_user" \
    --extra-vars "@$credentials_file" --extra-vars "ansible_user=$ansible_user" \
    --ssh-common-args='-o StrictHostKeyChecking=yes -o ConnectTimeout=10' "$@"
}

. "$ROOT_DIR/scripts/host-access.sh"

deploy_agent() {
  server_url="$1"
  agent_token="$2"
  term_token="$3"
  server_ip="$4"
  ca_cert="$5"
  terminal_ca_cert="$6"
  target_hosts="$7"

  case "$server_url" in
    https://*)
      [ -n "$ca_cert" ] || err "FLEET_CA_CERT is required for HTTPS agent deployment"
      [ -r "$ca_cert" ] || err "CA certificate is not readable: $ca_cert"
      ;;
  esac

  server_host="${server_url#http://}"
  server_host="${server_host#https://}"
  server_host="${server_host%%/*}"
  server_host="${server_host%%:*}"
  terminal_listen="auto:18080"

  deployment_started="$(date +%s)"
  info "Building fleet-agent"
  (cd "$ROOT_DIR/agent" && go build -o fleet-agent ./cmd/fleet-agent)

  cat > "$tmp_dir/fleet-agent.env" <<EOF
FLEET_SERVER_URL=$server_url
FLEET_AGENT_TOKEN=$agent_token
FLEET_AGENT_TOKEN_FILE=/var/lib/fleet-agent/agent-token
FLEET_TERMINAL_TOKEN=$term_token
FLEET_TERMINAL_LISTEN=$terminal_listen
FLEET_TERMINAL_BACKEND=login
FLEET_TERMINAL_TLS_CERT=/etc/fleet-agent/terminal.crt
FLEET_TERMINAL_TLS_KEY=/etc/fleet-agent/terminal.key
EOF
  cat > "$tmp_dir/fleet-agent.service" <<EOF
[Unit]
Description=Fleet Agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
EnvironmentFile=/etc/fleet-agent.env
Environment=FLEET_AGENT_ID=%H
ExecStart=/opt/fleet-agent/fleet-agent
Restart=always
RestartSec=2

[Install]
WantedBy=multi-user.target
EOF
  chmod 600 "$tmp_dir/fleet-agent.env"

  if [ -n "$ca_cert" ]; then
    info "Installing the fleet internal CA on managed hosts"
    run_ansible -m file -a 'path=/etc/fleet-agent state=directory mode=0755'
    run_ansible -m copy -a "src=$ca_cert dest=/etc/fleet-agent/master-ca.crt mode=0644"
    update_key="$(dirname "$ca_cert")/enrollment/update-signing.pub"
    if as_root test -f "$update_key"; then
      as_root cat "$update_key" > "$tmp_dir/update-signing.pub"
      run_ansible -m copy -a "src=$tmp_dir/update-signing.pub dest=/etc/fleet-agent/update-signing.pub mode=0644"
    fi
    run_ansible -m shell -a 'set -eu; if command -v update-ca-trust >/dev/null 2>&1; then install -m 0644 /etc/fleet-agent/master-ca.crt /etc/pki/ca-trust/source/anchors/fleet-internal-ca.crt; update-ca-trust extract; elif command -v update-ca-certificates >/dev/null 2>&1; then install -m 0644 /etc/fleet-agent/master-ca.crt /usr/local/share/ca-certificates/fleet-internal-ca.crt; update-ca-certificates; else echo "Install ca-certificates on the node first" >&2; exit 1; fi'
  fi

  if [ -n "$server_ip" ] && [ "$server_host" != "$server_ip" ]; then
    info "Ensuring $server_host resolves to $server_ip on managed hosts"
    cat "$ROOT_DIR/server/app/templates/master-hosts.py" > "$tmp_dir/master-hosts.py"
    cat >> "$tmp_dir/master-hosts.py" <<'EOF'
import sys
ensure_master_hosts(sys.argv[1], sys.argv[2])
EOF
    run_ansible -m script -a "$tmp_dir/master-hosts.py $server_host $server_ip executable=python3"
  fi

  info "Checking node-to-Master connectivity and certificate trust"
  run_ansible -m uri -a "url=$server_url/health method=GET status_code=200 validate_certs=true return_content=false timeout=15" || \
    err "Node-to-Master check failed. Check the Master address, node DNS, firewall and CA trust. Agent installation has not started."

  run_ansible -m file -a 'path=/opt/fleet-agent state=directory mode=0755'
  run_ansible -m file -a 'path=/var/lib/fleet-agent state=directory mode=0700'
  run_ansible -m copy -a "src=$ROOT_DIR/agent/fleet-agent dest=/opt/fleet-agent/fleet-agent mode=0755"
  run_ansible -m copy -a "src=$tmp_dir/fleet-agent.env dest=/etc/fleet-agent.env mode=0600"
  run_ansible -m copy -a "src=$tmp_dir/fleet-agent.service dest=/etc/systemd/system/fleet-agent.service mode=0644"

  if [ -n "$term_token" ]; then
    configure_terminal_tls "$terminal_ca_cert" "$target_hosts" "$server_ip" "$tmp_dir"
  fi

  run_ansible -m shell -a 'systemctl daemon-reload && systemctl enable --now fleet-agent && systemctl restart fleet-agent && systemctl is-active fleet-agent'
  if [ -n "$term_token" ]; then
    verify_terminal_tls "$terminal_ca_cert" "$target_hosts"
  fi
  verify_host_inventory
}

configure_terminal_tls() {
  terminal_ca_cert="$1"
  target_hosts="$2"
  fleet_server_ip="$3"
  tmp_dir="$4"
  terminal_ca_key="${terminal_ca_cert%.crt}.key"

  [ -r "$terminal_ca_cert" ] || err "Terminal CA certificate is not readable: $terminal_ca_cert"
  as_root test -f "$terminal_ca_key" || err "Terminal CA private key is missing: $terminal_ca_key"

  all_targets="$target_pattern"
  for terminal_target in $target_hosts; do
    target_ip="$(getent ahostsv4 "$terminal_target" 2>/dev/null | awk 'NR == 1 {print $1}')"
    [ -n "$target_ip" ] || err "Cannot resolve an IPv4 address for terminal target: $terminal_target"
    target_name="$(printf '%s' "$terminal_target" | tr -c 'A-Za-z0-9._-' '_')"
    target_dir="$tmp_dir/terminal-$target_name"
    mkdir -p "$target_dir"

    cat > "$target_dir/ext.cnf" <<EOF
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=IP:$target_ip
EOF
    as_root openssl req -new -newkey rsa:3072 -nodes \
      -keyout "$target_dir/terminal.key" -out "$target_dir/terminal.csr" \
      -subj "/CN=$target_ip"
    as_root openssl x509 -req -sha256 -days 397 \
      -in "$target_dir/terminal.csr" -CA "$terminal_ca_cert" -CAkey "$terminal_ca_key" -CAcreateserial \
      -out "$target_dir/terminal.crt" -extfile "$target_dir/ext.cnf"
    as_root chown "$(id -u):$(id -g)" "$target_dir/terminal.key" "$target_dir/terminal.crt" "$target_dir/terminal.csr"
    chmod 600 "$target_dir/terminal.key"

    target_pattern="$terminal_target"
    info "Installing the agent's native WSS certificate on $terminal_target ($target_ip)"
    run_ansible -m file -a 'path=/etc/fleet-agent state=directory mode=0755'
    run_ansible -m copy -a "src=$target_dir/terminal.crt dest=/etc/fleet-agent/terminal.crt mode=0644"
    run_ansible -m copy -a "src=$target_dir/terminal.key dest=/etc/fleet-agent/terminal.key mode=0600"
    run_ansible -m shell -a "if command -v firewall-cmd >/dev/null 2>&1 && systemctl is-active --quiet firewalld; then firewall-cmd --add-port=18080/tcp --permanent && firewall-cmd --reload; elif command -v ufw >/dev/null 2>&1 && ufw status | grep -q '^Status: active'; then ufw allow from $fleet_server_ip to any port 18080 proto tcp; fi"
  done
  target_pattern="$all_targets"
}

verify_terminal_tls() {
  terminal_ca_cert="$1"
  target_hosts="$2"
  for terminal_target in $target_hosts; do
    target_ip="$(getent ahostsv4 "$terminal_target" 2>/dev/null | awk 'NR == 1 {print $1}')"
    status="$(curl -sS --cacert "$terminal_ca_cert" -o /dev/null -w '%{http_code}' --connect-timeout 10 "https://$target_ip:18080/terminal/ws" || true)"
    [ "$status" = "401" ] || err "Native WSS terminal preflight failed for $terminal_target ($target_ip): expected HTTP 401 without token, got ${status:-connection error}"
  done
}

verify_host_inventory() {
  info "Waiting for registration and fresh package/user inventory (up to 180 seconds)"
  set --
  for readiness_target in $target_hosts; do
    readiness_ip="$(getent ahostsv4 "$readiness_target" 2>/dev/null | awk 'NR == 1 {print $1}')"
    set -- "$@" --host "$readiness_target=$readiness_ip"
  done
  (
    cd "$ROOT_DIR/deploy/docker"
    if docker ps >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then
      docker compose exec -T server python -m app.services.installation_readiness --since "$deployment_started" "$@"
    elif as_root docker compose version >/dev/null 2>&1; then
      as_root docker compose exec -T server python -m app.services.installation_readiness --since "$deployment_started" "$@"
    else
      as_root docker-compose exec -T server python -m app.services.installation_readiness --since "$deployment_started" "$@"
    fi
  ) || err "Agent inventory is not ready. Check fleet-agent logs on the listed node, HTTPS access and clock synchronization. Retry to complete attachment."
}

get_env_value() {
  file="$1"
  key="$2"
  awk -F= -v key="$key" '$0 !~ /^[[:space:]]*#/ && $1 == key {print substr($0, index($0, "=") + 1); exit}' "$file" 2>/dev/null || true
}

require_file() {
  file="$1"
  hint="$2"
  [ -f "$file" ] || err "$file not found. $hint"
}

normalize_hosts() {
  printf '%s' "$1" | tr ',;' '  '
}

ensure_inventory() {
  mkdir -p "$(dirname "$INVENTORY_FILE")"
  if [ ! -f "$INVENTORY_FILE" ]; then
    {
      printf 'all:\n'
      printf '  hosts:\n'
    } > "$INVENTORY_FILE"
  fi
}

add_host_files() {
  host="$1"
  ansible_user="$2"

  touch "$HOSTS_FILE"
  if awk -v host="$host" '$1 == host {found=1} END {exit !found}' "$HOSTS_FILE"; then
    info "Preserved existing $host in hosts"
  elif [ -n "$ansible_user" ]; then
    printf '%s ansible_user=%s\n' "$host" "$ansible_user" >> "$HOSTS_FILE"
    info "Added $host to hosts"
  else
    printf '%s\n' "$host" >> "$HOSTS_FILE"
    info "Added $host to hosts"
  fi

  ensure_inventory
  if awk -v host="$host:" '$1 == host {found=1} END {exit !found}' "$INVENTORY_FILE"; then
    info "Preserved existing $host in ansible/inventory.yml"
  elif [ -n "$ansible_user" ]; then
    {
      printf '    %s:\n' "$host"
      printf '      ansible_user: %s\n' "$ansible_user"
    } >> "$INVENTORY_FILE"
    info "Added $host to ansible/inventory.yml"
  else
    printf '    %s: {}\n' "$host" >> "$INVENTORY_FILE"
    info "Added $host to ansible/inventory.yml"
  fi
}

main() {
  say "Linux Central Management host attach helper"
  say "-------------------------------------------"

  require_file "$ROOT_ENV_FILE" "Run install.sh first."
  require_file "$DOCKER_ENV_FILE" "Run install.sh first."
  have ssh || err "OpenSSH client is required"
  have python3 || err "python3 is required"
  have ansible || err "Install Ansible on the admin node, or run ATTACH_HOSTS=<host> ./install.sh."
  have go || err "Install Go on the admin node, or run ATTACH_HOSTS=<host> ./install.sh."

  server_url="$(get_env_value "$ROOT_ENV_FILE" "SERVER_URL")"
  [ -n "$server_url" ] || server_url="$(prompt "Server URL agents should use" "")"
  [ -n "$server_url" ] || err "SERVER_URL is missing in $ROOT_ENV_FILE"

  agent_token="$(get_env_value "$ROOT_ENV_FILE" "AGENT_TOKEN")"
  [ -n "$agent_token" ] || agent_token="$(get_env_value "$DOCKER_ENV_FILE" "AGENT_SHARED_TOKEN")"
  [ -n "$agent_token" ] || err "Agent token is missing in $ROOT_ENV_FILE and $DOCKER_ENV_FILE"

  term_token="$(get_env_value "$ROOT_ENV_FILE" "TERM_TOKEN")"
  [ -n "$term_token" ] || term_token="$(get_env_value "$DOCKER_ENV_FILE" "AGENT_TERMINAL_TOKEN")"

  hosts_input="${ATTACH_HOSTS:-$(prompt "New host(s) to attach (space/comma separated)" "")}"
  [ -n "$hosts_input" ] || err "No hosts provided"

  ansible_user="${ANSIBLE_USER:-$(prompt "SSH username for new host(s)" "$(id -un 2>/dev/null || printf ubuntu)")}"
  ansible_pass="${ANSIBLE_PASS:-}"
  become_pass="${ANSIBLE_BECOME_PASS:-}"
  ssh_identity="${FLEET_SSH_IDENTITY:-}"
  umask 077
  tmp_dir="$(mktemp -d)"
  trap 'rm -rf "$tmp_dir"' EXIT
  trap 'exit 130' INT
  trap 'exit 143' HUP TERM
  credentials_file="$tmp_dir/ansible-credentials.json"
  for host in $(normalize_hosts "$hosts_input"); do
    prepare_host_access "$host"
  done

  target_pattern=""
  for host in $(normalize_hosts "$hosts_input"); do
    [ -n "$host" ] || continue
    add_host_files "$host" "$ansible_user"
    if [ -n "$target_pattern" ]; then
      target_pattern="$target_pattern:$host"
    else
      target_pattern="$host"
    fi
  done
  [ -n "$target_pattern" ] || err "No valid hosts provided"

  check_host_sudo

  chmod 600 "$ROOT_ENV_FILE" "$DOCKER_ENV_FILE"

  info "Deploying fleet-agent to: $target_pattern"
  fleet_server_ip="${FLEET_SERVER_IP:-$(get_env_value "$ROOT_ENV_FILE" "FLEET_SERVER_IP")}"
  fleet_ca_cert="${FLEET_CA_CERT:-$(get_env_value "$ROOT_ENV_FILE" "FLEET_CA_CERT")}"
  terminal_ca_cert="${FLEET_TERMINAL_CA_CERT:-$(get_env_value "$ROOT_ENV_FILE" "FLEET_TERMINAL_CA_CERT")}"
  [ -n "$terminal_ca_cert" ] || terminal_ca_cert="$fleet_ca_cert"
  deploy_agent "$server_url" "$agent_token" "$term_token" "$fleet_server_ip" "$fleet_ca_cert" "$terminal_ca_cert" "$(normalize_hosts "$hosts_input")"

  say ""
  say "Host attach complete."
  say "Attached: $target_pattern"
  say "Server: $server_url"
}

main "$@"
