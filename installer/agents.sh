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
