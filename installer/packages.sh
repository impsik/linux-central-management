install_packages() {
  if ! uses_apt; then
    if rpm_target >/dev/null; then
      run_logged "Installing DNF dependencies and Docker" install_rpm
      return
    fi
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

  set -- git curl openssh-client ca-certificates openssl python3 python3-cryptography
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
