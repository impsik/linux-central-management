rpm_target() (
  . /etc/os-release
  major="${VERSION_ID%%.*}"
  case "$ID:$major" in
    rhel:9|rhel:10|rocky:9|rocky:10|almalinux:9|almalinux:10|ol:9|ol:10) echo "rhel/$major" ;;
    centos:9|centos:10) echo "centos/$major" ;;
    fedora:[0-9][0-9]) echo "fedora/$major" ;;
    amzn:2023) echo amazon ;;
    *) return 1 ;;
  esac
)

rpm_checks() {
  have dnf || preflight_fail "Install DNF first."
  if [ "$(. /etc/os-release; echo "$ID")" = rhel ] && have subscription-manager &&
     ! sudo_cmd subscription-manager identity >/dev/null 2>&1; then
    warn "Unregistered RHEL. Configure Satellite or run subscription-manager register if no repositories are enabled."
  fi
  case "$(uname -m)" in x86_64|aarch64) ;; *) preflight_fail "No automated Docker installation on this architecture." ;; esac
  info "DNF prerequisites and enabled repositories will be checked during installation."
}

install_amazon_compose() (
  arch="$(uname -m)"
  case "$arch" in
    x86_64) checksum=cf2713394ca63900da5d00e0be12045634cea93a504e1ab2f2ae24eed7f2d359 ;;
    aarch64) checksum=e169103deb35aa6633a78eca0a2a0658275d573dd689a33c839c71badfa00cce ;;
    *) err "Unsupported Docker Compose architecture" ;;
  esac
  dir="$(mktemp -d)"
  trap 'rm -rf "$dir"' EXIT
  cd "$dir"
  curl -fsSL --proto '=https' --proto-redir '=https' --max-time 180 \
    "https://github.com/docker/compose/releases/download/v5.8.1/docker-compose-linux-$arch" -o docker-compose
  printf '%s  docker-compose\n' "$checksum" | sha256sum -c -
  sudo_cmd install -D -m 0755 docker-compose /usr/local/lib/docker/cli-plugins/docker-compose
)

install_rpm() (
  target="$(rpm_target)"
  sudo_cmd dnf -q repolist --enabled | grep -q '[[:alnum:]]' ||
    err "No enabled repositories. On RHEL register the host and enable BaseOS and AppStream."
  set -- git openssh-clients ca-certificates openssl python3 python3-cryptography
  have gpg || set -- "$@" gnupg2
  [ "$install_nginx" != true ] || set -- "$@" nginx policycoreutils-python-utils
  if [ -n "$deploy_hosts" ] || [ "$update_agents" = ssh ]; then set -- "$@" ansible-core; fi
  [ -z "$deploy_hosts" ] || set -- "$@" golang
  sudo_cmd dnf install -y "$@"
  if ! have docker || ! sudo_cmd docker compose version >/dev/null 2>&1; then
    if [ "$target" = amazon ]; then
      sudo_cmd dnf install -y docker
      sudo_cmd docker compose version >/dev/null 2>&1 || install_amazon_compose
    else
      dir="$(mktemp -d)"
      trap 'rm -rf "$dir"' EXIT
      url="https://download.docker.com/linux"
      curl --proto '=https' -fsS --max-time 25 "$url/${target%/*}/gpg" -o "$dir/key"
      fingerprint="$(gpg --batch --show-keys --with-colons "$dir/key" | awk -F: '$1=="fpr" {print $10}')"
      [ "$fingerprint" = 060A61C51B558A7F742B77AAC52FEB6B621E9F35 ] || err "Unexpected Docker signing key."
      sudo_cmd rpm --import "$dir/key"
      cat >"$dir/docker.repo" <<EOF
[guardian-docker-ce]
name=Docker CE stable for Linux Guardian
baseurl=$url/$target/\$basearch/stable
enabled=1
gpgcheck=1
sslverify=1
EOF
      sudo_cmd install -m 0644 "$dir/docker.repo" /etc/yum.repos.d/guardian-docker-ce.repo
      set -- docker-compose-plugin docker-buildx-plugin
      if ! have docker; then set -- "$@" docker-ce docker-ce-cli containerd.io; fi
      sudo_cmd dnf install -y "$@"
    fi
  fi
  sudo_cmd systemctl enable --now docker
  sudo_cmd docker info >/dev/null
  sudo_cmd docker compose version
)

configure_proxy_access() {
  if ! uses_apt && have selinuxenabled && selinuxenabled; then
    sudo_cmd setsebool -P httpd_can_network_connect 1
    sudo_cmd restorecon -v /etc/nginx/conf.d/fleet.conf
    if [ "$pki_dir" = /etc/fleet-pki ]; then
      pattern='/etc/fleet-pki/fleet-server\.(key|crt)'
      sudo_cmd semanage fcontext -a -t cert_t "$pattern" || sudo_cmd semanage fcontext -m -t cert_t "$pattern"
      sudo_cmd restorecon "$pki_dir/fleet-server.crt" "$pki_dir/fleet-server.key"
    fi
  fi
  # An upgrade must not widen a site-specific source restriction.
  if [ "${docker_env_existing:-true}" = true ] && [ -z "${FLEET_OPEN_HTTPS:-}" ]; then return 0; fi
  if [ "${FLEET_OPEN_HTTPS:-true}" != true ]; then return 0; fi
  if systemctl is-active --quiet firewalld; then
    sudo_cmd firewall-cmd --add-service=https
    sudo_cmd firewall-cmd --permanent --add-service=https
  elif have ufw && sudo_cmd env LC_ALL=C ufw status | grep -q '^Status: active'; then
    sudo_cmd ufw allow 443/tcp
  fi
}
