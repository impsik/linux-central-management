ensure_repo() {
  if [ "$local_checkout" = "true" ]; then
    return 0
  elif [ -e "$APP_DIR/.git" ]; then
    update_existing_checkout
    return
  fi

  export GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=transfer.fsckObjects GIT_CONFIG_VALUE_0=true
  info "Cloning $REPO_URL to $INSTALL_DIR"
  mkdir -p "$(dirname "$INSTALL_DIR")"
  run_logged "Downloading application code" git clone --branch "$INSTALL_REF" "$REPO_URL" "$INSTALL_DIR"
  APP_DIR="$INSTALL_DIR"
  if valid_tag "$INSTALL_REF"; then
    verify_release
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

  export GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=transfer.fsckObjects GIT_CONFIG_VALUE_0=true
  previous_head="$(git -C "$APP_DIR" rev-parse HEAD)"
  run_logged "Checking repository updates" git -C "$APP_DIR" fetch origin --prune
  if valid_tag "$INSTALL_REF"; then
    run_logged "Fetching release" git -C "$APP_DIR" fetch origin "refs/tags/$INSTALL_REF:refs/tags/$INSTALL_REF"
    verify_release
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
