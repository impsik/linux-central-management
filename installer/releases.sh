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
