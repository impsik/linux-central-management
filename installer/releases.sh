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
  if [ "$INSTALL_REF" = @preview ]; then INSTALL_REF="$(preview_release)"; fi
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

preview_release() (
  data="$(curl --proto '=https' -fsS --max-time 25 https://api.github.com/repos/impsik/linux-central-management/releases)" ||
    err "Cannot read preview releases"
  tag="$(printf '%s' "$data" | python3 -c '
import json,sys
print(next((r["tag_name"] for r in json.load(sys.stdin) if r["prerelease"] and not r["draft"]), ""))
')"
  valid_tag "$tag" || err "No supported preview release available"
  printf '%s' "$tag"
)

valid_tag() {
  case "$1" in *[!va-zA-Z0-9.-]*) return 1 ;; esac
  printf '%s\n' "$1" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+(-[A-Za-z0-9][A-Za-z0-9.-]*)?$'
}

verify_release() (
  valid_tag "$INSTALL_REF" || return 0
  revision="$(git -C "$APP_DIR" rev-parse --verify "refs/tags/$INSTALL_REF^{commit}")"
  if [ -n "${FLEET_SIGNER_FINGERPRINT:-}" ]; then
    signature="$(git -C "$APP_DIR" verify-tag --raw "refs/tags/$INSTALL_REF" 2>&1)" || err "Invalid release tag signature"
    printf '%s\n' "$signature" | awk -v key="$FLEET_SIGNER_FINGERPRINT" '
      $1=="[GNUPG:]" && $2=="VALIDSIG" && $3==key {found=1} END {exit !found}' || err "Untrusted release signer"
  else
    data="$(curl --proto '=https' -fsS --max-time 25 "https://api.github.com/repos/impsik/linux-central-management/commits/$INSTALL_REF")" ||
      err "Cannot verify release via GitHub"
    printf '%s' "$data" | python3 -c '
import json,sys
r=json.load(sys.stdin)
sys.exit(0 if r["sha"] == sys.argv[1] and r["commit"]["verification"]["verified"] is True else 1)
' "$revision" || err "Release hash or GitHub commit signature verification failed"
  fi
  info "Verified release $INSTALL_REF ($revision)"
)
