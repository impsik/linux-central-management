# The menu writes only the selected switch to stdout. Exit and EOF never apply defaults.
wizard_choice() (
  directory="$(CDPATH='' cd "$(dirname -- "$0")" && pwd -P)"
  if ! is_application_checkout "$directory"; then
    if is_application_checkout .; then directory=$PWD; else directory=$INSTALL_DIR; fi
  fi
  os="$(. /etc/os-release; printf '%s' "${PRETTY_NAME:-Linux}")"
  ram="$(awk '/MemTotal/ {printf "%.1f", $2/1048576}' /proc/meminfo)"
  space="$(df -Pk "$HOME" | awk 'END {printf "%.1f", $4/1048576}')"
  hardware="$(getconf _NPROCESSORS_ONLN) CPU  ·  $ram GiB RAM  ·  $space GiB free"
  title="Linux Guardian  |  $os  |  $(primary_ip)"
  if [ -r "$directory/VERSION" ]; then title="$title  |  v$(cat "$directory/VERSION")"; fi
  if [ -f "$directory/deploy/docker/.env" ]; then
    set -- upgrade "Upgrade existing installation" doctor "System diagnostics" \
      backup "Create a verified backup" restore "Restore a backup" rollback "Roll back the application" \
      repair "Repair locally" advanced "Advanced configuration" uninstall "Uninstall and retain data"
  else
    set -- express "Express installation (recommended)" advanced "Advanced installation" check "Check requirements"
  fi
  if [ -f "$directory.install-progress" ] && [ "$(get_env_value "$directory.install-progress" STAGE)" != complete ]; then
    set -- resume "Resume interrupted setup" "$@"
  fi
  set -- "$@" exit "Exit"
  if [ "${TERM:-dumb}" != dumb ] && have whiptail && [ "${INSTALL_MENU:-auto}" != text ] &&
     [ "$(tput cols 2>/dev/null || echo 0)" -ge 78 ] && [ "$(tput lines 2>/dev/null || echo 0)" -ge 22 ]; then
    choice="$(whiptail --title "$title" --menu "$hardware" 21 78 11 "$@" 3>&1 1>/dev/tty 2>&3)" || exit 0
  else
    printf '\n%s\n%s\n\n' "$title" "$hardware" >/dev/tty
    index=0
    default=$1
    options=""
    while [ "$#" -gt 0 ]; do
      index=$((index+1))
      printf '  %2d   %-12s  %s\n' "$index" "$1" "$2" >/dev/tty
      options="$options $1"
      shift 2
    done
    printf '\nSelect [1]: ' >/dev/tty
    IFS= read -r n </dev/tty || exit 0
    choice="${n:-$default}"
    case "$choice" in
      *[!0-9]*) ;;
      *) choice="$(printf '%s\n' "$options" | awk -v n="$choice" 'n>=1 && n<=NF {print $n}')" ;;
    esac
  fi
  printf '%s' "$choice"
)
