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
