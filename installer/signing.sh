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
