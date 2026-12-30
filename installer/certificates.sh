prepare_https() (
  server_url="$1"
  server_ip="$2"
  ca_cert="$3"
  install_nginx="$4"

  case "$server_url" in
    https://*) ;;
    *) return 0 ;;
  esac

  server_host="${server_url#https://}"
  server_host="${server_host%%/*}"
  server_host="${server_host%%:*}"
  ca_key="${ca_cert%.crt}.key"
  pki_dir="$(dirname "$ca_cert")"
  work_dir="$(mktemp -d)"
  trap 'rm -rf "$work_dir"' EXIT
  trap 'exit 130' INT
  trap 'exit 143' HUP TERM

  sudo_cmd mkdir -p -m 755 "$pki_dir"
  if ! sudo_cmd test -f "$ca_cert"; then
    if sudo_cmd test -e "$ca_key"; then err "Restore the missing CA certificate before continuing"; fi
    info "Creating the fleet internal CA"
    run_logged "Creating internal CA" sudo_cmd openssl req -x509 -newkey rsa:4096 -nodes -sha256 -days 3650 \
      -keyout "$ca_key" -out "$ca_cert" -subj '/CN=Fleet Internal CA' \
      -addext 'basicConstraints=critical,CA:TRUE' \
      -addext 'keyUsage=critical,keyCertSign,cRLSign'
    sudo_cmd chmod 600 "$ca_key"
    sudo_cmd chmod 644 "$ca_cert"
  fi
  sudo_cmd test -f "$ca_key" || err "CA private key is required to issue the server certificate: $ca_key"

  if have update-ca-certificates; then
    sudo_cmd install -m 0644 "$ca_cert" /usr/local/share/ca-certificates/fleet-internal-ca.crt
    sudo_cmd update-ca-certificates
  else
    sudo_cmd install -m 0644 "$ca_cert" /etc/pki/ca-trust/source/anchors/fleet-internal-ca.crt
    sudo_cmd update-ca-trust extract
  fi
  if [ "$server_host" != "$server_ip" ]; then
    info "Persisting local fallback resolution for $server_host"
    sudo_cmd python3 -c "$(cat "$APP_DIR/server/app/templates/master-hosts.py")
import sys
ensure_master_hosts(sys.argv[1], sys.argv[2])" "$server_host" "$server_ip"
  fi

  cat > "$work_dir/server-ext.cnf" <<EOF
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:$server_host,IP:$server_ip
EOF
  info "Issuing an HTTPS certificate for $server_host"
  run_logged "Creating server certificate request" sudo_cmd openssl req -new -newkey rsa:3072 -nodes \
    -keyout "$pki_dir/fleet-server.key" -out "$work_dir/fleet-server.csr" \
    -subj "/CN=$server_host"
  run_logged "Signing server certificate" sudo_cmd openssl x509 -req -sha256 -days 397 \
    -in "$work_dir/fleet-server.csr" -CA "$ca_cert" -CAkey "$ca_key" -CAcreateserial \
    -out "$pki_dir/fleet-server.crt" -extfile "$work_dir/server-ext.cnf"
  sudo_cmd chmod 600 "$pki_dir/fleet-server.key"
  sudo_cmd chmod 644 "$pki_dir/fleet-server.crt"

  say "HTTPS certificate files:"
  say "  CA certificate:     $ca_cert"
  say "  Server certificate: $pki_dir/fleet-server.crt"
  say "  Server private key: $pki_dir/fleet-server.key"

  if [ "$install_nginx" != "true" ]; then
    warn "Automatic nginx setup was declined. Configure Apache, nginx, Caddy, or another reverse proxy to terminate HTTPS for $server_url and proxy to http://127.0.0.1:18000."
    warn "After the HTTPS endpoint works, run: cd $APP_DIR && ./add-host.sh"
    return 0
  fi

  info "Installing and configuring nginx"
  if have ss && ss -ltn 2>/dev/null | awk '$4 ~ /:443$/ {found=1} END {exit !found}'; then
    if ! have systemctl || ! systemctl is-active --quiet nginx 2>/dev/null; then
      err "TCP port 443 is already in use by another service. Choose the externally managed reverse proxy option."
    fi
  fi
  if uses_apt; then
    run_logged "Installing nginx" sudo_cmd apt-get install -y nginx
  elif ! have nginx; then
    err "Install nginx with your distribution's package manager, then rerun the installer"
  fi
  if uses_apt; then
    sudo_cmd mkdir -p /etc/nginx/sites-available /etc/nginx/sites-enabled
  else
    sudo_cmd mkdir -p /etc/nginx/conf.d
  fi

  server_names="$server_host"
  if [ "$server_host" != "$server_ip" ]; then server_names="$server_names $server_ip"; fi
  cat > "$work_dir/nginx-fleet" <<EOF
# Do not log OIDC codes, state, search strings or Referer query data.
log_format fleet_portal '\$remote_addr [\$time_local] "\$request_method \$uri \$server_protocol" \$status \$body_bytes_sent';

map \$http_upgrade \$connection_upgrade {
    default upgrade;
    '' close;
}

server {
    listen 80 default_server;
    listen [::]:80 default_server;
    server_name $server_names _;
    server_tokens off;
    access_log /var/log/nginx/access.log fleet_portal;
    return 301 https://$server_host\$request_uri;
}

server {
    listen 443 ssl default_server;
    listen [::]:443 ssl default_server;
    server_name $server_names _;
    server_tokens off;
    access_log /var/log/nginx/access.log fleet_portal;

    ssl_certificate $pki_dir/fleet-server.crt;
    ssl_certificate_key $pki_dir/fleet-server.key;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_session_timeout 1d;
    ssl_session_cache shared:FleetTLS:10m;
    ssl_session_tickets off;

    client_max_body_size 20m;
    location / {
        proxy_pass http://127.0.0.1:18000;
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$remote_addr;
        proxy_set_header X-Forwarded-Host \$host;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header Upgrade \$http_upgrade;
        proxy_set_header Connection \$connection_upgrade;
        proxy_read_timeout 3600s;
        proxy_send_timeout 3600s;
    }
}
EOF
  if uses_apt; then
    sudo_cmd install -m 0644 "$work_dir/nginx-fleet" /etc/nginx/sites-available/fleet
    [ ! -L /etc/nginx/sites-enabled/default ] || sudo_cmd unlink /etc/nginx/sites-enabled/default
    if [ -e /etc/nginx/sites-enabled/fleet ] || [ -L /etc/nginx/sites-enabled/fleet ]; then
      active_target="$(readlink /etc/nginx/sites-enabled/fleet 2>/dev/null || true)"
      if [ "$active_target" != "/etc/nginx/sites-available/fleet" ]; then
        backup_path="/etc/nginx/sites-available/fleet.previous.$(date +%Y%m%d%H%M%S)"
        info "Backing up existing active nginx site to $backup_path"
        sudo_cmd cp -a /etc/nginx/sites-enabled/fleet "$backup_path"
        sudo_cmd unlink /etc/nginx/sites-enabled/fleet
        sudo_cmd ln -s /etc/nginx/sites-available/fleet /etc/nginx/sites-enabled/fleet
      fi
    else
      sudo_cmd ln -s /etc/nginx/sites-available/fleet /etc/nginx/sites-enabled/fleet
    fi
  else
    sed -i "s/ default_server//g;s/ _;/;/" "$work_dir/nginx-fleet"
    sudo_cmd install -m 0644 "$work_dir/nginx-fleet" /etc/nginx/conf.d/fleet.conf
  fi
  configure_proxy_access
  sudo_cmd nginx -t
  sudo_cmd systemctl enable --now nginx
  sudo_cmd systemctl reload nginx
)
