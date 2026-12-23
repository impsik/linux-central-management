# Use the same Docker daemon as docker_compose, including on sudo installations.
image_docker() {
  if docker ps >/dev/null 2>&1; then docker "$@"; else sudo_cmd docker "$@"; fi
}

# One project per check. The candidate runs its normal entrypoint with no
# published ports, deployment mounts, live credentials or external network.
check_server_image() (
  set -eu
  umask 077
  probe_project="guardian-check-$(random_hex 10)"
  probe_dir="$(mktemp -d)"
  trap 'rm -rf "$probe_dir"' EXIT
  probe_compose() (
    unset COMPOSE_FILE COMPOSE_ENV_FILES COMPOSE_PROJECT_NAME
    cd "$probe_dir"
    docker_compose -p "$probe_project" -f check.yml "$@"
  )
  trap 'exit 130' INT
  trap 'exit 143' HUP TERM
  probe_password="$(random_hex 24)"
  cat > "$probe_dir/check.yml" <<YAML
services:
  db:
    image: postgres:16
    environment:
      POSTGRES_DB: fleet
      POSTGRES_USER: fleet
      POSTGRES_PASSWORD: "$probe_password"
    tmpfs:
      - /var/lib/postgresql/data
    healthcheck:
      test: ["CMD", "pg_isready", "-h", "127.0.0.1", "-U", "fleet", "-d", "fleet"]
      interval: 2s
      timeout: 3s
      retries: 30
  server:
    image: "$1"
    pull_policy: never
    cap_drop: [ALL]
    security_opt: [no-new-privileges:true]
    depends_on:
      db:
        condition: service_healthy
    environment:
      DATABASE_URL: "postgresql+psycopg://fleet:$probe_password@db:5432/fleet"
      BOOTSTRAP_PASSWORD: "$(random_hex 24)"
      AGENT_SHARED_TOKEN: "$(random_hex 32)"
      MFA_ENCRYPTION_KEY: "$(fernet_key)"
      FLEET_TELEMETRY_ENABLED: "false"
      CVE_SYNC_ENABLED: "false"
      UI_COOKIE_SECURE: "true"
      DB_AUTO_CREATE_TABLES: "false"
      DB_REQUIRE_MIGRATIONS_UP_TO_DATE: "true"
      SERVER_BIND_HOST: "0.0.0.0"
      EXPECTED_RELEASE: "$2"
    healthcheck:
      test:
        - CMD
        - python
        - -c
        - |
          import http.client, json, os, sys
          from app.version import APP_VERSION
          def get(path):
              conn = http.client.HTTPConnection('127.0.0.1', 8000, timeout=3)
              conn.request('GET', path)
              response = conn.getresponse()
              if response.status != 200:
                  sys.exit(1)
              return response.read()
          health = json.loads(get('/health'))
          sys.exit(0 if os.getuid() == 10001 and APP_VERSION == os.environ['EXPECTED_RELEASE']
                   and health.get('ok') is True and health.get('service') == 'fleet-server'
                   and b'<html' in get('/login').lower() else 1)
      interval: 2s
      timeout: 8s
      retries: 30
networks:
  default:
    internal: true
YAML
  trap 'rc=$?; probe_compose down --volumes --timeout 5 || rc=1; rm -rf "$probe_dir"; exit "$rc"' EXIT
  probe_compose up -d --no-build --wait --wait-timeout 150 || {
    rc=$?
    probe_compose logs --no-color --tail=15 server >&2 || :
    exit "$rc"
  }
)

# A rejected build must not overwrite the tag used by the running installation.
prepare_server_image() (
  set -eu
  cd "$APP_DIR/deploy/docker"
  candidate="guardian-candidate:$(random_hex 12)"
  trap 'image_docker image rm "$candidate" >/dev/null 2>&1 || :' EXIT
  trap 'exit 130' INT
  trap 'exit 143' HUP TERM
  run_logged "Building application" docker_compose -f docker-compose.yml -f - build server <<YAML
services:
  server:
    image: "$candidate"
YAML
  target="$(docker_compose config --format json | python3 -c '
import json, sys
config = json.load(sys.stdin)
target = config["services"]["server"].get("image") or config["name"] + "-server"
if config["services"]["feed-worker"]["image"] != target:
    sys.exit("Server and feed worker must use the same image")
print(target)')"
  image_id="$(image_docker image inspect --format '{{.Id}}' "$candidate")"
  release="$(cat "$APP_DIR/VERSION")"
  valid_release "v$release" || err "Invalid portal VERSION"
  run_logged "Checking candidate startup, migrations, health and login" check_server_image "$image_id" "$release"
  image_docker image tag "$image_id" "$target"
)
