#!/usr/bin/env bash
# Validate resolved deployment defaults without starting services or loading a local .env.
set -euo pipefail
cd "$(dirname "$0")/../deploy/docker"
export POSTGRES_PASSWORD CAPACITY_DB_PASSWORD CAPACITY_UI_PASSWORD CAPACITY_AGENT_TOKEN
POSTGRES_PASSWORD=$(openssl rand -hex 24)
CAPACITY_DB_PASSWORD=$(openssl rand -hex 24)
CAPACITY_UI_PASSWORD=$(openssl rand -hex 24)
CAPACITY_AGENT_TOKEN=$(openssl rand -hex 24)

check_stack() {
    echo "Checking Compose defaults for $*"
    local persistent=true
    if [[ "$2" == docker-compose.capacity.yml ]]; then persistent=false; fi
    docker compose --env-file /dev/null "$@" config --no-env-resolution --format json |
        jq -e --argjson persistent "$persistent" '
            .services as $services |
            if ($services.db == null or $services.server == null) then
                error("Missing database or portal service")
            elif $persistent and any($services.db, $services.server; .restart != "unless-stopped") then
                error("Portal services must restart automatically after a reboot")
            elif $persistent and ($services.server.depends_on.db.condition != "service_healthy" or
                                  any($services.db, $services.server; .healthcheck.test == null or .healthcheck.disable == true)) then
                error("Check both services and wait for a healthy database")
            elif any($services[]; .privileged or .network_mode == "host") then
                error("Privileged containers and host networking are not allowed")
            elif ($services.db.ports | length) > 0 then
                error("The database must remain internal")
            elif any($services.server.ports[]?; .host_ip != "127.0.0.1" and .host_ip != "::1") then
                error("Only the reverse proxy may publish the portal externally")
            elif any($services.server.volumes[]?;
                     (.target == "/home/fleet/.ssh" or .target == "/run/fleet-enrollment")
                     and .read_only != true) then
                error("SSH and enrollment keys must be mounted read-only")
            else true end
        ' > /dev/null
}

check_stack -f docker-compose.yml
check_stack -f docker-compose.yml -f caddy-compose.example.yml
check_stack -f docker-compose.capacity.yml
