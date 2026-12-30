#!/usr/bin/env bash
# Run only against a fresh, private Compose project. No portal .env or published ports.
set -euo pipefail
cd "$(dirname "$0")/.."
unset COMPOSE_FILE COMPOSE_ENV_FILES
export POSTGRES_PASSWORD
POSTGRES_PASSWORD="$(openssl rand -hex 24)"
project="guardian-db-check-$(openssl rand -hex 10)"
stack() {
    docker compose -p "$project" --env-file /dev/null -f deploy/docker/docker-compose.yml "$@"
}
trap 'stack down --volumes --timeout 5' EXIT
stack up -d --wait --wait-timeout 90 db
db=$(stack ps -q db)
sql() {
    docker exec "$db" psql -XAt -v ON_ERROR_STOP=1 -U "$1" -d "$2" -c "$3"
}

# The socket-only bootstrap role is distinct from the portal connection.
test "$(sql postgres fleet 'SELECT rolpassword IS NULL FROM pg_authid WHERE oid = 10')" = t
test "$(sql fleet fleet 'SELECT NOT (rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls)
    FROM pg_roles WHERE rolname = current_user')" = t
docker exec "$db" sh -ec '
    export PGPASSWORD="$FLEET_POSTGRES_PASSWORD"
    psql -h 127.0.0.1 -X -v ON_ERROR_STOP=1 -U fleet -d fleet -c "
        CREATE TABLE role_check (id integer primary key);
        INSERT INTO role_check VALUES (1);"
'
# Mirror the staging and switch used for a restore. The portal user must own
# its schema and tables, but must not be able to create another database.
docker exec "$db" createdb -U postgres -O fleet -T template0 staged
docker exec "$db" pg_dump -Fc -U fleet fleet |
    docker exec -i "$db" pg_restore --exit-on-error --single-transaction -U fleet -d staged
sql postgres postgres 'BEGIN; ALTER DATABASE fleet RENAME TO previous; ALTER DATABASE staged RENAME TO fleet; COMMIT;'
test "$(sql fleet fleet 'SELECT id FROM role_check')" = 1
echo 'Bundled PostgreSQL privileges, password login and staged restore passed.'
