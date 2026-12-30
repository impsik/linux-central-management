# Security baseline

This project started as a LAN MVP. This document describes the **minimum security controls** to move toward a production-ready deployment.

## Assumptions
- UI users are humans (operators/admins).
- Agents run on managed hosts and authenticate runtime requests with individual
  persisted tokens and HMAC signatures. Initial registration uses either a
  one-time enrollment command or the shared bootstrap token in the SSH workflow.
- Exposing the UI beyond a trusted LAN significantly increases risk.

## 1) Transport security
- Run the UI behind **HTTPS only**.
- Set `UI_COOKIE_SECURE=true` (otherwise session cookies can be sent over HTTP).
- Recommended: reverse proxy (Caddy/Nginx/Traefik) that terminates TLS and forwards to `server:8000`.

### Caddy example
See:
- `deploy/docker/Caddyfile.example`
- `deploy/docker/caddy-compose.example.yml`

Mode selection:
- Domain/TLS: `FLEET_SITE_ADDR=fleet.example.com` + `UI_COOKIE_SECURE=true`
- IP/no-domain HTTP: `FLEET_SITE_ADDR=:80` + `UI_COOKIE_SECURE=false`

## 2) Authentication hardening
- MFA (TOTP) is required for `admin` and `operator` by default.
- Set `MFA_ENCRYPTION_KEY` (Fernet key) via environment (do not commit it).
- `UI_SESSION_DAYS` and `UI_SESSION_MAX_HOURS` bound the server session.
  `UI_SESSION_IDLE_MINUTES` controls the rolling browser cookie lifetime.
  A local password reset revokes the target user's sessions.
- Local and AD login attempts share per-IP and per-IP/account limits.
  MFA attempts have separate per-IP and per-account limits. These counters
  are process-local. Configure a shared rate limit at the trusted proxy
  for multiple workers or replicas.

## 3) Authorization / RBAC
- Check that an active administrator has the actual `admin` role before upgrading.
  The bootstrap username seeds the initial account. A matching name alone
  grants no admin access to the API or Console.
- Keep RBAC (admin/operator/readonly). MFA reduces takeover risk but does not replace least privilege.
- High-risk features:
  - Terminal access
  - Package removals
  - SSH key approvals
  - App user lifecycle (create/reset/deactivate)

## 4) Database schema management
- For production deployments:
  - set `DB_AUTO_CREATE_TABLES=false`
  - keep `DB_REQUIRE_MIGRATIONS_UP_TO_DATE=true`
  - apply migrations during deploy:

```bash
cd deploy/docker
docker compose up -d --build
```

The standard Docker server container now runs `alembic upgrade head` automatically before uvicorn starts. Manual Alembic commands should only be needed for unusual recovery or debugging work.

### Bundled PostgreSQL roles

The bundled database uses the [Compose inline config](https://docs.docker.com/reference/compose-file/configs/)
feature available from Docker Compose 2.23.1. Check `docker compose version` and
`docker compose config -q` in the deployment directory before an upgrade.

On a new, empty volume, the portal and feed worker connect as `fleet`. This role
owns the application database so Alembic can migrate it. The role has no
cluster administration, replication or row security bypass privileges. The
bootstrap role `postgres` has no network password. Local maintenance uses
the DB container's Unix socket. Restrict Docker access to trusted administrators.

An existing volume keeps its original roles. An upgrade alone does not remove a
legacy superuser grant. To review the bundled role from `deploy/docker`, run

```bash
docker compose exec -T db psql -X -U fleet -d fleet -c \
  'SELECT current_user, rolsuper, rolcreatedb, rolcreaterole, rolreplication, rolbypassrls FROM pg_roles WHERE rolname = current_user;'
```

All five flags should be false. If the role is also the bootstrap administrator,
do not strip its permissions in place. You could lose the only maintenance account.
See [PostgreSQL role attributes](https://www.postgresql.org/docs/16/role-attributes.html).

1. Verify an encrypted backup and keep a separate copy of the recovery key.
2. Rehearse a logical database restore on an isolated, newly initialized volume.
   Restore the application objects as `fleet`. Exclude global roles and privileges
   from the old cluster. Prevent the trial server from dispatching jobs or reporting usage.
3. Check role flags, schema revision, application health and login, host identities,
   audit history and scheduled work. Run the switch in a maintenance window
   with writes stopped and a final consistent backup.
4. For a side-by-side migration, persist the exact destination volume name in
   `FLEET_POSTGRES_VOLUME` in `deploy/docker/.env`. Verify the resolved volume
   before starting any services. An unset value preserves the existing Compose
   project default. A wrong name may create an empty database.
5. Retain the old volume offline for rollback. Keep its credentials protected.
   If a custom `DATABASE_URL` is used, coordinate permissions with its database owner.

The CI check `bash scripts/test-bundled-postgres.sh` exercises password login,
database privileges and a staged restore inside a disposable Docker project.

## 5) Secrets management
Do not commit secrets. Prefer:
- Docker secrets, or
- a host-level secret manager, or
- an out-of-repo `.env` with strict file permissions.

Secrets to protect:
- `BOOTSTRAP_PASSWORD`
- `AGENT_SHARED_TOKEN` (bootstrap registration only by default)
- `AGENT_TERMINAL_TOKEN`
- `MFA_ENCRYPTION_KEY`
- `POSTGRES_PASSWORD`

Docker Compose requires `POSTGRES_PASSWORD`; the installer generates it for new
deployments and writes a matching `DATABASE_URL`. Existing legacy deployments
without this setting preserve the old database password to avoid breaking an
initialized volume, but non-local startup guardrails reject a missing or
placeholder database URL password.

Keep `AGENT_SHARED_TOKEN_ALLOW_RUNTIME=false` after updated agents are rolled
out. Set it to `true` only as a temporary compatibility escape hatch for old
agents that have not yet switched to per-agent runtime tokens.
Deployed agents persist their per-agent runtime token at
`/var/lib/fleet-agent/agent-token` with `0600` permissions.
Keep `AGENT_SHARED_TOKEN_ALLOW_REBIND=false` after agents have checked in
successfully with persisted per-agent tokens. If a host loses its token file,
an admin can reset that host for bootstrap registration or rotate a one-time
replacement token through the host agent-token admin API.

Updated agents send HMAC request signatures derived from their per-agent token.
`AGENT_HMAC_REQUIRED=true` is the default for new deployments and rejects
unsigned per-agent requests. Set it to `false` only as a temporary migration
escape hatch for old agents.

## 6) High-risk action approvals
Two-person approval is enabled by default for high-risk actions:
`dist-upgrade` and `security-campaign`. Keep `HIGH_RISK_APPROVAL_ENABLED=true`
for production. Set it to `false` only for isolated labs or emergency
break-glass operation.

## 7) Auditability
- Audit logging is enabled for auth, MFA, user lifecycle, and package actions.
- Admin UI contains an audit viewer.

## 8) Network controls (recommended)
- Restrict UI access to VPN/LAN.
- Restrict agent-to-server access to expected networks.
- Keep the application listener private. Overwrite client-supplied forwarding
  headers at the trusted proxy. Configure upstream proxy trust explicitly if
  another load balancer is present. Use the actual peer IP for rate limits.
- Omit query strings and referrers from access logs, including upstream logs.
  OIDC redirect URLs can contain short-lived credentials. Existing proxy
  configurations need a separate review when the installer does not manage them.

## 9) Browser security headers
The default `Content-Security-Policy` uses per-response script nonces, blocks
inline script attributes, disallows framing, blocks plugins/workers by default,
and restricts form targets to the app origin. Inline styles remain allowed
because the current server-rendered UI uses inline style attributes heavily.


The default policy permits the Console WebSocket on this portal's own host
and port under `/ws/terminal/`. A custom `CONTENT_SECURITY_POLICY` replaces
the default. Check Console access after changing the proxy or policy.
Keep responses containing sessions, reports and enrollment details out of
browser and reverse-proxy caches.
