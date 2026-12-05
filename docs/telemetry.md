# Usage statistics

Portals send two fields by default over verified HTTPS to
`https://pingviin.org/linux-guardian/telemetry/v1` (currently `95.216.97.227`):

- `portal_id` is a random UUID generated once and stored in the portal database.
- `vm_count` is the number of registered machines whose agents report that they
  run in a virtual machine. Physical machines and unknown VM status are excluded.

The sender makes at most one attempt per 24 hours, including across restarts.
It sends neither host or user identities nor inventory or credentials. The
collector replaces the previous count and timestamp for each random ID. It
excludes reports older than 30 days and purges them on the next write. The HTTPS server
can see the source IP during transport. The usage store keeps no source IPs,
and the collector route is excluded from access and request audit logging.

## Opt out

For a new installation, run `FLEET_TELEMETRY_ENABLED=false ./install.sh`. For an
existing deployment, set the following in `deploy/docker/.env` and recreate
only the server container. An explicit opt-out is preserved on upgrade.

```dotenv
FLEET_TELEMETRY_ENABLED=false
```

```bash
cd deploy/docker
sudo docker compose up -d --no-deps server
```

## Run a collector

Install `deploy/telemetry/receiver.py` at
`/usr/local/lib/linux-guardian-telemetry/receiver.py` and the supplied systemd
unit at `/etc/systemd/system/linux-guardian-telemetry.service`.
Enable and start the service with `systemctl enable --now linux-guardian-telemetry`.

Expose `POST /linux-guardian/telemetry/v1` over HTTPS to the collector on
`127.0.0.1:8816`. Cap the request body at 256 bytes, exclude the route from
access and request audit logs, and disable forwarding client IP headers. The
public collector accepts reports without a token, applies input and storage
limits, and publishes no report endpoint. The statistics are estimates based on
self-reported counts. If more than one portal manages a VM, each includes it in
its count.

For a private collector, start the receiver with `serve --token-file PATH`
and set both `FLEET_TELEMETRY_URL` and `FLEET_TELEMETRY_TOKEN` on participating
portals. Keep the token file readable only by the service.

Read reports over SSH on the receiver machine:

```bash
sudo python3 /usr/local/lib/linux-guardian-telemetry/receiver.py \
  --database /var/lib/linux-guardian-telemetry/usage.sqlite3 report --format text
```

The report lists each portal seen in the last 30 days and its latest VM count,
plus both totals. Text output shows a five-digit label derived from the random
ID and uses the full ID if the short label collides. Use `--format json` for full
IDs. Keep the report store accessible only to collector administrators.
