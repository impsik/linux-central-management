# Optional usage reporting

Usage reporting is disabled by default. To participate, set these values in
`deploy/docker/.env`, then recreate the server container. Obtain the receiver
URL and access token from the operator of a receiver you trust.

```dotenv
FLEET_TELEMETRY_ENABLED=true
FLEET_TELEMETRY_URL=https://telemetry.example.net/linux-guardian/telemetry/v1
FLEET_TELEMETRY_TOKEN=<receiver-issued-token>
```

```bash
cd deploy/docker
sudo docker compose up -d --no-deps server
```

The portal sends a report after startup and daily while running. The JSON body
contains a random UUID generated and stored by the portal and the number of
registered agents that report themselves as virtual machines. Older agents and
hosts whose virtualization status is unknown are excluded. The random ID lets
the receiver replace the previous count for that portal. The receiver records
the time of the last report and displays totals for the last 30 days. Multiple
portals that manage the same VM each include it in their own count.

The bearer token authenticates write access and is kept in local configuration.
Use verified HTTPS. The receiver only accepts the two report fields. The
reverse proxy sees the source IP during transport, so configure it to exclude
this route from access logs and omit forwarded client identifiers. To stop
reporting, set `FLEET_TELEMETRY_ENABLED=false` and recreate the server.

## Run a receiver

Install `deploy/telemetry/receiver.py` at
`/usr/local/lib/linux-guardian-telemetry/receiver.py` and the supplied systemd
unit at `/etc/systemd/system/linux-guardian-telemetry.service`. Generate a
random token in `/etc/linux-guardian-telemetry/receiver-token` with mode `0600`.
Enable and start the service with `systemctl enable --now linux-guardian-telemetry`.

Proxy only `POST /linux-guardian/telemetry/v1` over HTTPS to the receiver on
`127.0.0.1:8816`. Limit the request body to 256 bytes and exclude the route from
proxy access logs. Share the token through a secure channel with portal
operators who choose to participate.

Read reports over SSH on the receiver machine:

```bash
sudo python3 /usr/local/lib/linux-guardian-telemetry/receiver.py \
  --database /var/lib/linux-guardian-telemetry/usage.sqlite3 report
```

The report lists each active portal's random ID and VM count and returns both
totals. Keep the report store accessible only to receiver administrators.
