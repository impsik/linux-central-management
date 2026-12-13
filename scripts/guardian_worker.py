"""One independent recovery worker per VM. No guest or portal-provided command lines."""
import argparse
from datetime import datetime, timezone
import fcntl
import json
from pathlib import Path
import ssl
import time
from urllib import parse, request, error

from guardian_snapshot import snapshot


class NoRedirect(request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def get_url(url, ca=None, **options):
    if parse.urlsplit(url).scheme != "https":
        raise ValueError("HTTPS required")
    opener = request.build_opener(request.ProxyHandler({}), NoRedirect,
                                  request.HTTPSHandler(context=ssl.create_default_context(cafile=ca)))
    with opener.open(request.Request(url, **options), timeout=10) as response:
        return response.read(65536)


def exchange(config, run_id=None, state=None):
    query = {"agent_id": config["agent_id"]}
    if run_id:
        query.update(run_id=run_id)
    if state:
        query.update(state=state)
    return json.loads(get_url(config["portal"].rstrip("/") + "/dashboard/recovery-worker?" + parse.urlencode(query),
                              config["ca"], method="POST", headers={"X-Recovery-Key": config["key"]}))


def healthy(config, attempts):
    for attempt in range(attempts):
        if attempt:
            time.sleep(3)
        try:
            if all(p.get("contains", "").encode() in get_url(p["url"], p.get("ca")) for p in config["checks"]):
                return True
        except (OSError, error.URLError):
            pass
    return False


def cycle(config):
    row = exchange(config)
    phase = row.get("phase")
    if phase in (None, "blocked", "review"):
        return
    rid = row["run"]
    name = "lg-" + rid
    status = row["status"]

    def send(state):
        print(rid, state, flush=True)
        return exchange(config, rid, state)

    if phase == "preparing":
        if status != "queued" or not healthy(config, 2):
            send("blocked")
            return
        try:
            snapshot(config, "create", name)
        except Exception:
            send("blocked")
            raise
        send("ready")
    elif phase in ("ready", "checking"):
        if status == "running" and phase == "ready":
            return
        if status == "queued":
            age = datetime.now(timezone.utc) - datetime.fromisoformat(row["at"])
            if age.total_seconds() < 300:
                return
        if not row["started"]:
            send("blocked")
        elif phase == "checking" and healthy(config, 4):
            send("committed")
        elif phase == "checking" or status == "failed":
            if config.get("auto_rollback") is not True:
                send("review")
                return
            send("restoring")
            try:
                snapshot(config, "restore", name)
            except Exception:
                send("review")
                raise
            if not healthy(config, 20):
                send("review")
                return
            # Require a fresh check-in after the hypervisor has completed the revert.
            baseline = exchange(config, rid)["last_seen"]
            for _ in range(45):
                time.sleep(3)
                seen = exchange(config, rid)["last_seen"]
                if seen and seen != baseline and healthy(config, 2):
                    send("restored")
                    break
            else:
                send("review")
                return
        else:
            return
        snapshot(config, "delete", name)
    elif phase == "restoring":
        # A crash during reversion is ambiguous. Never replay a destructive operation.
        send("review")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("config", type=Path)
    args = parser.parse_args()
    with args.config.open() as handle:
        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        config = json.load(handle)
        if not config.get("checks") or args.config.stat().st_mode & 0o077:
            raise ValueError("Require external probes and a private configuration file")
        while True:
            try:
                cycle(config)
            except Exception as exc:
                print("Recovery worker error", type(exc).__name__, flush=True)
            time.sleep(4)
