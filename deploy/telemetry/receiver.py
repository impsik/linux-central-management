#!/usr/bin/env python3
"""Receive and report Linux Guardian usage counts."""

import argparse
from collections import Counter
import hmac
import json
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
import sqlite3
import time
from uuid import UUID

RETENTION_SECONDS = 30 * 24 * 3600
MAX_REQUEST_BYTES = 256
MAX_PORTALS = 100_000


class UsageStore:
    def __init__(self, path):
        self.path = path

    def connect(self):
        db = sqlite3.connect(self.path, timeout=5)
        db.execute("""CREATE TABLE IF NOT EXISTS portal_usage (
            portal_id TEXT PRIMARY KEY, vm_count INTEGER NOT NULL, received_at INTEGER NOT NULL
        )""")
        return db

    def save(self, portal_id, vm_count):
        now = int(time.time())
        with self.connect() as db:
            db.execute("DELETE FROM portal_usage WHERE received_at < ?", (now - RETENTION_SECONDS,))
            count = db.execute("SELECT count(*) FROM portal_usage").fetchone()[0]
            if count >= MAX_PORTALS and not db.execute(
                "SELECT 1 FROM portal_usage WHERE portal_id = ?", (portal_id,)
            ).fetchone():
                return False
            db.execute("""INSERT INTO portal_usage VALUES (?, ?, ?)
                ON CONFLICT(portal_id) DO UPDATE SET vm_count=excluded.vm_count, received_at=excluded.received_at
            """, (portal_id, vm_count, now))
        return True

    def report(self):
        rows = []
        if self.path.is_file():
            with sqlite3.connect(self.path.resolve().as_uri() + "?mode=ro", uri=True, timeout=5) as db:
                rows = db.execute(
                    "SELECT portal_id, vm_count FROM portal_usage WHERE received_at >= ? ORDER BY portal_id",
                    (int(time.time()) - RETENTION_SECONDS,),
                ).fetchall()
        return {
            "portal_count": len(rows),
            "vm_count": sum(count for _, count in rows),
            "portals": [{"portal_id": identifier, "vm_count": count} for identifier, count in rows],
        }


def parse_usage(data):
    report = json.loads(data)
    if not isinstance(report, dict) or set(report) != {"portal_id", "vm_count"}:
        raise ValueError("unexpected report keys")
    identifier = report["portal_id"]
    if not isinstance(identifier, str):
        raise ValueError("invalid portal ID")
    parsed = UUID(identifier)
    if parsed.version != 4 or str(parsed) != identifier:
        raise ValueError("invalid portal ID")
    count = report["vm_count"]
    if type(count) is not int or not 0 <= count <= 1_000_000:
        raise ValueError("invalid VM count")
    return identifier, count


class UsageRequest(BaseHTTPRequestHandler):
    timeout = 5
    server_version = "Linux-Guardian-Telemetry"
    sys_version = ""

    def log_message(self, format, *args):
        # Request logs would capture client IP addresses.
        pass

    def finish_with(self, code):
        self.send_response(code)
        self.send_header("Cache-Control", "no-store")
        self.end_headers()

    def do_POST(self):
        if self.path != "/linux-guardian/telemetry/v1":
            return self.finish_with(404)
        if self.server.authorization is not None:
            auth = self.headers.get("Authorization", "").encode("latin-1")
            if not hmac.compare_digest(auth, self.server.authorization):
                return self.finish_with(401)
        if self.headers.get_content_type() != "application/json":
            return self.finish_with(415)
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if not 0 < length <= MAX_REQUEST_BYTES:
                return self.finish_with(413)
            identifier, count = parse_usage(self.rfile.read(length))
        except (ValueError, OSError):
            return self.finish_with(400)
        try:
            saved = self.server.store.save(identifier, count)
        except sqlite3.Error:
            return self.finish_with(503)
        self.finish_with(204 if saved else 503)


def format_report(report):
    lines = [f"Portaale: {report['portal_count']} | VM-e: {report['vm_count']}"]
    portals = report["portals"]
    labels = [f"{UUID(portal['portal_id']).int % 100_000:05d}" for portal in portals]
    label_counts = Counter(labels)
    for portal, label in zip(portals, labels):
        # A short label is for display only. Fall back to the full ID on collisions.
        if label_counts[label] > 1:
            label = portal["portal_id"]
        lines.append(f"Portaal {label}: {portal['vm_count']}")
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database", required=True, type=Path)
    commands = parser.add_subparsers(dest="command", required=True)
    serve = commands.add_parser("serve")
    serve.add_argument("--port", type=int, default=8816)
    serve.add_argument("--token-file", type=Path)
    report = commands.add_parser("report")
    report.add_argument("--format", choices=("json", "text"), default="json")
    args = parser.parse_args()

    store = UsageStore(args.database)
    if args.command == "report":
        snapshot = store.report()
        print(format_report(snapshot) if args.format == "text" else json.dumps(snapshot, indent=2))
        return
    authorization = None
    if args.token_file is not None:
        token = args.token_file.read_bytes().strip()
        if not token:
            parser.error("receiver token file must contain a token")
        authorization = b"Bearer " + token
    with HTTPServer(("127.0.0.1", args.port), UsageRequest) as server:
        server.store = store
        server.authorization = authorization
        server.serve_forever()


if __name__ == "__main__":
    main()
