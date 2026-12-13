"""Small, bounded, offline-verifiable evidence bundles. No raw action payloads."""
from datetime import datetime
import hashlib
from io import BytesIO
import json
from zipfile import ZipFile, ZIP_DEFLATED

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import HTTPException
from sqlalchemy import select

from ..models import AuditEvent, OIDCAuthEvent
from ..version import APP_VERSION
from .baseline import overview, utc
from .enrollment import enrollment_path


def canonical(obj):
    def as_time(value):
        if isinstance(value, datetime):
            return utc(value).isoformat()
        raise TypeError("Unexpected value in export")
    return json.dumps(obj, sort_keys=True, default=as_time, separators=(",", ":"), allow_nan=False).encode()


def events(db, start, end):
    rows = []
    for model in (AuditEvent, OIDCAuthEvent):
        query = select(model).where(model.created_at >= start, model.created_at < end).order_by(
            model.created_at, model.id).limit(10001)
        for event in db.scalars(query):
            if len(rows) == 10000:
                raise HTTPException(413, "More than 10,000 audit events. Select a shorter period.")
            row = dict(id=str(event.id), at=utc(event.created_at), source=model.__tablename__)
            if model is AuditEvent:
                row.update(actor=event.actor_username, action=event.action, role=event.actor_role,
                           target=event.target_id, target_type=event.target_type, name=event.target_name)
                if event.action.startswith("baseline.exception."):
                    row["exception"] = {k: event.meta.get(k) for k in ("reason", "control", "until")}
            else:
                row.update(actor=event.username, action=f"oidc.{event.stage}", target=event.correlation_id,
                           target_type="auth", status=event.status)
            rows.append(row)
    rows.sort(key=lambda row: (row["at"], row["id"]))
    return b"".join(canonical(row) + b"\n" for row in rows)


def bundle(db, user, start, end, now, audit):
    try:
        private = serialization.load_pem_private_key(enrollment_path("evidence-signing.key").read_bytes(), None)
        if not isinstance(private, Ed25519PrivateKey):
            raise ValueError()
    except (OSError, ValueError, TypeError):
        raise HTTPException(503, "Configure the dedicated audit signing key first") from None
    files = {"audit.jsonl": audit, "baseline.json": canonical(overview(db, user, now))}
    manifest = canonical(dict(format="guardian-evidence-v1", version=APP_VERSION, generated_at=now,
                              audit_from=start, audit_until=end, events=audit.count(b"\n"),
                              sha256={k: hashlib.sha256(v).hexdigest() for k, v in files.items()}))
    output = BytesIO()
    with ZipFile(output, "w", ZIP_DEFLATED) as archive:
        archive.writestr("manifest.json", manifest)
        archive.writestr("manifest.sig", private.sign(manifest))
        for name, data in files.items():
            archive.writestr(name, data)
    return output.getvalue()
