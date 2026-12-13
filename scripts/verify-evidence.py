"""Verify an evidence archive with an independently obtained Guardian public key."""
import argparse
import hashlib
import json
from pathlib import Path
from zipfile import BadZipFile, ZipFile

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


def verify(filename, trusted_key):
    key = serialization.load_pem_public_key(trusted_key.read_bytes())
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError("Invalid key")
    with ZipFile(filename) as archive:
        data = {"baseline.json", "audit.jsonl"}
        if sorted(archive.namelist()) != sorted(data | {"manifest.json", "manifest.sig"}):
            raise ValueError("Unexpected files")
        if any(f.file_size > 64*1024*1024 for f in archive.infolist()):
            raise ValueError("Excessive file size")
        manifest = archive.read("manifest.json")
        key.verify(archive.read("manifest.sig"), manifest)
        claims = json.loads(manifest)
        if claims["format"] != "guardian-evidence-v1" or set(claims["sha256"]) != data:
            raise ValueError("Invalid manifest")
        for name in data:
            if hashlib.sha256(archive.read(name)).hexdigest() != claims["sha256"][name]:
                raise ValueError("Data was modified")
        return claims


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("archive", type=Path)
    cli.add_argument("trusted_public_key", type=Path)
    args = cli.parse_args()
    try:
        result = verify(args.archive, args.trusted_public_key)
    except (InvalidSignature, ValueError, OSError, BadZipFile, KeyError, TypeError, RuntimeError):
        cli.exit(1, "Evidence verification failed\n")
    print("Verified", result["generated_at"], result["events"], "events")
