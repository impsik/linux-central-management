"""Authenticated, bounded-memory local backups. Never extract unauthenticated bytes."""
from pathlib import Path
import json
import os
import re
import secrets
import shutil
import stat
import tarfile
import tempfile

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

KEY = Path("/etc/linux-guardian/recovery/key")
MAGIC = b"GUARDIAN-BACKUP-1\n"
BLOCK = 1024 * 1024


def key(create=False):
    if create:
        KEY.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        if not KEY.exists():
            with tempfile.NamedTemporaryFile(dir=KEY.parent) as tmp:
                tmp.write(secrets.token_bytes(32))
                tmp.flush()
                os.fsync(tmp.fileno())
                try:
                    os.link(tmp.name, KEY)
                except FileExistsError:
                    pass
    for p in (KEY.parent, KEY):
        info = p.lstat()
        if info.st_uid != os.geteuid() or info.st_mode & 0o077 or stat.S_ISLNK(info.st_mode):
            raise PermissionError(f"Unsafe recovery key permissions: {p}")
    return KEY.read_bytes()


def seal(directory, target):
    nonce = secrets.token_bytes(12)
    cipher = Cipher(algorithms.AES(key(True)), modes.GCM(nonce)).encryptor()
    cipher.authenticate_additional_data(MAGIC)
    with target.open("xb") as dst:
        dst.write(MAGIC + nonce)

        class Writer:
            def write(self, data):
                dst.write(cipher.update(data))
                return len(data)

        with tarfile.open(fileobj=Writer(), mode="w|", bufsize=BLOCK) as archive:
            for src in directory.iterdir():
                if not src.is_file() or src.is_symlink():
                    raise ValueError("Only regular backup files are permitted")
                archive.add(src, arcname=src.name)
        dst.write(cipher.finalize() + cipher.tag)
        dst.flush()
        os.fsync(dst.fileno())


def unseal(source, directory):
    directory.mkdir(mode=0o700)
    with source.open("rb") as src, tempfile.TemporaryFile(dir=directory) as clear:
        if src.read(len(MAGIC)) != MAGIC:
            raise ValueError("Unknown backup format")
        nonce = src.read(12)
        length = src.seek(-16, 2) - len(MAGIC) - 12
        if length <= 0:
            raise ValueError("Incomplete backup")
        cipher = Cipher(algorithms.AES(key()), modes.GCM(nonce, src.read(16))).decryptor()
        cipher.authenticate_additional_data(MAGIC)
        src.seek(len(MAGIC) + 12)
        while length:
            block = src.read(min(BLOCK, length))
            if not block:
                raise ValueError("Incomplete backup")
            clear.write(cipher.update(block))
            length -= len(block)
        clear.write(cipher.finalize())
        clear.seek(0)
        with tarfile.open(fileobj=clear, mode="r:") as archive:
            for entry in archive:
                if not entry.isfile() or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]*", entry.name):
                    raise ValueError("Invalid archive entry")
                with archive.extractfile(entry) as data, (directory / entry.name).open("xb") as dest:
                    shutil.copyfileobj(data, dest)
    return json.loads((directory / "manifest.json").read_text())
