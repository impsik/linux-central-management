from __future__ import annotations

import json
import os
import re
import subprocess
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import HTTPException

from ..config import settings

# Repo root (…/fleet_ubuntu_mvp_full). parents[2] would point to …/server.
BASE_DIR = Path(__file__).resolve().parents[3]

_ansible_setting = getattr(settings, "ansible_dir", "ansible")
ANSIBLE_DIR = (Path(_ansible_setting) if Path(_ansible_setting).is_absolute() else (BASE_DIR / _ansible_setting)).resolve()
_ansible_log_setting = getattr(settings, "ansible_log_dir", "ansible/logs")
ANSIBLE_LOG_DIR = (Path(_ansible_log_setting) if Path(_ansible_log_setting).is_absolute() else (BASE_DIR / _ansible_log_setting)).resolve()
SECRET_VAR = re.compile(r"(?:^|_)(?:password|passwd|passphrase|pass|token|secret|private_key)(?:_|$)", re.IGNORECASE)


def _parse_playbook_prompts(playbook_path: Path) -> list[dict[str, Any]]:
    prompts: list[dict[str, Any]] = []
    try:
        import yaml  # type: ignore

        data = yaml.safe_load(playbook_path.read_text(encoding="utf-8"))
        plays = data if isinstance(data, list) else [data]
        for play in plays:
            if not isinstance(play, dict):
                continue
            vars_prompt = play.get("vars_prompt") or []
            for item in vars_prompt:
                if not isinstance(item, dict):
                    continue
                name = str(item.get("name") or "").strip()
                if not name:
                    continue
                prompt = str(item.get("prompt") or name).strip()
                private = bool(item.get("private", True))
                prompts.append({"name": name, "prompt": prompt, "private": private})
        return prompts
    except Exception:
        pass

    # Very rough fallback parser
    try:
        text = playbook_path.read_text(encoding="utf-8", errors="ignore")
    except Exception:
        return []
    lines = text.splitlines()
    in_block = False
    block_indent = None
    current: dict[str, Any] | None = None
    for line in lines:
        raw = line.rstrip("\n")
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        if stripped.startswith("vars_prompt:"):
            in_block = True
            block_indent = indent
            continue
        if not in_block:
            continue
        if block_indent is not None and indent <= block_indent and not stripped.startswith("-"):
            break
        if stripped.startswith("- "):
            if current:
                prompts.append(current)
            current = {}
            key_val = stripped[2:].split(":", 1)
            if len(key_val) == 2:
                key = key_val[0].strip()
                val = key_val[1].strip().strip('"\'')
                if key:
                    current[key] = val
            continue
        if current is None:
            current = {}
        if ":" in stripped:
            key, val = stripped.split(":", 1)
            key = key.strip()
            val = val.strip().strip('"\'')
            if key:
                if key == "private":
                    current[key] = val.lower() in ("true", "yes", "1")
                else:
                    current[key] = val
    if current:
        prompts.append(current)

    cleaned: list[dict[str, Any]] = []
    for item in prompts:
        name = str(item.get("name") or "").strip()
        if not name:
            continue
        prompt = str(item.get("prompt") or name).strip()
        private = bool(item.get("private", True))
        cleaned.append({"name": name, "prompt": prompt, "private": private})
    return cleaned


def _iter_playbook_files() -> list[Path]:
    if not ANSIBLE_DIR.exists():
        return []

    files: list[Path] = []
    for path in sorted(ANSIBLE_DIR.rglob("*.yml")) + sorted(ANSIBLE_DIR.rglob("*.yaml")):
        if not path.is_file():
            continue
        rel = path.relative_to(ANSIBLE_DIR)
        rel_parts = [p.lower() for p in rel.parts]

        # Skip inventory and common non-playbook locations/files.
        if path.name.lower() in {"inventory.yml", "inventory.yaml", "hosts.yml", "hosts.yaml"}:
            continue
        if any(p in {"group_vars", "host_vars", "roles", ".git"} for p in rel_parts):
            continue

        files.append(path)

    return files



def list_playbooks() -> list[dict[str, Any]]:
    playbooks: list[dict[str, Any]] = []
    for path in _iter_playbook_files():
        rel_name = path.relative_to(ANSIBLE_DIR).as_posix()
        playbooks.append({"name": rel_name, "prompts": _parse_playbook_prompts(path)})
    return playbooks


def _private_var_names(prompts: list[dict[str, Any]], extra_vars: dict[str, Any]) -> set[str]:
    return {p["name"] for p in prompts if p["private"]} | {
        name for name in extra_vars if SECRET_VAR.search(name)
    }


def redact_extra_vars(playbook: str, extra_vars: dict[str, Any] | None) -> dict[str, Any]:
    playbooks = {p["name"]: p for p in list_playbooks()}
    if playbook not in playbooks:
        return {}
    extra_vars = extra_vars or {}
    private_names = _private_var_names(playbooks[playbook]["prompts"], extra_vars)
    return {name: "REDACTED" if name in private_names else value for name, value in extra_vars.items()}


def run_playbook(
    playbook: str,
    agent_ids: list[str],
    extra_vars: dict[str, Any] | None,
    *,
    inventory_hosts: list[str] | None = None,
) -> dict[str, Any]:
    playbooks = {p["name"]: p for p in list_playbooks()}
    if playbook not in playbooks:
        raise HTTPException(404, "Playbook not found")
    if not agent_ids:
        raise HTTPException(400, "agent_ids is required")

    playbook_path = (ANSIBLE_DIR / playbook).resolve()
    try:
        playbook_path.relative_to(ANSIBLE_DIR)
    except Exception:
        raise HTTPException(400, "Invalid playbook path")
    if not playbook_path.exists() or not playbook_path.is_file():
        raise HTTPException(404, "Playbook not found")

    extra_vars = dict(extra_vars or {})

    prompts = playbooks[playbook]["prompts"]
    prompt_names = {p["name"] for p in prompts}
    private_names = _private_var_names(prompts, extra_vars)

    # Auto-fill common target variables based on the selected agents.
    # Legacy playbooks use vars_prompt name "server"; newer ones use "target_hosts".
    # Use resolved targets (inventory hosts) for defaults presented to playbooks.
    inv_hosts = inventory_hosts or agent_ids

    if ("server" in prompt_names) or ("server" in extra_vars):
        extra_vars["server"] = " ".join(inv_hosts)

    # Only set target_hosts if it exists as a prompt and the user didn't provide anything.
    # (If they typed a group like "all" or "web", respect that.)
    if ("target_hosts" in prompt_names) and (not str(extra_vars.get("target_hosts", "")).strip()):
        extra_vars["target_hosts"] = " ".join(inv_hosts)

    inventory = ",".join([h for h in inv_hosts if str(h).strip()]) + ","

    log_dir = ANSIBLE_LOG_DIR
    log_dir_ok = True
    try:
        log_dir.mkdir(parents=True, exist_ok=True)
    except Exception:
        log_dir_ok = False

    slug = re.sub(r"[^a-zA-Z0-9._-]+", "_", Path(playbook).stem).strip("_") or "playbook"
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    import uuid

    run_id = uuid.uuid4().hex[:8]
    log_name = f"{slug}-{timestamp}-{run_id}.log"
    log_path = (log_dir / log_name) if log_dir_ok else None

    ssh_user = (getattr(settings, "ansible_ssh_user", None) or "ubuntu").strip() or "ubuntu"
    key_file = (getattr(settings, "ansible_private_key_file", None) or "").strip() or None

    # Best-effort default key selection inside container
    if not key_file:
        for candidate in (Path.home() / ".ssh" / "id_ed25519", Path.home() / ".ssh" / "id_rsa"):
            try:
                if candidate.is_file():
                    key_file = str(candidate)
                    break
            except Exception:
                pass

    cmd = ["ansible-playbook", str(playbook_path), "-i", inventory, "-u", ssh_user]
    if key_file:
        cmd += ["--private-key", key_file]

    try:
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", suffix=".json") as vars_file:
            json.dump(extra_vars, vars_file)
            vars_file.flush()
            result = subprocess.run(
                [*cmd, "-e", f"@{vars_file.name}"], cwd=str(ANSIBLE_DIR), capture_output=True, text=True, timeout=600
            )
        rc = result.returncode
        stdout = result.stdout
        stderr = result.stderr
    except FileNotFoundError as e:
        rc = 127
        stdout = ""
        stderr = str(e)
    except subprocess.TimeoutExpired:
        rc = 124
        stdout = ""
        stderr = "ansible-playbook timed out"
    except Exception as e:
        rc = 1
        stdout = ""
        stderr = str(e)

    safe_vars = {name: "REDACTED" if name in private_names else value for name, value in extra_vars.items()}
    # no_log protects password tasks. Also redact known inputs if another task
    # or an error echoes them before output reaches the API, database or file.
    secrets = set()
    for name in private_names:
        value = extra_vars.get(name)
        if isinstance(value, str) and value:
            secrets.update((value, json.dumps(value)[1:-1], json.dumps(value, ensure_ascii=False)[1:-1]))
    if secrets:
        pattern = re.compile("|".join(re.escape(value) for value in sorted(secrets, key=len, reverse=True)))
        stdout = pattern.sub("REDACTED", stdout)
        stderr = pattern.sub("REDACTED", stderr)

    log_lines = [
        f"Playbook: {playbook}",
        f"Inventory: {inventory}",
        f"Extra vars: {json.dumps(safe_vars, ensure_ascii=True)}",
        f"Started: {timestamp}",
        f"Return code: {rc}",
        "---- stdout ----",
        stdout or "",
        "---- stderr ----",
        stderr or "",
    ]

    log_written = False
    if log_path is not None:
        try:
            fd = os.open(log_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as log_file:
                log_file.write("\n".join(log_lines))
            log_written = True
        except Exception:
            log_written = False

    return {
        "ok": rc == 0,
        "rc": rc,
        "stdout": stdout,
        "stderr": stderr,
        "log_name": log_name if log_written else None,
        "log_path": str(log_path) if (log_written and log_path is not None) else None,
    }


def list_logs(limit: int = 50) -> list[dict[str, Any]]:
    if limit < 1:
        limit = 1
    if limit > 200:
        limit = 200
    if not ANSIBLE_LOG_DIR.exists():
        return []

    items: list[dict[str, Any]] = []
    for path in ANSIBLE_LOG_DIR.glob("*.log"):
        try:
            stat = path.stat()
        except OSError:
            continue
        items.append({"name": path.name, "mtime": datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc).isoformat(), "size": stat.st_size})
    items.sort(key=lambda x: x["mtime"], reverse=True)
    return items[:limit]


def get_log_file(log_name: str) -> str:
    if not log_name or log_name != Path(log_name).name or "/" in log_name or "\\" in log_name:
        raise HTTPException(400, "Invalid log name")
    log_path = ANSIBLE_LOG_DIR / log_name
    if not log_path.exists():
        raise HTTPException(404, "Log not found")
    return str(log_path)
