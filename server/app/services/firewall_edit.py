"""Lossless subset of the agent's firewall listing that the rule form can edit."""
from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from typing import Literal

from fastapi import HTTPException
from pydantic import BaseModel, Field, field_validator, model_validator


class RuleFields(BaseModel, extra="forbid"):
    action: Literal["allow", "deny"]
    port: int = Field(default=0, ge=0, le=65535, strict=True)
    protocol: Literal["tcp", "udp"] = "tcp"
    service: str = Field(default="", max_length=64, pattern=r"^([a-zA-Z][a-zA-Z0-9._-]*)?$")
    source: str = Field(max_length=128)

    @field_validator("source")
    @classmethod
    def normalize_source(cls, value):
        if not value:
            return ""
        if "%" in value:
            raise ValueError("Scoped addresses are unsupported")
        net = ipaddress.ip_network(value, strict=True)
        return str(net.network_address) if net.prefixlen == net.max_prefixlen else str(net)

    @model_validator(mode="after")
    def check_target(self):
        if bool(self.port) == bool(self.service) or (self.service and self.protocol != "tcp"):
            raise ValueError("Specify a single port and protocol or a profile")
        return self


class RuleEdit(BaseModel, extra="forbid"):
    key: str = Field(pattern=r"^[a-f0-9]{64}$")
    replacement: RuleFields


def _parse_ufw(raw, rule_id, active):
    if not rule_id:
        return None
    if active:
        # Only inbound rules without interface, destination, comment or logging options.
        match = re.fullmatch(
            r"\[\s*(\d+)\]\s+(\S+)( \(v6\))?\s+(ALLOW|DENY) IN\s+(\S+)( \(v6\))?", raw
        )
        if not match or match[1] != rule_id:
            return None
        _, target, v6, action, source, _ = match.groups()
        if source == "Anywhere":
            source = "::/0" if v6 else "0.0.0.0/0"
        elif v6 and ":" not in source:
            return None
    else:
        match = re.fullmatch(
            r"ufw (allow|deny) (?:(\S+)|from (\S+) to any (?:port (\d+) proto (tcp|udp)|app (\S+)))", raw
        )
        if not match or not rule_id.startswith("saved:"):
            return None
        action, short, source, port, proto, profile = match.groups()
        target = short or profile or f"{port}/{proto}"
    return _target(target, action.lower(), source or "")


def _target(target, action, source):
    port = re.fullmatch(r"(\d+)/(tcp|udp)", target)
    if port:
        return RuleFields(action=action, source=source, port=int(port[1]), protocol=port[2])
    return RuleFields(action=action, source=source, service=target)


def _parse_firewalld(raw, rule):
    if rule.get("service") == raw or re.fullmatch(r"\d+/(tcp|udp)", raw):
        return _target(raw, "allow", "")
    match = re.fullmatch(
        r'rule (?:family="(ipv[46])" source address="([^"]+)" )?'
        r'(?:port port="(\d+)" protocol="(tcp|udp)"|service name="([^"]+)") (accept|reject)', raw
    )
    if not match:
        return None
    family, source, port, proto, service, verdict = match.groups()
    if source and family != f"ipv{ipaddress.ip_network(source).version}":
        return None
    return _target(service or f"{port}/{proto}", "allow" if verdict == "accept" else "deny", source or "")


def describe_rules(data):
    """Derive editable fields from agent output, never trust submitted command text."""
    if not isinstance(data, dict) or not isinstance(data.get("rules"), list):
        return data
    backend, status, zone = data.get("backend"), data.get("status"), data.get("zone") or ""
    for rule in data["rules"]:
        if not isinstance(rule, dict):
            continue
        rule.pop("edit", None)
        raw, rule_id, scope = rule.get("raw"), rule.get("id", ""), rule.get("scope", "")
        if not isinstance(raw, str) or not raw or len(raw) > 4096:
            continue
        fields = None
        try:
            if backend == "ufw" and status in ("active", "inactive"):
                fields = _parse_ufw(raw, rule_id, status == "active")
            elif backend == "firewalld" and zone and (status, scope) in (
                ("running", "runtime + saved"), ("inactive", "saved")
            ):
                fields = _parse_firewalld(raw, rule)
        except (ValueError, TypeError):
            continue
        if fields:
            identity = json.dumps([backend, status, zone, scope, rule_id, raw]).encode()
            rule["edit"] = {"key": hashlib.sha256(identity).hexdigest(), **fields.model_dump()}
    return data


def _matches(data, fields):
    return [r for r in data["rules"] if r.get("edit") and
            all(r["edit"][key] == value for key, value in fields.items())]


async def replace_rule(edit, scan, apply):
    """Only retire the original after a fresh scan confirms its replacement."""
    before = await scan()
    originals = _matches(before, {"key": edit.key})
    if len(originals) != 1:
        raise HTTPException(409, "Rule changed or no longer editable. Scan again.")
    original = originals[0]["edit"]
    old_fields = {k: v for k, v in original.items() if k != "key"}
    if len(_matches(before, old_fields)) != 1:
        raise HTTPException(409, "Duplicate rules cannot be edited safely.")
    new = edit.replacement.model_dump()
    if bool(original["service"]) != bool(new["service"]):
        raise HTTPException(400, "Keep the original rule type.")
    if before["backend"] == "ufw" and before["status"] == "active":
        if not new["source"] or ipaddress.ip_network(new["source"]).version != ipaddress.ip_network(original["source"]).version:
            raise HTTPException(400, "Keep the address family of this UFW rule. Use a separate rule for another family.")
    target = {key: value for key, value in new.items() if key != "action"}
    if _matches(before, new) or any(row["edit"]["key"] != edit.key for row in _matches(before, target)):
        raise HTTPException(409, "This target already has a rule. No changes made.")

    async def verify():
        current = await scan()
        if (any(before.get(k) != current.get(k) for k in ("backend", "zone", "status"))
                or len(_matches(current, new)) != 1):
            raise HTTPException(409, "Could not verify the replacement in the same firewall and zone.")
        return current

    try:
        await apply(new["action"], target)
        current = await verify()
        # UFW can change a verdict in place. Adding IPv4 may renumber IPv6.
        old = _matches(current, old_fields)
        if len(old) == 1 and old[0]["edit"]["key"] == edit.key:
            await apply("delete-rules", {
                "backend": current["backend"], "id": old[0].get("id", ""),
                "zone": current.get("zone") or "", "raw": old[0]["raw"],
            })
            current = await verify()
        if _matches(current, old_fields):
            raise HTTPException(409, "The original rule may still be present.")
    except HTTPException as error:
        raise HTTPException(error.status_code, f"{error.detail} Changes may be partial. Scan again before retrying.") from error
