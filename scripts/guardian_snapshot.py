"""Management-plane snapshot adapters. Only local configuration chooses the resource."""
import re
import subprocess


def command(config, action, name):
    if not re.fullmatch(r"lg-[0-9a-f]{32}", name) or action not in ("create", "restore", "delete"):
        raise ValueError("Invalid snapshot operation")
    vm = config["resource"]
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_./-]*", vm) or ".." in vm:
        raise ValueError("Invalid resource")
    backend = config["backend"]
    if backend == "libvirt":
        args = {
            "create": ["snapshot-create-as", vm, name, "--atomic"],
            "restore": ["snapshot-revert", vm, name, "--running"],
            "delete": ["snapshot-delete", vm, name],
        }
        return ["virsh", "-c", "qemu:///system", *args[action]]
    if backend == "proxmox" and vm.isdecimal():
        op = {"create": "snapshot", "restore": "rollback", "delete": "delsnapshot"}[action]
        return ["qm", op, vm, name] + (["--start", "1"] if action == "restore" else [])
    if backend == "vsphere":
        op = {"create": "create", "restore": "revert", "delete": "remove"}[action]
        return ["govc", "snapshot." + op, "-vm", vm, name]
    if backend == "zfs":
        op = {"create": "snapshot", "restore": "rollback", "delete": "destroy"}[action]
        return ["zfs", op, vm + "@" + name]
    if backend in ("lvm", "btrfs"):
        # Restoring a volume requires a site-specific unmount, merge/swap and boot sequence.
        return ["/etc/guardian-worker/" + backend, action, vm, name]
    raise ValueError("Unknown snapshot backend")


def snapshot(config, action, name):
    if config.get("workload") != "stateless" or config["backend"] in ("lvm", "btrfs", "zfs"):
        # Require a storage/application-specific freeze, consistency and recovery policy.
        if config.get("application_policy") is not True:
            raise ValueError("Explicit application policy required")
        hook = ["/etc/guardian-worker/application", config["resource"], name]
        subprocess.run([*hook, "before-" + action], check=True, timeout=120)
        try:
            subprocess.run(command(config, action, name), check=True, timeout=600)
        finally:
            subprocess.run([*hook, "after-" + action], check=True, timeout=120)
    else:
        subprocess.run(command(config, action, name), check=True, timeout=600)
