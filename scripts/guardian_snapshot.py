"""Management-plane snapshot adapters. Only local configuration chooses the resource."""
import re
import subprocess
import time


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
    if config["backend"] == "libvirt":
        # A running VM snapshot includes RAM and the old guest clock. Require a working QGA clock.
        domain = ["virsh", "-c", "qemu:///system", "domtime", config["resource"]]
        if action == "create":
            subprocess.run([*domain, "--now"], check=True, timeout=15)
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

    # Pausing a guest for a full memory snapshot can also leave its clock behind.
    if config["backend"] == "libvirt" and action in ("create", "restore"):
        for _ in range(12):
            try:
                subprocess.run([*domain, "--now"], check=True, timeout=10)
                guest = subprocess.check_output(domain, text=True, timeout=10)
                if abs(int(guest.split()[-1]) - time.time()) < 5:
                    return
            except (subprocess.SubprocessError, ValueError):
                pass
            time.sleep(2)
        raise TimeoutError("Guest clock not synchronized")
