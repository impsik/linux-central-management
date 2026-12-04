"""Shared hosts fallback for enrollment and shell installers (stdlib only)."""
import ipaddress
from pathlib import Path
import re


def ensure_master_hosts(hostname, address, root='/'):
    address = str(ipaddress.IPv4Address(address))
    if not hostname or len(hostname) > 253 or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9.-]*', hostname):
        raise ValueError('Invalid Master hostname')
    root = Path(root)
    hosts = root / 'etc/hosts'
    # cloud-init regenerates /etc/hosts on boot when manage_etc_hosts=true.
    # Keep its distro templates in sync without changing cloud-init policy.
    templates = sorted((root / 'etc/cloud/templates').glob('hosts.*.tmpl'))
    for path in [*templates, hosts]:
        lines = []
        for line in path.read_text().splitlines():
            if line.endswith('# fleet-enrollment-master'):
                continue
            content, separator, comment = line.partition('#')
            fields = content.split()
            try:
                ipaddress.ip_address(fields[0])
            except (ValueError, IndexError):
                lines.append(line)
                continue
            aliases = [name for name in fields[1:] if name.lower() != hostname.lower()]
            if aliases == fields[1:]:
                lines.append(line)
            elif aliases:
                lines.append(' '.join([fields[0], *aliases]) + (' #' + comment if separator else ''))
            elif separator:
                lines.append('#' + comment)
        content = '\n'.join(lines) + f'\n{address} {hostname} # fleet-enrollment-master\n'
        if path.read_text() != content:
            path.write_text(content)
