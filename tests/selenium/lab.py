"""One disposable, offline Linux Guardian deployment per Selenium run."""
import base64
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
import ipaddress
import json
import os
from pathlib import Path
import secrets
import signal
import ssl
import subprocess
import sys
import tempfile
import time
from urllib.request import urlopen


def run(*cmd, data=None, check=True, timeout=100):
    result = subprocess.run(cmd, input=data, stdout=subprocess.PIPE, timeout=timeout)
    if check and result.returncode:
        raise RuntimeError(f"{cmd[0]} {cmd[1]} exited with {result.returncode}")
    return result.stdout.decode().strip()


def wait_for(check, description, timeout=100):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            if check():
                return
        except OSError:
            pass
        time.sleep(1)
    raise RuntimeError(f"Timed out waiting for {description}")


VIRSH = ("virsh", "-c", "qemu:///system")


def guest(stack, root, bridge, name, ip, prefix, base):
    disk, seed = root / f"{name}.qcow2", root / f"{name}.iso"
    mac = "52:54:00:" + secrets.token_bytes(3).hex(":")
    info = json.loads(run("qemu-img", "info", "--output=json", base))
    if info["format"] != "qcow2" or "backing-filename" in info:
        raise ValueError("Use a clean standalone qcow2 cloud image")
    run("cp", "--reflink=auto", base, disk)
    if info["virtual-size"] < 16 * 1024**3:
        run("qemu-img", "resize", "-f", "qcow2", disk, "16G")
    network, meta, config = (root / f"{name}.{ext}" for ext in ("net", "meta", "cfg"))
    network.write_text(json.dumps({"version": 2, "ethernets": {"ens3": {
        "match": {"macaddress": mac}, "set-name": "ens3", "dhcp4": False,
        "addresses": [f"{ip}/{prefix}"]}}}))
    meta.write_text(json.dumps({"instance-id": name, "local-hostname": name}))
    config.write_text("#cloud-config\n" + json.dumps({
        "ssh_pwauth": False, "disable_root": True, "package_update": False,
        "users": [{"name": user, "shell": "/bin/bash", "lock_passwd": True,
                   "ssh_authorized_keys": [(root / "private" / f"{user}.pub").read_text().strip()],
                   **({"sudo": "ALL=(ALL) NOPASSWD:ALL"} if user == "guardianqa" else {})}
                  for user in ("guardianqa", "playbookqa")],
    }))
    run("cloud-localds", "--network-config", network, seed, config, meta)
    xml = root / f"{name}.xml"
    firmware = " firmware='efi'" if name.endswith("rpm") else ""
    loader = "<loader stateless='yes'/>" if firmware else ""
    xml.write_text(f"""<domain type='kvm'><name>{name}</name><memory unit='MiB'>{1536 if name.endswith("rpm") else 768}</memory>
      <vcpu>1</vcpu><os{firmware}>{loader}<type arch='x86_64' machine='q35'>hvm</type></os>
      <features><acpi/><apic/></features><cpu mode='host-passthrough'/>
      <devices><video><model type='vga'/></video>
        <disk type='file' device='disk'><driver name='qemu' type='qcow2'/>
          <source file='{disk}'/><target dev='vda' bus='virtio'/></disk>
        <disk type='file' device='cdrom'><driver name='qemu' type='raw'/>
          <source file='{seed}'/><target dev='sda' bus='sata'/><readonly/></disk>
        <interface type='bridge'><mac address='{mac}'/><source bridge='{bridge}'/>
          <model type='virtio'/></interface>
        <rng model="virtio"><backend model="random">/dev/urandom</backend></rng>
        <serial type="pty"><target port="0"/></serial>
      </devices></domain>""")
    run(*VIRSH, "create", xml)
    stack.callback(run, *VIRSH, "destroy", name)
    print("Started", name, ip, flush=True)


def ssh_args(key, known, destination, *, first=False):
    return ["ssh", "-F", "/dev/null", "-i", str(key), "-oIdentitiesOnly=yes", "-oBatchMode=yes",
            "-oConnectTimeout=5", "-oStrictHostKeyChecking=" + ("accept-new" if first else "yes"),
            f"-oUserKnownHostsFile={known}", "-oGlobalKnownHostsFile=/dev/null", "--", destination]


def connect(private, ip):
    ssh = ssh_args(private / "guardianqa", private / "known_hosts", "guardianqa@" + ip, first=True)
    def ready():
        return subprocess.run(ssh + ["true"], capture_output=True, timeout=12).returncode == 0
    wait_for(ready, "cloud-init SSH on " + ip, timeout=160)
    print("Connected", ip, run(*ssh, "hostname -I; grep PRETTY /etc/os-release; command -v ufw || true"), flush=True)
    return ssh


@contextmanager
def machines():
    with ExitStack() as stack:
        root = Path(stack.enter_context(tempfile.TemporaryDirectory(dir="/var/tmp", prefix="guardian-qa-")))
        root.chmod(0o711)
        private = root / "private"
        private.mkdir(mode=0o700)
        for user in ("guardianqa", "playbookqa"):
            run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", private / user)
        bridge = "gqa" + secrets.token_hex(5)
        network = run("docker", "network", "create", "--internal", "--driver", "bridge",
                      "--opt", "com.docker.network.bridge.name=" + bridge, bridge)
        stack.callback(run, "docker", "network", "rm", network)
        subnet = ipaddress.ip_network(run("docker", "network", "inspect", "-f",
                                         "{{(index .IPAM.Config 0).Subnet}}", network))
        if not subnet.is_private or subnet.num_addresses < 128:
            raise RuntimeError("Need a private Docker subnet of at least /25")
        ips = [str(subnet[i]) for i in (111, 112, 113)]
        ubuntu = os.environ["GUARDIAN_UI_UBUNTU_IMAGE"]
        for ip, system, base in zip(ips, ("portal", "slave", "rpm"), (ubuntu, ubuntu, os.environ["GUARDIAN_UI_RPM_IMAGE"])):
            guest(stack, root, bridge, f"{bridge}-{system}", ip, subnet.prefixlen, base)
        yield stack, private, bridge, ips


def docker_ip(container):
    return run("docker", "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", container)


def issue(private, ip):
    key, cert = private / f"{ip}.key", private / f"{ip}.crt"
    request = private / f"{ip}.csr"
    extensions = private / f"{ip}.ext"
    extensions.write_text(f"subjectAltName=IP:{ip}\nextendedKeyUsage=serverAuth\n")
    run("openssl", "req", "-new", "-nodes", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
        "-subj", f"/CN={ip}", "-keyout", key, "-out", request)
    run("openssl", "x509", "-req", "-in", request, "-CA", private / "ca.crt", "-CAkey", private / "ca.key",
        "-set_serial", str(secrets.randbits(128)), "-days", "1", "-out", cert, "-extfile", extensions)
    return cert.read_bytes(), key.read_bytes()


def install_agent(private, ip, address, token, terminal):
    ssh = connect(private, ip)
    cert, key = issue(private, ip)
    run(*ssh, "sudo -n install -d -m 700 /var/lib/fleet-agent")
    def put(path, data, mode="600"):
        run(*ssh, f"sudo -n sh -c 'umask 077; cat > {path} && chmod {mode} {path}'", data=data)
    put("/usr/local/bin/fleet-agent", (private / "agent").read_bytes(), "755")
    put("/etc/qa.crt", (private / "ca.crt").read_bytes())
    put("/etc/terminal.crt", cert)
    put("/etc/terminal.key", key)
    put("/etc/qa-agent", f"""FLEET_SERVER_URL=https://{address}:8000
SSL_CERT_FILE=/etc/qa.crt
FLEET_AGENT_ID=qa-{ip.replace('.', '-')}
FLEET_AGENT_TOKEN={token}
FLEET_TERMINAL_TOKEN={terminal}
FLEET_TERMINAL_LISTEN={ip}:18080
FLEET_TERMINAL_TLS_CERT=/etc/terminal.crt
FLEET_TERMINAL_TLS_KEY=/etc/terminal.key
""".encode())
    run(*ssh, "sudo -n bash -se", data=b"""
if command -v apt-get >/dev/null; then
    # Exercise apt without fetching packages from the internet.
    systemctl stop apt-daily.timer apt-daily-upgrade.timer
    mkdir /etc/apt/sources.backup /opt/qa-repo
    find /etc/apt/sources.list.d -type f -exec mv -t /etc/apt/sources.backup {} +
    touch /opt/qa-repo/Packages
    echo 'deb [trusted=yes] file:/opt/qa-repo ./' >/etc/apt/sources.list
elif command -v dnf >/dev/null; then
    mkdir /etc/yum.repos.backup
    find /etc/yum.repos.d -name '*.repo' -exec mv -t /etc/yum.repos.backup {} +
fi
systemd-run --unit=qa-agent --property=EnvironmentFile=/etc/qa-agent /usr/local/bin/fleet-agent
""")


def start(stack, bridge, image, settings, *args, options=()):
    env = [flag for key in settings for flag in ("-e", key)]
    # Only give Docker the names on its command line.
    container = subprocess.check_output(
        ["docker", "run", "--rm", "-d", "--pull", "never", "--network", bridge,
         "--label", f"guardian.selenium={bridge}", *options, *env, image, *args],
        env={**os.environ, **settings}, text=True, timeout=30).strip()
    stack.callback(run, "docker", "rm", "-f", container)
    return container


PLAYBOOK = b"""---
- name: Verify restricted SSH access
  hosts: all
  gather_facts: false
  become: false
  tasks:
    - ansible.builtin.ping:
    - ansible.builtin.command: id -un
      register: account
      changed_when: false
    - ansible.builtin.assert:
        that: account.stdout == 'playbookqa'
"""


@contextmanager
def laboratory():
    image = run("docker", "image", "inspect", "--format", "{{.Id}}", os.environ["GUARDIAN_UI_IMAGE"])
    print("Isolated Selenium deployment", image, flush=True)
    with machines() as (stack, private, bridge, ips):
        db_password = secrets.token_hex(28)
        db = start(stack, bridge, "postgres:16", {"POSTGRES_PASSWORD": db_password, "POSTGRES_DB": "selenium"},
                   options=("--tmpfs", "/var/lib/postgresql/data:rw"))
        run("openssl", "req", "-x509", "-nodes", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
            "-days", "1", "-subj", f"/CN={bridge}", "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-keyout", private / "ca.key", "-out", private / "ca.crt")
        token, terminal, password = (secrets.token_urlsafe(32) for _ in range(3))
        shared = dict(DATABASE_URL=f"postgresql+psycopg://postgres:{db_password}@{docker_ip(db)}:5432/selenium",
                      FLEET_TELEMETRY_ENABLED="false", CVE_SYNC_ENABLED="true", CVE_SYNC_INITIAL_DELAY_SECONDS="7200")
        settings = dict(shared, CVE_SYNC_EXTERNAL="true", SERVER_BIND_HOST="0.0.0.0",
                        BOOTSTRAP_PASSWORD=secrets.token_urlsafe(32), DB_AUTO_CREATE_TABLES="false",
                        MFA_ENCRYPTION_KEY=base64.urlsafe_b64encode(secrets.token_bytes(32)).decode(),
                        UI_COOKIE_SECURE="true", AGENT_SHARED_TOKEN=token, AGENT_TERMINAL_TOKEN=terminal,
                        AGENT_TERMINAL_SCHEME="wss", AGENT_TERMINAL_TLS_CA_B64=base64.b64encode(
                            (private / "ca.crt").read_bytes()).decode(),
                        ANSIBLE_DIR="/tmp/ansible", ANSIBLE_LOG_DIR="/tmp/logs", ANSIBLE_SSH_USER="playbookqa",
                        ANSIBLE_PRIVATE_KEY_FILE="/home/fleet/.ssh/id_ed25519", SELENIUM_LAB=bridge)
        server = start(stack, bridge, image, settings, "sleep", "55m")
        address = docker_ip(server)
        url = f"https://{address}:8000"
        print("Private portal", url, "telemetry disabled", flush=True)
        cert, key = issue(private, address)
        execute = ("docker", "exec", "-i", server)
        run("docker", "cp", server + ":/app/enrollment-agents/fleet-agent-amd64", private / "agent")
        run(*execute, "mkdir", "-m", "700", "/tmp/ansible", "/home/fleet/.ssh")
        def put(path, data):
            run(*execute, "sh", "-ec", "umask 077; cat > " + path, data=data)
        put("/tmp/server.crt", cert)
        put("/tmp/server.key", key)
        put("/home/fleet/.ssh/id_ed25519", (private / "playbookqa").read_bytes())
        put("/tmp/ansible/host_access_check.yml", PLAYBOOK)
        run(*execute, "python", "-m", "app.wait_for_db")
        run(*execute, "sh", "-ec", "alembic upgrade head >/tmp/migration.log 2>&1")
        totp = base64.b32encode(secrets.token_bytes(20)).decode()
        (private / "totp").write_text(totp)
        run(*execute, "python", "-c", """
from datetime import datetime, timezone
from app.db import SessionLocal
from app.models import AppUser
from app.routers.auth import pwd_context
from app.services.mfa import encrypt_secret
with SessionLocal.begin() as db:
    db.add(AppUser(username="lab-admin", role="admin", password_hash=pwd_context.hash(input()),
                   mfa_enabled=True, totp_secret_enc=encrypt_secret(input()),
                   mfa_enrolled_at=datetime.now(timezone.utc)))
""", data=f"{password}\n{totp}\n".encode())
        run("docker", "exec", "-d", server, "sh", "-c",
            "exec uvicorn app.main:app --host 0.0.0.0 --port 8000 --ssl-certfile /tmp/server.crt "
            "--ssl-keyfile /tmp/server.key >/tmp/server.log 2>&1")
        ctx = ssl.create_default_context(cafile=str(private / "ca.crt"))
        def healthy():
            with urlopen(url + "/health", context=ctx, timeout=2) as response:
                return response.status == 200
        wait_for(healthy, "lab HTTPS", 35)
        start(stack, bridge, image, shared, "python", "-m", "app.feed_worker", options=("--cpus", "0.5"))
        with ThreadPoolExecutor(3) as pool:
            list(pool.map(lambda ip: install_agent(private, ip, address, token, terminal), ips))
        put("/home/fleet/.ssh/known_hosts", (private / "known_hosts").read_bytes())
        def registered():
            return run("docker", "exec", db, "psql", "-U", "postgres", "-d", "selenium", "-Atc",
                       "select count(*) from hosts where last_seen is not null") == "3"
        wait_for(registered, "three lab agents", 65)
        print("3 lab agents connected", flush=True)
        yield dict(URL=url, USER="lab-admin", PASSWORD=password, LOGIN="local", HOST_IP=ips[1],
                   ACCESS_HOSTS=",".join("guardianqa@" + ip for ip in ips), FIXTURE_SSH="guardianqa@" + ips[1],
                   CA=str(private / "ca.crt"), TOTP_FILE=str(private / "totp"), LAB_SERVER=server,
                   LAB_NETWORK=bridge, LAB_KEY=str(private / "guardianqa"), LAB_IMAGE=image,
                   ANSIBLE_CHECK_PLAYBOOK="host_access_check.yml")


def main():
    os.umask(0o077)
    for sig in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(sig, lambda *_: sys.exit(1))
    # Never inherit deployment targets, passwords or credentials into pytest.
    keep = {"GUARDIAN_UI_" + key for key in ("IMAGE", "UBUNTU_IMAGE", "RPM_IMAGE",
                                            "BROWSER", "DRIVER", "ARTIFACTS")}
    for key in list(os.environ):
        if (key.startswith("GUARDIAN_UI_") and key not in keep) or key in {
            "CREDENTIALS_DIRECTORY", "SSH_AUTH_SOCK", "PYTEST_ADDOPTS"
        }:
            del os.environ[key]
    os.environ["NO_PROXY"] = os.environ["no_proxy"] = "*"
    with laboratory() as values:
        env = {**os.environ, **{"GUARDIAN_UI_" + k: v for k, v in values.items()}}
        report = Path(env["GUARDIAN_UI_ARTIFACTS"])
        (report / "lab.json").write_text(json.dumps({
            "network": values["LAB_NETWORK"], "image": values["LAB_IMAGE"], "url": values["URL"],
            "hosts": values["ACCESS_HOSTS"], "telemetry": False,
        }, indent=2))
        command = [sys.executable, "-m", "pytest", "tests/selenium", "-ra", "-v", "--tb=short",
                   f"--junitxml={report / 'junit.xml'}", *sys.argv[1:]]
        status = subprocess.run(command, env=env).returncode
    print("Selenium lab removed.", flush=True)
    return status


if __name__ == "__main__":
    sys.exit(main())
