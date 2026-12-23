import base64
from contextlib import contextmanager
import hashlib
import hmac
import json
from ipaddress import ip_address, ip_network
import os
from pathlib import Path
import re
import secrets
import shlex
import subprocess
import tempfile
import time
from dataclasses import dataclass
from lab import docker_ip, run, ssh_args

import pytest
from selenium import webdriver
from selenium.common.exceptions import TimeoutException
from selenium.webdriver.chrome.service import Service
from selenium.webdriver.common.by import By
from selenium.webdriver.support import expected_conditions as ec
from selenium.webdriver.support.ui import WebDriverWait


def _access_ssh_targets():
    raw = os.environ.get("GUARDIAN_UI_ACCESS_HOSTS", "").strip()
    targets = {}
    for entry in raw.split(",") if raw else ():
        destination = entry.strip()
        user, _, host = destination.partition("@")
        try:
            ip = str(ip_address(host))
        except ValueError as exc:
            raise pytest.UsageError("GUARDIAN_UI_ACCESS_HOSTS must contain comma-separated user@IP destinations.") from exc
        if not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]*", user) or ip in targets:
            raise pytest.UsageError("GUARDIAN_UI_ACCESS_HOSTS requires valid SSH users and unique host IPs.")
        targets[ip] = destination
    return targets


ACCESS_SSH_TARGETS = _access_ssh_targets()
ANSIBLE_CHECK_PLAYBOOK = "host_access_check.yml"


@dataclass
class Portal:
    browser: webdriver.Chrome
    url: str
    host_ip: str
    downloads: Path | None = None

    def load(self, path="/"):
        self.browser.get(self.url + path)

    def element(self, element_id):
        return self.browser.find_element(By.ID, element_id)

    def wait(self, condition, timeout=20, message=""):
        return WebDriverWait(self.browser, timeout, poll_frequency=0.2).until(condition, message)

    def visible(self, element_id):
        return self.wait(ec.visibility_of_element_located((By.ID, element_id)), message=element_id)

    def click(self, element_id):
        self.wait(ec.element_to_be_clickable((By.ID, element_id)), message=element_id).click()

    def text(self, element_id, expected, timeout=20):
        self.wait(ec.text_to_be_present_in_element((By.ID, element_id), expected), timeout, element_id)

    def enter(self, element_id, value):
        element = self.visible(element_id)
        element.clear()
        element.send_keys(value)

    def nav(self, nav, panel):
        self.click(nav)
        self.visible(panel)

    def host_cell(self, ip):
        query = f'//tbody[@id="hosts-table-body"]//td[contains(@class,"host-col-name")][.//*[normalize-space()="{ip}"]]'
        return self.wait(ec.element_to_be_clickable((By.XPATH, query)), message=f"Host {ip}")

    def host(self):
        self.nav("nav-hosts", "hosts-table-tab")
        # Other fixtures may push the enrolled guest onto a later page.
        self.enter("host-search", self.host_ip)
        self.text("hosts-visible-counter", "1-1 of 1 matching")
        self.host_cell(self.host_ip).click()
        self.text("host-overview-ip", self.host_ip)

    def get(self, path):
        return self.request(path)

    def request(self, path, method="GET"):
        return self.browser.execute_async_script(
            """
            const [path, method, done] = arguments;
            const csrf = document.cookie.split('; ').find(cookie => cookie.startsWith('fleet_csrf='))?.slice(11);
            const headers = method === 'POST' && csrf ? {'X-CSRF-Token': decodeURIComponent(csrf)} : {};
            fetch(path, {method, headers}).then(async response => done({status: response.status, body: await response.json()}))
              .catch(error => done({error: String(error)}));
            """,
            path, method,
        )


@pytest.fixture(scope="session")
def config():
    url = os.environ.get("GUARDIAN_UI_URL", "").rstrip("/")
    username = os.environ.get("GUARDIAN_UI_USER", "")
    password = os.environ.pop("GUARDIAN_UI_PASSWORD", "")
    host_ip = os.environ.get("GUARDIAN_UI_HOST_IP", "")
    server = os.environ.get("GUARDIAN_UI_LAB_SERVER", "")
    network = os.environ.get("GUARDIAN_UI_LAB_NETWORK", "")
    if not re.fullmatch(r"[a-f0-9]{64}", server) or not re.fullmatch("gqa[a-f0-9]{10}", network):
        raise pytest.UsageError("Selenium requires a disposable lab. Use scripts/test-portal-ui.sh.")
    info = json.loads(run("docker", "inspect", server))[0]
    net = json.loads(run("docker", "network", "inspect", network))[0]
    subnet = ip_network(net["IPAM"]["Config"][0]["Subnet"])
    targets = {str(subnet[i]): "guardianqa@" + str(subnet[i]) for i in (111, 112, 113)}
    if (not net["Internal"] or info["Config"]["Labels"].get("guardian.selenium") != network
            or info["HostConfig"]["NetworkMode"] != network or info["Mounts"]
            or info["Image"] != os.environ["GUARDIAN_UI_LAB_IMAGE"]
            or url != f"https://{docker_ip(server)}:8000" or not username or not password
            or ACCESS_SSH_TARGETS != targets or host_ip not in targets
            or os.environ.get("GUARDIAN_UI_FIXTURE_SSH") != targets[host_ip]):
        raise pytest.UsageError("Refusing Selenium targets outside this run's isolated lab.")
    return url, username, password, host_ip


@contextmanager
def brave():
    with tempfile.TemporaryDirectory(prefix="guardian-selenium-") as directory:
        root = Path(directory)
        env = os.environ.copy()
        ca = os.environ.get("GUARDIAN_UI_CA")
        if ca:
            nss = root / ".pki" / "nssdb"
            nss.mkdir(parents=True)
            subprocess.run(["certutil", "-N", "-d", f"sql:{nss}", "--empty-password"], check=True)
            subprocess.run(["certutil", "-A", "-d", f"sql:{nss}", "-n", "Guardian test CA", "-t", "C,,", "-i", ca], check=True)
            env.update(HOME=directory, XDG_CONFIG_HOME=str(root / "config"))
        options = webdriver.ChromeOptions()
        options.binary_location = os.environ.get("GUARDIAN_UI_BROWSER", "/usr/bin/brave-browser")
        options.add_argument("--headless")
        options.add_argument("--window-size=1520,1000")
        options.add_argument(f"--user-data-dir={root / 'profile'}")
        downloads = root / "downloads"
        downloads.mkdir()
        options.add_experimental_option("prefs", {
            "download.default_directory": str(downloads),
            "download.prompt_for_download": False,
            "plugins.always_open_pdf_externally": True,
        })
        options.accept_insecure_certs = False
        # Keep the portal password out of child processes.
        env.pop("GUARDIAN_UI_PASSWORD", None)
        env.pop("GUARDIAN_UI_CONSOLE_PASSWORD", None)
        driver = os.environ.get("GUARDIAN_UI_DRIVER")
        service = Service(executable_path=driver, env=env)
        with webdriver.Chrome(service=service, options=options) as instance:
            instance.set_script_timeout(30)
            yield instance, downloads


@pytest.fixture(scope="session")
def browser(config):
    with brave() as (driver, downloads):
        yield driver, downloads


def prepare_login(page, username, password, backend, path="/login"):
    for attempt in range(3):
        page.load(path)
        try:
            page.wait(ec.element_to_be_clickable((By.ID, "btn")), timeout=10)
            break
        except TimeoutException:
            if attempt == 2:
                pytest.exit("Portal login page did not become available.", returncode=2)
    if backend == "local" and page.element("local-link").is_displayed():
        page.click("local-link")
    else:
        assert backend in ("ad", "local"), "GUARDIAN_UI_LOGIN must be ad or local"
    if backend == "ad":
        assert page.element("login-mode").text == "Active Directory", "Active Directory login is unavailable"
    page.enter("u", username)
    page.enter("p", password)
    return "local-btn" if page.element("local-btn").is_displayed() else "btn"


def verify_session(page):
    try:
        page.visible("nav-hosts")
    except Exception:
        # Do not preserve screenshots or exception text from the credential stage.
        pytest.fail("Portal login failed. Check the configured credentials and login provider.", pytrace=False)
    assert not page.element("mfa-modal").is_displayed(), "The test login requires MFA"
    identity = page.get("/auth/me")
    assert identity.get("status") == 200, "Portal did not create a session"
    return identity["body"]


def totp_code(secret):
    remaining = 30 - time.time() % 30
    if remaining < 5:
        time.sleep(remaining + 0.2)
    key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    counter = int(time.time()) // 30
    digest = hmac.new(key, counter.to_bytes(8, "big"), hashlib.sha1).digest()
    offset = digest[-1] & 15
    number = int.from_bytes(digest[offset:offset + 4], "big") & 0x7fffffff
    return f"{number % 1_000_000:06d}"


def sign_in(page, username, password, backend, path="/login", *, totp_secret=None):
    page.click(prepare_login(page, username, password, backend, path))
    if totp_secret:
        page.wait(lambda driver: driver.execute_script("return window.__mfa !== undefined"))
        mfa = page.browser.execute_script("return window.__mfa")
        if mfa and mfa.get("verify_required"):
            page.visible("mfa-verify-code")
            page.enter("mfa-verify-code", totp_code(totp_secret))
            page.click("mfa-verify")
            page.wait(ec.invisibility_of_element_located((By.ID, "mfa-modal")))
    return verify_session(page)


@pytest.fixture(scope="session")
def portal(browser, config):
    url, username, password, host_ip = config
    driver, downloads = browser
    page = Portal(driver, url, host_ip, downloads)
    totp_file = os.environ.get("GUARDIAN_UI_TOTP_FILE")
    totp_secret = Path(totp_file).read_text().strip() if totp_file else None
    sign_in(page, username, password, os.environ.get("GUARDIAN_UI_LOGIN", "ad"), totp_secret=totp_secret)
    return page


@pytest.fixture
def page(portal):
    portal.load()
    portal.visible("nav-hosts")
    return portal


@pytest.fixture(scope="session")
def lab_server(config):
    return os.environ["GUARDIAN_UI_LAB_SERVER"]


@pytest.fixture(scope="module")
def role_totp_secrets():
    return {role: base64.b32encode(secrets.token_bytes(20)).decode() for role in ("admin", "operator")}


@pytest.fixture(scope="module")
def portal_fixtures(lab_server, role_totp_secrets):
    script = Path(__file__).with_name("portal_fixtures.py").read_text()
    command = ["docker", "exec", "-i", lab_server, "python", "-c", script]
    prefix = "gqa-" + secrets.token_hex(6)
    passwords = {role: secrets.token_urlsafe(32) for role in ("admin", "operator", "readonly")}

    def apply(action, **values):
        # Keep temporary credentials out of process arguments and pytest failure reports.
        data = json.dumps({"lab": os.environ["GUARDIAN_UI_LAB_NETWORK"], "prefix": prefix, "action": action, **values})
        subprocess.run(command, input=data, text=True, check=True, timeout=30)

    apply("seed", passwords=passwords, totp_secrets=role_totp_secrets)
    try:
        yield prefix, passwords, apply
    finally:
        apply("remove")


@pytest.fixture
def open_role_portal(config, portal_fixtures, role_totp_secrets):
    url, _, _, host_ip = config
    prefix, passwords, _ = portal_fixtures

    @contextmanager
    def open_portal(role, path="/login"):
        with brave() as (driver, downloads):
            page = Portal(driver, url, host_ip, downloads)
            identity = sign_in(page, f"{prefix}-{role}", passwords[role], "local", path, totp_secret=role_totp_secrets.get(role))
            assert identity["role"] == role
            yield page

    return open_portal


@contextmanager
def temporary_linux_account(ip, target):
    key = Path(os.environ["GUARDIAN_UI_LAB_KEY"])
    ssh = ssh_args(key, key.with_name("known_hosts"), target)
    addresses = subprocess.check_output(ssh + ["hostname -I"], text=True).split()
    assert ip in addresses, f"SSH fixture is not on the expected test host {ip}"
    username = "gqa_" + secrets.token_hex(7)
    password = secrets.token_urlsafe(32)
    name = shlex.quote(username)
    subprocess.run(ssh + [f"sudo -n useradd --no-create-home --shell /bin/bash -- {name}"], check=True)
    try:
        subprocess.run(ssh + ["sudo -n chpasswd"], input=f"{username}:{password}\n", text=True, check=True)
        yield username, password, ssh
    finally:
        deadline = time.monotonic() + 30
        while True:
            removal = subprocess.run(ssh + [f"sudo -n userdel -- {name}"], text=True, capture_output=True)
            if removal.returncode == 0:
                break
            # systemd can keep the per-user service manager alive briefly after logout.
            if removal.returncode != 8 or time.monotonic() >= deadline:
                pytest.fail(f"Could not remove the temporary Linux account {username}: {removal.stderr.strip()}")
            time.sleep(1)


@pytest.fixture
def linux_account(config):
    target = os.environ.get("GUARDIAN_UI_FIXTURE_SSH")
    with temporary_linux_account(config[3], target) as account:
        yield account


@pytest.fixture(scope="session")
def access_host_ips(config):
    return tuple(ACCESS_SSH_TARGETS) or (config[3],)


@pytest.fixture(scope="session")
def ansible_check_playbook():
    return ANSIBLE_CHECK_PLAYBOOK


@pytest.fixture(params=tuple(ACCESS_SSH_TARGETS.items()) or ((None, None),), ids=lambda host: host[0] or "primary")
def console_target(request):
    return request.param


@pytest.fixture
def console_page(page, console_target):
    ip, _ = console_target
    return Portal(page.browser, page.url, ip or page.host_ip, page.downloads)


@pytest.fixture
def console_credentials(config, console_target):
    with temporary_linux_account(*console_target) as (username, password, _):
        yield username, password


@pytest.hookimpl(wrapper=True)
def pytest_runtest_makereport(item, call):
    report = yield
    directory = os.environ.get("GUARDIAN_UI_ARTIFACTS")
    page = item.funcargs.get("page")
    if directory and page and report.failed and report.when == "call":
        path = Path(directory)
        path.mkdir(parents=True, exist_ok=True)
        filename = re.sub(r"[^a-zA-Z0-9_-]", "-", item.name) + ".png"
        # The credential and terminal tests can be reported without capturing input.
        if "login" not in item.name and "console" not in item.name:
            try:
                page.browser.save_screenshot(str(path / filename))
            except Exception as error:
                report.sections.append(("Screenshot", type(error).__name__))
    return report
