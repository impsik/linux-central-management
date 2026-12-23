import os
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from threading import Barrier

import pytest

from conftest import Portal, brave, prepare_login, verify_session
from isolated_portal import isolated_portal


@contextmanager
def _ad_form(url, host_ip, username, password):
    with brave() as (driver, downloads):
        page = Portal(driver, url, host_ip, downloads)
        button = prepare_login(page, username, password, "ad")
        driver.execute_script("""
                const fetchFromPortal = window.fetch.bind(window);
                const key = 'guardian-test-ad-login';
                const submissions = [];
                sessionStorage.setItem(key, '[]');
                window.fetch = (input, options) => {
                    const url = input instanceof Request ? input.url : input;
                    const method = options?.method ?? (input instanceof Request ? input.method : 'GET');
                    if (method !== 'POST' || new URL(url, location.href).pathname !== '/auth/ad/login') {
                        return fetchFromPortal(input, options);
                    }
                    const submission = { start: performance.timeOrigin + performance.now() };
                    submissions.push(submission);
                    sessionStorage.setItem(key, JSON.stringify(submissions));
                    const record = status => {
                        submission.status = status;
                        submission.end = performance.timeOrigin + performance.now();
                        sessionStorage.setItem(key, JSON.stringify(submissions));
                    };
                    return fetchFromPortal(input, options).then(response => {
                        record(response.status);
                        return response;
                    }, error => {
                        record('network error');
                        throw error;
                    });
                };
        """)
        yield page, button


@pytest.fixture
def fresh_ad_login(config, request):
    url, username, password, host_ip = config
    if os.environ.get("GUARDIAN_UI_LOGIN", "ad") == "ad":
        yield lambda: _ad_form(url, host_ip, username, password)
    else:
        launch = request.getfixturevalue("isolated_ad_portal")
        with launch("success") as fixture_url:
            yield lambda: _ad_form(fixture_url, "127.0.0.1", "selenium-ad", "fixture-user-password")


def _submissions(driver):
    return driver.execute_script("return JSON.parse(sessionStorage.getItem('guardian-test-ad-login') || '[]')")


def _submit(form, expected_status, gate=None):
    page, button = form

    def completed(driver):
        attempts = _submissions(driver)
        return attempts if attempts and all("status" in attempt for attempt in attempts) else False

    if gate is not None:
        gate.wait(timeout=15)
    page.click(button)
    attempts = page.wait(completed, timeout=30, message="AD login POST did not return a response")
    statuses = [attempt["status"] for attempt in attempts]
    assert statuses == [expected_status], f"Expected one AD login POST with HTTP {expected_status}, got {statuses}"
    return attempts[0]


def _submit_and_verify(form, gate=None):
    page, _ = form
    attempt = _submit(form, 200, gate)
    assert verify_session(page)["ok"] is True
    assert _submissions(page.browser) == [attempt], "Brave sent another AD login request"
    return attempt


def test_ad_login_succeeds_on_first_submission(fresh_ad_login):
    with fresh_ad_login() as form:
        _submit_and_verify(form)


def test_simultaneous_ad_logins_succeed_on_first_submission(fresh_ad_login):
    # Open the profiles in order. Only the login submissions need to run in parallel.
    with fresh_ad_login() as first, fresh_ad_login() as second:
        gate = Barrier(2)
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = [pool.submit(_submit_and_verify, form, gate) for form in (first, second)]
            attempts = [result.result() for result in results]
    assert max(a["start"] for a in attempts) < min(a["end"] for a in attempts), "AD login requests did not overlap"


@pytest.fixture
def isolated_ad_portal(lab_server):
    @contextmanager
    def launch(scenario):
        with isolated_portal(lab_server, "ad_failure_portal.py", scenario) as (url, _):
            yield url

    return launch


def _verify_login_error(form, status, message, binds):
    page, _ = form
    attempt = _submit(form, status)
    page.text("toast-container", message)
    assert page.get("/auth/me")["status"] == 401, "An unsuccessful AD login created a session"
    assert page.get("/auth/__selenium_ad_binds") == {"status": 200, "body": binds}
    assert _submissions(page.browser) == [attempt], "Brave sent another AD login request"


def test_invalid_ad_password_returns_401_without_retry(isolated_ad_portal):
    with isolated_ad_portal("invalid-password") as url, _ad_form(url, "127.0.0.1", "selenium-ad", "wrong-password") as form:
        _verify_login_error(form, 401, "Invalid username or password", [
            {"phase": "lookup", "result": 0},
            {"phase": "user", "result": 49},
        ])


def test_persistent_ldap_connection_failure_returns_502(isolated_ad_portal):
    with isolated_ad_portal("unavailable") as url, _ad_form(url, "127.0.0.1", "selenium-ad", "fixture-user-password") as form:
        _verify_login_error(form, 502, "Active Directory is temporarily unavailable", [
            {"phase": "lookup", "result": 0},
            {"phase": "user", "error": "LDAPSocketOpenError"},
            {"phase": "user", "error": "LDAPSocketOpenError"},
        ])


def test_ad_login_recovers_from_first_ldap_connection_failure(isolated_ad_portal):
    with isolated_ad_portal("transient") as url, _ad_form(url, "127.0.0.1", "selenium-ad", "fixture-user-password") as form:
        _submit_and_verify(form)
        page, _ = form
        assert page.get("/auth/__selenium_ad_binds") == {"status": 200, "body": [
            {"phase": "lookup", "result": 0},
            {"phase": "user", "error": "LDAPSocketOpenError"},
            {"phase": "user", "result": 0},
        ]}


def test_invalid_ad_password_returns_401_after_ldap_connection_retry(isolated_ad_portal):
    with isolated_ad_portal("transient") as url, _ad_form(url, "127.0.0.1", "selenium-ad", "wrong-password") as form:
        _verify_login_error(form, 401, "Invalid username or password", [
            {"phase": "lookup", "result": 0},
            {"phase": "user", "error": "LDAPSocketOpenError"},
            {"phase": "user", "result": 49},
        ])


def test_ad_login_retries_after_ldap_busy(isolated_ad_portal):
    with isolated_ad_portal("busy") as url, _ad_form(url, "127.0.0.1", "selenium-ad", "fixture-user-password") as form:
        _submit_and_verify(form)
        page, _ = form
        assert page.get("/auth/__selenium_ad_binds") == {"status": 200, "body": [
            {"phase": "lookup", "result": 0},
            {"phase": "user", "result": 51},
            {"phase": "user", "result": 0},
        ]}
