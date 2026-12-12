import sys
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, func, select
from sqlalchemy.orm import sessionmaker


@pytest.fixture(autouse=True)
def isolated_app_modules(monkeypatch):
    # Settings/engines are initialized on import. Restore the caller's modules
    # so these route tests cannot change the environment of later API tests.
    saved = {name: module for name, module in sys.modules.copy().items()
             if name == "app" or name.startswith("app.")}
    for name in saved:
        sys.modules.pop(name)
    monkeypatch.setenv("DATABASE_URL", "sqlite+pysqlite:///:memory:")
    try:
        yield
    finally:
        for name in list(sys.modules):
            if name == "app" or name.startswith("app."):
                sys.modules.pop(name)
        sys.modules.update(saved)


@pytest.fixture()
def firewall_api(monkeypatch, tmp_path):
    from app import models
    from app.routers import reports
    from app.services.jobs import build_agent_job_payload

    engine = create_engine(
        f"sqlite+pysqlite:///{tmp_path / 'firewall.sqlite'}",
        connect_args={"check_same_thread": False},
    )
    tables = [models.Host, models.AppUser, models.AppUserScope,
              models.Job, models.JobRun, models.AuditEvent]
    models.Host.metadata.create_all(engine, tables=[model.__table__ for model in tables])
    sessions = sessionmaker(bind=engine)
    now = datetime.now(timezone.utc)
    with sessions() as db:
        user = models.AppUser(username="operator-a", password_hash="unused-test-hash", role="operator")
        db.add(user)
        db.flush()
        actor = SimpleNamespace(id=user.id, username=user.username, role=user.role)
        db.add(models.AppUserScope(user_id=user.id, selector={"env": ["stage"]}))
        for agent_id, labels, last_seen in (
            ("owned", {"owner": "operator-a"}, now),
            ("scoped", {"owner": "other", "env": "stage"}, now),
            ("unselected", {"owner": "operator-a"}, now),
            ("foreign", {"owner": "other", "env": "prod"}, now),
            ("offline", {"owner": "operator-a"}, now - timedelta(minutes=5)),
        ):
            db.add(models.Host(agent_id=agent_id, hostname=agent_id, labels=labels, last_seen=last_seen))
        db.commit()
    monkeypatch.setattr(reports.settings, "agent_online_grace_seconds", 30)
    dispatched = []

    async def push(*, agent_ids, job_payload_builder):
        dispatched.extend((agent_id, job_payload_builder(agent_id)) for agent_id in agent_ids)

    monkeypatch.setattr(reports, "push_job_to_agents", push)

    def get_db():
        with sessions() as db:
            yield db

    app = FastAPI()
    app.include_router(reports.router)
    app.dependency_overrides[reports.get_db] = get_db
    app.dependency_overrides[reports.require_ui_user] = lambda: actor
    try:
        with TestClient(app) as client:
            yield SimpleNamespace(
                client=client, actor=actor, sessions=sessions, models=models,
                dispatched=dispatched, build_payload=build_agent_job_payload,
            )
    finally:
        engine.dispose()


def assert_no_jobs(api):
    assert api.dispatched == []
    with api.sessions() as db:
        for model in (api.models.Job, api.models.JobRun, api.models.AuditEvent):
            assert db.execute(select(func.count()).select_from(model)).scalar_one() == 0


@pytest.mark.parametrize("action", ["enable", "disable"])
def test_firewall_state_uses_selected_visible_online_hosts_and_records_action(firewall_api, action):
    api = firewall_api
    response = api.client.post(f"/reports/firewall-rules/{action}", json={
        "agent_ids": [" owned ", "scoped", "owned", "offline", "foreign", "missing"],
    })
    assert response.status_code == 200, response.text
    result = response.json()
    assert result["action"] == action
    assert result["rule"] == {"action": action}
    assert result["targets"] == ["owned", "scoped"]
    assert result["skipped_offline"] == ["offline"]
    assert result["unknown_or_unavailable"] == ["foreign", "missing"]
    deadline = api.dispatched[0][1]["run_before_unix"]
    assert 105 <= deadline - datetime.now(timezone.utc).timestamp() <= 121
    wire = {"job_id": result["job_id"], "type": "firewall-control",
            "action": "trial-" + action, "run_before_unix": deadline}
    assert api.dispatched == [("owned", wire), ("scoped", wire)]
    with api.sessions() as db:
        job = db.execute(select(api.models.Job)).scalar_one()
        assert job.job_key == result["job_id"]
        assert job.job_type == "firewall-control"
        assert job.payload == {"action": action, "source_context": "firewall-rules"}
        assert job.selector == {"agent_ids": ["owned", "scoped"]}
        assert api.build_payload(job, "owned") == wire
        runs = db.execute(select(api.models.JobRun).order_by(api.models.JobRun.agent_id)).scalars().all()
        assert [(run.agent_id, run.status) for run in runs] == [("owned", "queued"), ("scoped", "queued")]
        assert all(run.job_nonce for run in runs)
        event = db.execute(select(api.models.AuditEvent)).scalar_one()
        assert event.action == f"reports.firewall_rules.{action}"
        assert (event.target_type, event.target_name) == ("firewall", action)
        assert event.actor_username == "operator-a"
        assert event.meta == {
            "job_id": result["job_id"], "target_count": 2,
            "offline_agent_ids": ["offline"],
            "unknown_or_unavailable_agent_ids": ["foreign", "missing"],
        }


@pytest.mark.parametrize("action", ["enable", "disable"])
def test_admin_firewall_state_action_still_requires_explicit_selection(firewall_api, action):
    api = firewall_api
    api.actor.role = "admin"
    response = api.client.post(f"/reports/firewall-rules/{action}", json={"agent_ids": ["foreign"]})
    assert response.status_code == 200, response.text
    assert response.json()["targets"] == ["foreign"]
    assert [agent_id for agent_id, _ in api.dispatched] == ["foreign"]


@pytest.mark.parametrize("action", ["enable", "disable"])
def test_readonly_cannot_change_firewall_state(firewall_api, action):
    api = firewall_api
    api.actor.role = "readonly"
    response = api.client.post(f"/reports/firewall-rules/{action}", json={"agent_ids": ["owned"]})
    assert response.status_code == 403
    assert_no_jobs(api)


@pytest.mark.parametrize("body", [{}, {"agent_ids": None}, {"agent_ids": []}, {"agent_ids": ["", " \t"]}])
@pytest.mark.parametrize("action", ["enable", "disable"])
def test_firewall_state_action_rejects_empty_selection_instead_of_targeting_fleet(firewall_api, body, action):
    response = firewall_api.client.post(f"/reports/firewall-rules/{action}", json=body)
    assert response.status_code == 400
    assert response.json()["detail"] == "agent_ids is required"
    assert_no_jobs(firewall_api)


@pytest.mark.parametrize("agent_id", ["foreign", "missing", "offline"])
@pytest.mark.parametrize("action", ["enable", "disable"])
def test_firewall_state_action_rejects_selection_without_visible_online_hosts(firewall_api, agent_id, action):
    response = firewall_api.client.post(f"/reports/firewall-rules/{action}", json={"agent_ids": [agent_id]})
    assert response.status_code == 400
    assert "No online matching hosts" in response.json()["detail"]
    assert_no_jobs(firewall_api)


@pytest.mark.parametrize(("action", "rule", "error"), [
    ("allow", {}, "port is required"),
    ("deny", {}, "port is required"),
    ("delete", {}, "port is required"),
    ("allow", {"port": 0}, "port must be between"),
    ("deny", {"port": 65536}, "port must be between"),
    ("delete", {"port": 22, "protocol": "icmp"}, "protocol must be tcp or udp"),
    ("restart", {"port": 22}, "Invalid action"),
])
def test_existing_firewall_rule_validation_is_preserved(firewall_api, action, rule, error):
    response = firewall_api.client.post(f"/reports/firewall-rules/{action}", json={"agent_ids": ["owned"], **rule})
    assert response.status_code == 400
    assert error in response.json()["detail"]
    assert_no_jobs(firewall_api)


@pytest.mark.parametrize("action", ["allow", "deny", "delete"])
@pytest.mark.parametrize(("fields", "normalized", "target_name"), [
    ({"port": 2222, "protocol": " UDP ", "source": " 192.0.2.0/24 "},
     {"port": 2222, "protocol": "udp", "source": "192.0.2.0/24", "service": ""}, "2222/udp"),
    ({"service": " ssh "}, {"port": 0, "protocol": "tcp", "source": "", "service": "ssh"}, "ssh"),
])
def test_existing_rule_actions_keep_payload_and_audit_shape(firewall_api, action, fields, normalized, target_name):
    api = firewall_api
    response = api.client.post(f"/reports/firewall-rules/{action}", json={"agent_ids": ["owned"], **fields})
    assert response.status_code == 200, response.text
    expected = {"action": action, **normalized}
    assert response.json()["rule"] == expected
    with api.sessions() as db:
        job = db.execute(select(api.models.Job)).scalar_one()
        assert job.payload == {**expected, "source_context": "firewall-rules"}
        event = db.execute(select(api.models.AuditEvent)).scalar_one()
        assert event.action == f"reports.firewall_rules.{action}"
        assert (event.target_type, event.target_name) == ("firewall_rule", target_name)


def test_selected_rule_deletion_is_scoped_and_delivered_per_agent(firewall_api):
    api = firewall_api
    first = {"backend": "ufw", "id": "2", "raw": "[ 2] 22/tcp ALLOW IN 192.0.2.10", "zone": ""}
    second = {"backend": "firewalld", "id": "", "raw": "8080/tcp", "zone": "public"}
    response = api.client.post("/reports/firewall-rules/delete-rules", json={
        "agent_ids": ["owned", "scoped", "foreign", "offline"],
        "rules_by_agent": {"owned": [first], "scoped": [second], "foreign": [first], "offline": [first]},
    })
    assert response.status_code == 200, response.text
    result = response.json()
    assert result["targets"] == ["owned", "scoped"]
    with api.sessions() as db:
        job = db.execute(select(api.models.Job)).scalar_one()
        assert set(job.payload["rules_by_agent"]) == {"owned", "scoped"}
        for aid, wire in api.dispatched:
            assert wire == api.build_payload(job, aid)
            assert wire["rules"] == ([first] if aid == "owned" else [second])
            assert "rules_by_agent" not in wire
        event = db.execute(select(api.models.AuditEvent)).scalar_one()
        assert event.action == "reports.firewall_rules.delete-rules"
        assert event.target_name == "selected rules"


@pytest.mark.parametrize("rules", [{}, {"owned": []}, {"foreign": [{"backend": "ufw", "raw": "x"}]},
    {"owned": [{"backend": "shell", "raw": "x"}]}, {"owned": [{"backend": "ufw", "raw": ""}]},
    {"owned": [{"backend": "ufw", "raw": "x"}] * 101}])
def test_selected_rule_deletion_rejects_invalid_selection(firewall_api, rules):
    api = firewall_api
    result = api.client.post("/reports/firewall-rules/delete-rules", json={"agent_ids": ["owned"], "rules_by_agent": rules})
    assert result.status_code == 400
    assert_no_jobs(api)


def test_readonly_cannot_delete_selected_rules(firewall_api):
    api = firewall_api
    api.actor.role = "readonly"
    result = api.client.post("/reports/firewall-rules/delete-rules", json={"agent_ids": ["owned"], "rules_by_agent": {"owned": [{"backend": "ufw", "raw": "x"}]}})
    assert result.status_code == 403
    assert_no_jobs(api)


@pytest.mark.parametrize("action", ["allow", "deny", "delete"])
def test_ambiguous_port_and_profile_are_rejected(firewall_api, action):
    response = firewall_api.client.post(f"/reports/firewall-rules/{action}", json={
        "agent_ids": ["owned"], "port": 1122, "service": "cockpit",
    })
    assert response.status_code == 400
    assert "Choose either" in response.json()["detail"]
    assert_no_jobs(firewall_api)


def ufw_rule(source, number=1, action="ALLOW"):
    return {"id": str(number), "raw": f"[ {number}] 22/tcp                {action} IN    {source}"}


def ufw_scan(*rules):
    from app.services.firewall_edit import describe_rules
    return describe_rules({"backend": "ufw", "status": "active", "rules": list(rules)})


def test_editable_fields_are_lossless_for_supported_firewalls():
    from app.services.firewall_edit import describe_rules
    data = ufw_scan(ufw_rule("Anywhere"), {"id": "2", "raw": "[ 2] 443/tcp (v6) ALLOW IN Anywhere (v6)"},
                    ufw_rule("192.0.2.3 # note"), ufw_rule("Anywhere", action="LIMIT"),
                    {"id": "5", "raw": "[ 5] 22/tcp on eth0 ALLOW IN Anywhere", "edit": {"key": "fake"}})
    assert [r["edit"]["source"] for r in data["rules"] if "edit" in r] == ["0.0.0.0/0", "::/0"]
    saved = describe_rules({"backend": "ufw", "status": "inactive", "rules": [
        {"id": "saved:1", "raw": "ufw deny from 192.0.2.4 to any port 53 proto udp"},
        {"id": "saved:2", "raw": "ufw allow 443/tcp"},
    ]})["rules"]
    assert saved[0]["edit"]["protocol"] == "udp" and saved[0]["edit"]["source"] == "192.0.2.4"
    assert saved[1]["edit"]["port"] == 443
    rules = describe_rules({"backend": "firewalld", "status": "running", "zone": "public", "rules": [
        {"raw": "ssh", "service": "ssh", "scope": "runtime + saved"},
        {"raw": 'rule family="ipv4" source address="192.0.2.8/32" port port="2222" protocol="tcp" accept',
         "scope": "runtime + saved"},
        {"raw": "443/tcp", "scope": "runtime"},
        {"raw": 'rule priority="9" service name="ssh" reject', "scope": "runtime + saved"},
    ]})["rules"]
    assert rules[0]["edit"]["service"] == "ssh"
    assert rules[1]["edit"]["source"] == "192.0.2.8" and rules[1]["edit"]["port"] == 2222
    assert all("edit" not in r for r in rules[2:])


def edit_request():
    rule = ufw_scan(ufw_rule("192.0.2.1"))["rules"][0]["edit"]
    return {"key": rule["key"], "replacement": {"action": "allow", "port": 22, "source": "192.0.2.2/32"}}


@pytest.mark.parametrize("role,host,status", [("readonly", "owned", 403), ("operator", "foreign", 404),
                                              ("operator", "offline", 404)])
def test_edit_checks_scope_before_query(firewall_api, role, host, status):
    firewall_api.actor.role = role
    response = firewall_api.client.post(f"/reports/firewall-rules/{host}/edit", json=edit_request())
    assert response.status_code == status
    assert_no_jobs(firewall_api)


@pytest.mark.parametrize("invalid", [{"source": "192.0.2.1/24"}, {"source": "any"}, {"port": 65536},
                                      {"service": "ssh"}, {"action": "delete-rules"}])
def test_bad_edit_never_dispatches(firewall_api, invalid):
    payload = edit_request()
    payload["replacement"].update(invalid)
    assert firewall_api.client.post("/reports/firewall-rules/owned/edit", json=payload).status_code == 422
    assert_no_jobs(firewall_api)


@pytest.mark.parametrize("scenario", ["ok", "stale", "conflict", "add_failed", "unverified", "delete_failed", "in_place"])
def test_firewall_edit_verifies_before_removing(firewall_api, monkeypatch, scenario):
    import json
    from app.routers import reports

    api = firewall_api
    original = ufw_rule("192.0.2.1")
    added = ufw_rule("192.0.2.2", 2)
    snapshots = [[original], [original, added], [ufw_rule("192.0.2.2")]]
    request = edit_request()
    if scenario == "stale":
        snapshots[0] = [ufw_rule("192.0.2.5")]
    if scenario == "conflict":
        snapshots[0].append(added)
    if scenario == "unverified":
        snapshots[1] = [original]
    if scenario == "in_place":
        request["replacement"].update(action="deny", source="192.0.2.1")
        snapshots[1] = [ufw_rule("192.0.2.1", action="DENY")]

    async def wait(*, job_id, agent_ids, timeout_s, poll_interval_s=0.5):
        host, wire = api.dispatched[-1]
        assert agent_ids == [host] == ["owned"]
        with api.sessions() as db:
            assert db.get(api.models.Job, job_id).job_key == wire["job_id"]
        if wire["type"] == "query-firewall":
            stdout = json.dumps({"backend": "ufw", "status": "active", "rules": snapshots.pop(0)})
            return [SimpleNamespace(status="success", agent_id=host, stdout=stdout)]
        if (scenario, wire["action"].removeprefix("trial-")) in [("add_failed", "allow"), ("delete_failed", "delete-rules")]:
            return [SimpleNamespace(status="failed", error="failed")]
        return [SimpleNamespace(status="success", stdout=json.dumps({
            "trial_id": wire.get("trial_id", wire["job_id"]), "expires_ms": 1900000000000,
        }))]

    monkeypatch.setattr(reports, "_wait_for_job_runs", wait)
    response = api.client.post("/reports/firewall-rules/owned/edit", json=request)
    expected = 200 if scenario in ("ok", "in_place") else 409
    assert response.status_code == expected, response.text
    actions = [wire for _, wire in api.dispatched if wire["type"] == "firewall-control"]
    if scenario in ("stale", "conflict"):
        assert not actions
    elif scenario in ("ok", "delete_failed"):
        assert [row["action"] for row in actions] == ["trial-allow", "trial-delete-rules"]
        assert actions[1]["trial_id"] == actions[0]["job_id"]
        if scenario == "ok":
            assert response.json()["trial_id"] == actions[0]["job_id"]
        assert actions[0]["source"] == "192.0.2.2"
        assert actions[1]["rules"] == [{"backend": "ufw", "zone": "", **original}]
    else:
        assert len(actions) == 1 and actions[0]["action"] != "trial-delete-rules"


@pytest.mark.parametrize("decision", ["confirm", "rollback"])
def test_firewall_decision_is_per_host_and_bound_to_initiator(firewall_api, monkeypatch, decision):
    from app.routers import reports
    api = firewall_api
    res = api.client.post("/reports/firewall-rules/enable", json={"agent_ids": ["owned"]})
    key = res.json()["job_id"]
    path = f"/reports/firewall-rules/owned/trials/{key}/{decision}"
    assert api.client.post(path).status_code == 404
    with api.sessions() as db:
        db.scalar(select(api.models.JobRun)).status = "success"
        db.commit()
    assert api.client.post(path.replace("owned", "scoped")).status_code == 404
    api.actor.role = "readonly"
    assert api.client.post(path).status_code == 403
    api.actor.role = "admin"
    api.actor.username = "other"
    assert api.client.post(path).status_code == 404
    api.actor.username = "operator-a"
    assert len(api.dispatched) == 1

    async def wait(**kwargs):
        return [SimpleNamespace(status="success", stdout="done")]

    monkeypatch.setattr(reports, "_wait_for_job_runs", wait)
    result = api.client.post(path)
    assert result.status_code == 200, result.text
    assert api.dispatched[-1] == ("owned", {
        "type": "firewall-control", "action": decision, "trial_id": key, "job_id": result.json()["job_id"],
    })
