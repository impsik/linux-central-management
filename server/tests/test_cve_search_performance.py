import importlib
import sys
from datetime import datetime, timezone
from pathlib import Path

from fastapi.testclient import TestClient


def _reload_app_modules():
    for name in list(sys.modules.keys()):
        if name == 'app' or name.startswith('app.'):
            sys.modules.pop(name, None)


def _boot_app(monkeypatch):
    monkeypatch.setenv('DATABASE_URL', 'sqlite+pysqlite:///:memory:')
    monkeypatch.setenv('BOOTSTRAP_PASSWORD', 'admin-password-123')
    monkeypatch.setenv('UI_COOKIE_SECURE', 'false')
    monkeypatch.setenv('ALLOW_INSECURE_NO_AGENT_TOKEN', 'true')
    monkeypatch.setenv('AGENT_SHARED_TOKEN', '')
    monkeypatch.setenv('DB_AUTO_CREATE_TABLES', 'true')
    monkeypatch.setenv('DB_REQUIRE_MIGRATIONS_UP_TO_DATE', 'false')
    monkeypatch.setenv('MFA_REQUIRE_FOR_PRIVILEGED', 'false')
    _reload_app_modules()
    app_factory = importlib.import_module('app.app_factory')
    app = app_factory.create_app()
    db_mod = importlib.import_module('app.db')
    models = importlib.import_module('app.models')
    return app, db_mod.SessionLocal, models


def _register_host(client, agent_id: str, owner: str):
    r = client.post(
        '/agent/register',
        json={
            'agent_id': agent_id,
            'hostname': agent_id,
            'fqdn': f'{agent_id}.example.test',
            'os_id': 'ubuntu',
            'os_version': '24.04',
            'kernel': '6.8.0',
            'labels': {'owner': owner},
        },
    )
    assert r.status_code == 200, r.text


def _login(client, username: str, password: str):
    r = client.post('/auth/login', json={'username': username, 'password': password})
    assert r.status_code == 200, r.text
    csrf = client.cookies.get('fleet_csrf')
    return {'X-CSRF-Token': csrf} if csrf else {}


def test_cve_search_filters_visibility_without_full_host_scan_fallback(monkeypatch):
    app, SessionLocal, models = _boot_app(monkeypatch)

    with TestClient(app) as admin_client:
        _register_host(admin_client, 'srv-op1', 'op1')
        _register_host(admin_client, 'srv-alice', 'alice')
        _register_host(admin_client, 'srv-other-cve', 'alice')

        admin_headers = _login(admin_client, 'admin', 'admin-password-123')
        reg = admin_client.post(
            '/auth/register',
            json={'username': 'op1', 'password': 'pw-12345678'},
            headers=admin_headers,
        )
        assert reg.status_code == 200, reg.text

        with SessionLocal() as db:
            hosts = {h.agent_id: h for h in db.execute(importlib.import_module('sqlalchemy').select(models.Host)).scalars().all()}
            db.add(models.HostCVEStatus(
                host_id=hosts['srv-op1'].id,
                cve='CVE-2026-9999',
                affected=True,
                summary='owned host affected',
                checked_at=datetime.now(timezone.utc),
            ))
            db.add(models.HostCVEStatus(
                host_id=hosts['srv-alice'].id,
                cve='CVE-2026-9999',
                affected=True,
                summary='foreign host affected',
                checked_at=datetime.now(timezone.utc),
            ))
            db.add(models.HostCVEStatus(
                host_id=hosts['srv-other-cve'].id,
                cve='CVE-2026-1234',
                affected=True,
                summary='different cve',
                checked_at=datetime.now(timezone.utc),
            ))
            db.commit()

        admin_search = admin_client.get('/search/cve', params={'cve': 'CVE-2026-9999'})
        assert admin_search.status_code == 200, admin_search.text
        admin_ids = {row['agent_id'] for row in admin_search.json()}
        assert admin_ids == {'srv-op1', 'srv-alice'}

        with TestClient(app) as op1_client:
            _login(op1_client, 'op1', 'pw-12345678')
            op1_search = op1_client.get('/search/cve', params={'cve': 'CVE-2026-9999'})
            assert op1_search.status_code == 200, op1_search.text
            assert op1_search.json() == [
                {
                    'hostname': 'srv-op1',
                    'agent_id': 'srv-op1',
                    'affected': True,
                    'checked_at': op1_search.json()[0]['checked_at'],
                }
            ]


def test_host_cve_search_index_migration_repairs_legacy_schema_before_indexing():
    path = Path(__file__).resolve().parents[1] / 'alembic' / 'versions' / '20260420_00_host_cve_search_indexes.py'
    src = path.read_text()

    assert 'inspector.get_columns("host_cve_status")' in src
    assert 'if "affected" not in columns:' in src
    assert 'UPDATE host_cve_status SET affected = CASE' in src
    assert 'if "checked_at" not in columns:' in src
    assert 'CREATE INDEX IF NOT EXISTS ix_host_cve_status_cve ON host_cve_status (cve)' in src
    assert 'CREATE INDEX IF NOT EXISTS ix_host_cve_status_cve_affected ON host_cve_status (cve, affected)' in src


def test_saved_cve_packages_are_scoped_to_the_current_check(monkeypatch):
    from datetime import timedelta
    from sqlalchemy import select

    app, SessionLocal, models = _boot_app(monkeypatch)
    with TestClient(app) as client:
        _register_host(client, 'sid', 'admin')
        _login(client, 'admin', 'admin-password-123')
        cve = 'CVE-2026-120243'
        now = datetime.now(timezone.utc)
        with SessionLocal() as db:
            host = db.scalar(select(models.Host).where(models.Host.agent_id == 'sid'))
            host.os_id, host.os_version = 'debian', 'sid'
            db.add(models.HostCVEStatus(host_id=host.id, cve=cve, affected=True, checked_at=now))
            for key, stamp, output in (
                ('earlier', now - timedelta(minutes=5), '["obsolete"]'),
                ('latest', now, '["ffplay:amd64 (candidate:7:9.1-3)", "ffplay:amd64", "<invalid>", null]'),
            ):
                job = models.Job(job_type='cve-check', job_key=key, payload={'cve': cve}, selector={})
                db.add(job)
                db.flush()
                db.add(models.JobRun(job_id=job.id, agent_id='sid', status='success', finished_at=stamp,
                                     stdout='{"affected":true,"cve":"CVE-2026-120243","packages":' + output + '}'))
            other = 'CVE-2026-120244'
            db.add(models.CVEDefinition(cve_id=other))
            db.add(models.CVEPackage(cve_id=other, package_name='ffmpeg', release='sid',
                                     fixed_version='7:9.1-3', status='released', severity='9.0'))
            for arch, source_version in [('amd64', '7:9.0.2-6'), ('i386', '7:9.1-3')]:
                db.add(models.HostPackage(host_id=host.id, name='ffplay', version='7:9.1-3+b1',
                                          source_name='ffmpeg', source_version=source_version, arch=arch,
                                          manager='dpkg', collected_at=now))
            db.commit()
        matches = client.get('/search/packages', params={'name':'ffplay'}).json()
        assert {item["arch"]: item["cves"] for item in matches} == {"amd64": [other], "i386": []}
        from app.services.cve_reporting import collect_high_severity_findings
        with SessionLocal() as db:
            report = collect_high_severity_findings(db)
            assert [(r.package_name, r.cve_id) for r in report] == [("ffplay", other)]
        [result] = client.get('/search/cve', params={'cve': cve}).json()
        assert result['packages'] == ['ffplay:amd64']
        assert 'stdout' not in result
        for arch, expected in [('amd64', [other]), ('i386', [])]:
            response = client.get('/hosts/sid/packages', params={'package_token': f'ffplay:{arch}'})
            [package] = response.json()['packages']
            assert package['arch'] == arch and package['cves'] == expected
