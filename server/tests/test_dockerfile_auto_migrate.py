from pathlib import Path
from unittest.mock import MagicMock, call

import pytest
from sqlalchemy.exc import OperationalError

from app import wait_for_db


def test_server_dockerfile_runs_alembic_before_uvicorn():
    dockerfile = Path(__file__).resolve().parents[1] / 'Dockerfile'
    src = dockerfile.read_text()
    assert ('python -m app.wait_for_db && alembic upgrade head && exec uvicorn app.main:app '
            '--host ${SERVER_BIND_HOST:-0.0.0.0} --port 8000') in src


def test_image_fixes_private_checkout_modes_before_runtime_imports():
    src = (Path(__file__).resolve().parents[1] / 'Dockerfile').read_text()
    # A final COPY could reintroduce root-only files after normalization.
    final = src[src.rindex('COPY '):]
    permissions, runtime = final.split('USER fleet', 1)
    assert 'chgrp -R fleet /app' in permissions
    assert 'find /app -type d -exec chmod 0750' in permissions
    assert 'find /app -type f -exec chmod 0640' in permissions
    assert 'chmod 0750 /app/enrollment-agents/fleet-agent-*' in permissions
    assert 'import app.wait_for_db, app.main, app.feed_worker' in runtime.split('CMD [', 1)[0]


def test_wait_handles_startup_and_read_only_recovery(monkeypatch, capsys):
    engine = MagicMock()
    connect = engine.connect.return_value
    engine.connect.side_effect = [OperationalError(None, None, Exception('private')), connect, connect]
    query = connect.__enter__.return_value.exec_driver_sql
    query.return_value.scalar_one.side_effect = ['on', 'off']
    monkeypatch.setattr(wait_for_db, 'create_engine', lambda *args, **kwargs: engine)
    sleep = MagicMock()
    monkeypatch.setattr(wait_for_db, 'time', MagicMock(monotonic=lambda: 0, sleep=sleep))
    wait_for_db.wait_for_database('postgresql+psycopg://user:private@db/fleet')
    assert query.call_args_list == [call('SHOW transaction_read_only')] * 2
    assert sleep.call_args_list == [call(2), call(2)]
    out, err = capsys.readouterr()
    assert 'ready for migrations' in out
    assert err.count('Waiting') == 1
    assert 'private' not in out + err


def test_database_timeout_blocks_migrations_without_leaking_credentials(monkeypatch, capsys):
    engine = MagicMock()
    engine.connect.side_effect = OperationalError(None, None, Exception('private'))
    monkeypatch.setattr(wait_for_db, 'create_engine', lambda *args, **kwargs: engine)
    with pytest.raises(SystemExit, match='not writable') as stopped:
        wait_for_db.wait_for_database('postgresql+psycopg://user:private@db/fleet', timeout=0)
    assert 'private' not in str(stopped.value) + capsys.readouterr().err


def test_sqlite_does_not_wait_for_postgres():
    wait_for_db.wait_for_database('sqlite+pysqlite:///:memory:')
