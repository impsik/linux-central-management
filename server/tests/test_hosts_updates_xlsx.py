from datetime import datetime, timezone
from io import BytesIO

from openpyxl import load_workbook


def test_host_report_xlsx_writes_literal_text_and_numeric_counts(monkeypatch):
    from app.routers import reports_html

    stamp = datetime(2026, 1, 1, tzinfo=timezone.utc)
    row = {
        "hostname": "=1+2", "agent_id": "#REF!", "ip_address": "192.0.2.1",
        "os_id": "=OS", "os_version": "1", "kernel": "\x00=kernel\x0b",
        "security_updates": 2, "updates": 5, "is_online": True, "last_seen": stamp,
    }
    monkeypatch.setattr(reports_html, "hosts_updates_report", lambda **kwargs: {"items": [row]})
    response = reports_html.hosts_updates_xlsx(db=None, user=None)
    ws = load_workbook(BytesIO(response.body), data_only=False).active
    assert [cell.value for cell in ws[2]] == [
        "=1+2", "#REF!", "192.0.2.1", "=OS 1", "=kernel", 2, 5, "online", stamp.isoformat(),
    ]
    assert [cell.data_type for cell in ws[2]] == ["s", "s", "s", "s", "s", "n", "n", "s", "s"]
