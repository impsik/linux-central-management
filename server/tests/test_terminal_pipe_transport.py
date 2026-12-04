import asyncio
import base64

import pytest
from websockets.exceptions import ConnectionClosedError

from app import terminal_pipe


class FakeClientWebSocket:
    def __init__(self, inbound=None):
        self.inbound = list(inbound or [{"type": "websocket.disconnect"}])
        self.sent_text = []
        self.sent_bytes = []
        self.closed = None

    async def receive(self):
        if self.inbound:
            return self.inbound.pop(0)
        return {"type": "websocket.disconnect"}

    async def send_text(self, message):
        self.sent_text.append(message)

    async def send_bytes(self, message):
        self.sent_bytes.append(message)

    async def close(self, code, reason):
        self.closed = (code, reason)


class FakeAgentWebSocket:
    def __init__(self, inbound=None):
        self.inbound = list(inbound or [])
        self.sent = []

    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc, tb):
        return False

    def __aiter__(self):
        return self

    async def __anext__(self):
        if not self.inbound:
            raise StopAsyncIteration
        return self.inbound.pop(0)

    async def send(self, message):
        self.sent.append(message)


class HangingAgentWebSocket(FakeAgentWebSocket):
    def __init__(self):
        super().__init__()
        self.exited = False

    async def __aexit__(self, exc_type, exc, tb):
        self.exited = True
        return False

    async def __anext__(self):
        await asyncio.Event().wait()


def test_raw_pipe_encodes_browser_text_as_agent_bytes(monkeypatch):
    agent_ws = FakeAgentWebSocket()
    client_ws = FakeClientWebSocket(
        [
            {"type": "websocket.receive", "text": "operator-a\r"},
            {"type": "websocket.disconnect"},
        ]
    )

    async def connect(*args, **kwargs):
        return agent_ws

    monkeypatch.setattr(terminal_pipe, "_connect_agent_ws", connect)

    asyncio.run(terminal_pipe.raw_pipe(client_ws, "ws://agent/terminal/ws"))

    assert agent_ws.sent == [b"operator-a\r"]


def test_raw_pipe_decodes_agent_bytes_to_browser_text(monkeypatch):
    agent_ws = FakeAgentWebSocket([b"Par", b"ool: "])
    client_ws = FakeClientWebSocket()

    async def connect(*args, **kwargs):
        return agent_ws

    monkeypatch.setattr(terminal_pipe, "_connect_agent_ws", connect)

    asyncio.run(terminal_pipe.raw_pipe(client_ws, "ws://agent/terminal/ws"))

    assert client_ws.sent_text == ["Par", "ool: "]
    assert client_ws.sent_bytes == []


def test_raw_pipe_closes_agent_when_browser_disconnects(monkeypatch):
    agent_ws = HangingAgentWebSocket()
    client_ws = FakeClientWebSocket([{"type": "websocket.disconnect"}])

    async def connect(*args, **kwargs):
        return agent_ws

    monkeypatch.setattr(terminal_pipe, "_connect_agent_ws", connect)

    asyncio.run(terminal_pipe.raw_pipe(client_ws, "ws://agent/terminal/ws"))

    assert agent_ws.exited is True


def test_raw_pipe_closes_browser_when_agent_terminal_ends(monkeypatch):
    class ConnectedBrowser(FakeClientWebSocket):
        async def receive(self):
            await asyncio.Event().wait()

    client_ws = ConnectedBrowser()

    async def connect(*args, **kwargs):
        return FakeAgentWebSocket([b"logout\r\n"])

    monkeypatch.setattr(terminal_pipe, "_connect_agent_ws", connect)
    asyncio.run(terminal_pipe.raw_pipe(client_ws, "ws://agent/terminal/ws"))

    assert client_ws.sent_text == ["logout\r\n"]
    assert client_ws.closed == (1000, "Terminal session ended")


@pytest.mark.parametrize(
    ("message", "upstream_closed_cleanly", "expected_close"),
    [
        ({"text": "exit\r"}, True, (4001, "Return to login")),
        ({"bytes": b"\n"}, False, (4001, "Return to login")),
        ({"text": "e"}, False, (1001, "Agent connection closed")),
    ],
)
def test_raw_pipe_reopens_login_only_after_a_line_is_submitted(monkeypatch, message, upstream_closed_cleanly, expected_close):
    async def run():
        forwarded = asyncio.Event()

        class ConnectedBrowser(FakeClientWebSocket):
            async def receive(self):
                if self.inbound:
                    return self.inbound.pop(0)
                await asyncio.Event().wait()

        class LoginAgent(FakeAgentWebSocket):
            async def __anext__(self):
                await forwarded.wait()
                if upstream_closed_cleanly:
                    raise StopAsyncIteration
                raise ConnectionClosedError(None, None)

            async def send(self, data):
                forwarded.set()

        client = ConnectedBrowser([{"type": "websocket.receive", **message}])

        async def connect(*args, **kwargs):
            return LoginAgent()

        monkeypatch.setattr(terminal_pipe, "_connect_agent_ws", connect)
        await terminal_pipe.raw_pipe(client, "ws://agent/terminal/ws")
        assert client.closed == expected_close

    asyncio.run(run())


def test_terminal_websocket_origin_must_match_host():
    from app.routers.terminal_ws import _websocket_origin_allowed

    assert _websocket_origin_allowed({"host": "fleet.example.test", "origin": "https://fleet.example.test"})
    assert _websocket_origin_allowed({"host": "fleet.example.test"})
    assert not _websocket_origin_allowed({"host": "fleet.example.test", "origin": "https://evil.example.test"})


def test_wss_agent_connection_uses_configured_ca(monkeypatch):
    ca_pem = "-----BEGIN CERTIFICATE-----\ntest-ca\n-----END CERTIFICATE-----\n"
    monkeypatch.setattr(terminal_pipe.settings, "agent_terminal_tls_ca_b64", base64.b64encode(ca_pem.encode()).decode())
    seen = {}

    def fake_create_default_context(*, cadata=None):
        seen["cadata"] = cadata
        return "verified-context"

    monkeypatch.setattr(terminal_pipe.ssl, "create_default_context", fake_create_default_context)
    assert terminal_pipe._agent_terminal_ssl_context("wss://192.0.2.10:18080/terminal/ws") == "verified-context"
    assert seen["cadata"] == ca_pem


def test_plain_ws_agent_connection_does_not_create_tls_context(monkeypatch):
    monkeypatch.setattr(terminal_pipe.settings, "agent_terminal_tls_ca_b64", "not-needed-for-ws")
    assert terminal_pipe._agent_terminal_ssl_context("ws://192.0.2.10:18080/terminal/ws") is None
