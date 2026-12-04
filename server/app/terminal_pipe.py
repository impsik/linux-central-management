from __future__ import annotations

import asyncio
import base64
import logging
import ssl
from contextlib import suppress
from codecs import getincrementaldecoder
from typing import Any

import websockets

from .config import settings

logger = logging.getLogger(__name__)

TERMINAL_LOGIN_REOPEN = 4001


def _agent_terminal_ssl_context(agent_url: str) -> ssl.SSLContext | None:
    if not str(agent_url or "").lower().startswith("wss://"):
        return None
    ca_b64 = str(getattr(settings, "agent_terminal_tls_ca_b64", None) or "").strip()
    if not ca_b64:
        return ssl.create_default_context()
    try:
        ca_pem = base64.b64decode(ca_b64, validate=True).decode("ascii")
    except (ValueError, UnicodeDecodeError) as exc:
        raise RuntimeError("AGENT_TERMINAL_TLS_CA_B64 is not valid base64 PEM") from exc
    return ssl.create_default_context(cadata=ca_pem)


async def _connect_agent_ws(
    agent_url: str,
    *,
    headers: Any | None = None,
    timeout_s: float = 10.0,
):
    """Connect to the agent websocket with a timeout.

    Returns an *un-entered* websocket connection object.
    """

    return await asyncio.wait_for(
        websockets.connect(
            agent_url,
            ping_interval=None,
            ping_timeout=None,
            additional_headers=headers,
            ssl=_agent_terminal_ssl_context(agent_url),
        ),
        timeout=timeout_s,
    )


async def _close_client_ws(client_ws, *, code: int, reason: str, message: str | None = None) -> None:
    with suppress(Exception):
        if message:
            await client_ws.send_text(message)
    with suppress(Exception):
        await client_ws.close(code=code, reason=reason)


async def raw_pipe(client_ws, agent_url: str, headers: Any | None = None, *, allow_input: bool = True) -> None:
    """Pipe bytes/text between browser client and agent.

    If allow_input=False, the client can only *view* output; keystrokes are discarded.
    """

    logger.info("Attempting to connect to agent: %s", agent_url)

    try:
        agent_ws = await _connect_agent_ws(agent_url, headers=headers)
    except asyncio.TimeoutError:
        err = f"Connection timeout to {agent_url}"
        logger.error(err)
        await _close_client_ws(client_ws, code=1008, reason="Connection timeout", message=f"\r\n[ERROR] {err}\r\n")
        return
    except websockets.exceptions.InvalidURI:
        err = f"Invalid agent URL: {agent_url}"
        logger.error(err)
        await _close_client_ws(client_ws, code=1008, reason="Invalid agent URL", message=f"\r\n[ERROR] {err}\r\n")
        return
    except websockets.exceptions.InvalidStatusCode as e:
        err = f"Agent connection failed with status {e.status_code}: {agent_url}"
        logger.error(err)
        await _close_client_ws(
            client_ws,
            code=1008,
            reason=f"Agent connection failed: {e.status_code}",
            message=f"\r\n[ERROR] {err}\r\n",
        )
        return
    except (ConnectionRefusedError, OSError) as e:
        err = f"Cannot connect to agent at {agent_url}: {e}"
        logger.error(err, exc_info=True)
        await _close_client_ws(
            client_ws,
            code=1008,
            reason=f"Connection refused: {e}",
            message=f"\r\n[ERROR] {err}\r\n",
        )
        return
    except Exception as e:
        err = f"Error connecting to agent {agent_url}: {e}"
        logger.error(err, exc_info=True)
        await _close_client_ws(
            client_ws,
            code=1011,
            reason=f"Connection error: {e}",
            message=f"\r\n[ERROR] {err}\r\n",
        )
        return

    logger.info("Successfully connected to agent: %s", agent_url)

    async with agent_ws:
        agent_output_decoder = getincrementaldecoder("utf-8")("replace")
        submitted_line = False

        async def c2a() -> None:
            nonlocal submitted_line
            try:
                while True:
                    msg = await client_ws.receive()
                    if msg.get("type") == "websocket.disconnect":
                        break
                    if not allow_input:
                        continue
                    data = msg.get("bytes")
                    if data is None and msg.get("text") is not None:
                        data = msg["text"].encode("utf-8")
                    if data is not None:
                        submitted_line = submitted_line or b"\r" in data or b"\n" in data
                        await agent_ws.send(data)
            except (websockets.exceptions.ConnectionClosed, ConnectionError):
                logger.info("Client WebSocket closed")
            except Exception as e:
                logger.error("Error forwarding client to agent: %s", e, exc_info=True)

        async def a2c() -> tuple[int, str]:
            try:
                async for msg in agent_ws:
                    if isinstance(msg, bytes):
                        text = agent_output_decoder.decode(msg)
                        if text:
                            await client_ws.send_text(text)
                    else:
                        await client_ws.send_text(msg)
                remaining = agent_output_decoder.decode(b"", final=True)
                if remaining:
                    await client_ws.send_text(remaining)
            except websockets.exceptions.ConnectionClosedOK:
                return 1000, "Terminal session ended"
            except websockets.exceptions.ConnectionClosed:
                logger.info("Agent WebSocket closed")
                return 1001, "Agent connection closed"
            except Exception as e:
                logger.error("Error forwarding agent to client: %s", e, exc_info=True)
                return 1011, "Terminal connection interrupted"
            return 1000, "Terminal session ended"

        browser_to_agent = asyncio.create_task(c2a())
        agent_to_browser = asyncio.create_task(a2c())
        tasks = {browser_to_agent, agent_to_browser}
        try:
            done, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
            for task in done:
                exc = task.exception()
                if exc:
                    logger.error("Pipe task raised: %s", exc, exc_info=True)
            for task in pending:
                task.cancel()
            if pending:
                await asyncio.gather(*pending, return_exceptions=True)
            if agent_to_browser in done and browser_to_agent not in done:
                code, reason = agent_to_browser.result()
                # Older agents close without a close frame when the login process
                # exits. Allow a fresh prompt only after input on this connection.
                if submitted_line and code in (1000, 1001):
                    code, reason = TERMINAL_LOGIN_REOPEN, "Return to login"
                await _close_client_ws(client_ws, code=code, reason=reason)
        finally:
            for task in tasks:
                if not task.done():
                    task.cancel()
