"""Bridge a Console to OpenSSH, delegating only user authentication signatures to the browser."""
import asyncio
import base64
from contextlib import suppress
import json
from ipaddress import ip_address
import os
from pathlib import Path
import re
import struct
import tempfile

from starlette.websockets import WebSocketDisconnect


def ssh_string(data: bytes) -> bytes:
    return struct.pack('>I', len(data)) + data


def read_string(data: bytes) -> tuple[bytes, bytes]:
    if len(data) < 4:
        raise ValueError('Truncated SSH field')
    size = int.from_bytes(data[:4], 'big')
    if size > len(data) - 4:
        raise ValueError('Truncated SSH field')
    return data[4:4 + size], data[4 + size:]


def authentication_algorithm(data: bytes, username: str, key: bytes) -> bytes:
    session, request = read_string(data)
    if not 20 <= len(session) <= 64 or request[:1] != b'\x32':
        raise ValueError('Not an SSH authentication request')
    user, request = read_string(request[1:])
    service, request = read_string(request)
    method, request = read_string(request)
    if (user != username.encode() or service != b'ssh-connection'
            or method != b'publickey' or request[:1] != b'\x01'):
        raise ValueError('Unexpected SSH authentication request')
    algorithm, request = read_string(request[1:])
    public_key, rest = read_string(request)
    key_type, _ = read_string(key)
    allowed = (b'rsa-sha2-256', b'rsa-sha2-512') if key_type == b'ssh-rsa' else (b'ssh-ed25519',)
    if public_key != key or rest or algorithm not in allowed:
        raise ValueError('Unexpected SSH key or signing algorithm')
    return algorithm


async def ssh_console(ws, hostname: str, agent_id: str, username: str, keys: list[dict], *, port: int = 22) -> None:
    try:
        ip_address(hostname)
    except ValueError:
        if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9.-]{0,252}', hostname):
            await ws.close(code=1008, reason='Invalid SSH host address')
            return
    known_hosts = Path(os.environ.get('FLEET_CONSOLE_SSH_KNOWN_HOSTS',
                                      '/run/fleet-enrollment/console-known-hosts'))
    if (not re.fullmatch(r'[A-Za-z0-9_.-]{1,128}', agent_id) or agent_id.startswith('-')
            or not known_hosts.is_file()):
        await ws.send_text('[ERROR] No trusted SSH host key has been configured for this Console.\r\n')
        await ws.close(code=1008, reason='SSH host key unavailable')
        return

    public_keys = {base64.b64decode(key['public_key'].split()[1]): key for key in keys}
    pending: dict[str, asyncio.Future] = {}
    used: set[bytes] = set()
    tasks: set[asyncio.Task] = set()

    async def serve_signer(reader, writer):
        task = asyncio.current_task()
        tasks.add(task)
        try:
            while True:
                length = int.from_bytes(await reader.readexactly(4), 'big')
                if not 1 <= length <= 16384:
                    return
                request = await reader.readexactly(length)
                response = b'\x05'
                if request == b'\x0b':
                    response = b'\x0c' + struct.pack('>I', len(public_keys))
                    for blob in public_keys:
                        response += ssh_string(blob) + ssh_string(b'Fleet Console')
                elif request[:1] == b'\x0d':
                    blob, remainder = read_string(request[1:])
                    data, flags = read_string(remainder)
                    if blob in public_keys and blob not in used and len(flags) == 4:
                        algorithm = authentication_algorithm(data, username, blob)
                        used.add(blob)
                        fingerprint = public_keys[blob]['fingerprint']
                        future = asyncio.get_running_loop().create_future()
                        pending[fingerprint] = future
                        try:
                            await ws.send_json({'type': 'ssh-sign', 'fingerprint': fingerprint,
                                                'algorithm': algorithm.decode(),
                                                'data': base64.b64encode(data).decode()})
                            signature = await asyncio.wait_for(future, 15)
                            response = b'\x0e' + ssh_string(ssh_string(algorithm) + ssh_string(signature))
                        finally:
                            pending.pop(fingerprint, None)
                writer.write(ssh_string(response))
                await writer.drain()
        except (ValueError, asyncio.IncompleteReadError, TimeoutError, ConnectionError, WebSocketDisconnect):
            pass
        finally:
            tasks.discard(task)
            writer.close()

    with tempfile.TemporaryDirectory(prefix='fleet-console-') as directory:
        base = Path(directory)
        socket = base / 'agent.sock'
        signer = await asyncio.start_unix_server(serve_signer, socket)
        async with signer:
            command = [
                'ssh', '-F', '/dev/null', '-tt', '-o', 'BatchMode=yes',
                '-o', 'PreferredAuthentications=publickey', '-o', 'PubkeyAuthentication=unbound',
                '-o', 'IdentitiesOnly=yes', '-o', f'IdentityAgent={socket}',
                '-o', 'StrictHostKeyChecking=yes', '-o', f'HostKeyAlias={agent_id}',
                '-o', f'UserKnownHostsFile={known_hosts}', '-o', 'GlobalKnownHostsFile=/dev/null',
                '-o', 'UpdateHostKeys=no', '-o', 'ClearAllForwardings=yes', '-o', 'ForwardAgent=no',
                '-o', 'EscapeChar=none', '-o', 'PermitLocalCommand=no', '-o', 'ConnectTimeout=10',
            ]
            for index, key in enumerate(keys):
                path = base / f'key-{index}.pub'
                path.write_text(key['public_key'] + '\n')
                command += ['-i', str(path)]
            process = await asyncio.create_subprocess_exec(
                *command, '-p', str(port), '-l', username, '--', hostname,
                stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT,
                env={'PATH': os.defpath, 'LANG': 'C.UTF-8', 'TERM': 'xterm-256color'},
            )

            async def browser_to_ssh():
                while True:
                    message = await ws.receive()
                    if message['type'] == 'websocket.disconnect':
                        return
                    if message.get('text') is not None:
                        process.stdin.write(message['text'].encode())
                        await process.stdin.drain()
                        continue
                    control = message.get('bytes') or b''
                    if len(control) > 8192:
                        continue
                    data = json.loads(control)
                    if not isinstance(data, dict) or data.get('type') != 'ssh-signature':
                        continue
                    fingerprint = data.get('fingerprint')
                    if not isinstance(fingerprint, str):
                        continue
                    future = pending.get(fingerprint)
                    if future is not None and not future.done():
                        signature = base64.b64decode(data.get('signature', ''), validate=True)
                        if 0 < len(signature) <= 2048:
                            future.set_result(signature)

            async def ssh_to_browser():
                while data := await process.stdout.read(65536):
                    await ws.send_bytes(data)

            pipes = [asyncio.create_task(coro()) for coro in (browser_to_ssh, ssh_to_browser)]
            try:
                done, _ = await asyncio.wait(pipes, return_when=asyncio.FIRST_COMPLETED)
                for pipe in done:
                    with suppress(WebSocketDisconnect, ConnectionError, ValueError):
                        pipe.result()
                if pipes[1] in done:
                    status = await process.wait()
                    with suppress(RuntimeError, WebSocketDisconnect):
                        await ws.close(code=1000 if status == 0 else 1008,
                                       reason='SSH disconnected' if status == 0 else 'SSH authentication or connection failed')
            finally:
                remaining = [*pipes, *tasks]
                for task in remaining:
                    task.cancel()
                await asyncio.gather(*remaining, return_exceptions=True)
                if process.returncode is None:
                    with suppress(ProcessLookupError):
                        process.kill()
                    await process.wait()
