import { describe, it, expect, vi } from 'vitest';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';

function openConsole(scriptPath, options = {}) {
  const sockets = [];
  let socket;
  const window = {};
  const term = { reset: vi.fn(), write: vi.fn() };
  class WebSocket {
    constructor(url) {
      this.url = url;
      this.close = vi.fn();
      sockets.push(this);
    }
  }
  vm.runInNewContext(fs.readFileSync(scriptPath, 'utf8'), {
    window, WebSocket, URLSearchParams, location: { protocol: 'https:', host: 'portal.example' },
  });
  window.connectTerminalSession({
    agentId: 'node-1',
    term,
    getWs: () => socket,
    setWs: next => { socket = next; },
    isActive: () => true,
    ...options,
  });
  return { sockets, term };
}

describe('terminal input transport', () => {
  const root = path.resolve(path.dirname(new URL(import.meta.url).pathname), '../../..');
  const appPath = path.join(root, 'server/app/templates/fleet-app.js');
  const terminalPath = path.join(root, 'server/app/templates/fleet-terminal-ui.js');
  const phase3Path = path.join(root, 'server/app/templates/fleet-phase3.js');

  it('sends xterm input as websocket text frames in the main console', () => {
    const src = fs.readFileSync(terminalPath, 'utf8');
    const marker = 'term.onData(data => {';
    const start = src.indexOf(marker);
    expect(start).toBeGreaterThanOrEqual(0);
    const section = src.slice(start, start + 180);

    expect(section).toContain('ws.send(data);');
    expect(section).not.toContain('new TextEncoder().encode(data)');
  });

  it('sends popup terminal input as websocket text frames', () => {
    const src = fs.readFileSync(path.join(root, 'server/app/templates/terminal_popup.html'), 'utf8');
    const marker = 'term.onData(data => {';
    const start = src.indexOf(marker);
    expect(start).toBeGreaterThanOrEqual(0);
    const section = src.slice(start, start + 180);

    expect(section).toContain('ws.send(data);');
    expect(section).not.toContain('new TextEncoder().encode(data)');
  });

  it('submits queued commands with carriage return for interactive shells', () => {
    const main = fs.readFileSync(terminalPath, 'utf8');
    const popup = fs.readFileSync(path.join(root, 'server/app/templates/terminal_popup.html'), 'utf8');

    expect(main).toContain("ws.send(pendingInteractivePackageCmd + '\\r');");
    expect(popup).toContain('ws.send(cmd + "\\r");');
  });

  it('resets xterm state before starting a new main console session', () => {
    const main = fs.readFileSync(terminalPath, 'utf8');
    const phase3 = fs.readFileSync(path.join(root, 'server/app/templates/fleet-phase3.js'), 'utf8');

    expect(main).toContain("if (typeof term.reset === 'function') term.reset();");
    expect(phase3).toContain("if (typeof term.reset === 'function') term.reset();");
  });

  it('shows the terminal tab before connecting xterm', () => {
    const src = fs.readFileSync(appPath, 'utf8');
    const start = src.indexOf('function showTerminal()');
    expect(start).toBeGreaterThanOrEqual(0);
    const section = src.slice(start, src.indexOf("    function showUsers()", start));

    const activateIdx = section.indexOf("document.getElementById('terminal-tab').classList.add('active');");
    const connectIdx = section.indexOf('connect(currentAgentId);');
    expect(activateIdx).toBeGreaterThanOrEqual(0);
    expect(connectIdx).toBeGreaterThan(activateIdx);
  });

  it('opens a fresh login only when the server requests it', () => {
    const { sockets, term } = openConsole(phase3Path);
    sockets[0].onclose({ code: 4001, reason: 'Return to login' });
    expect(sockets.map(socket => socket.url)).toEqual([
      'wss://portal.example/ws/terminal/node-1',
      'wss://portal.example/ws/terminal/node-1',
    ]);
    expect(term.reset).toHaveBeenCalledTimes(2);
    sockets[1].onclose({ code: 1001, reason: 'Agent connection closed' });
    sockets[0].onclose({ code: 4001, reason: 'Return to login' });
    expect(sockets).toHaveLength(2);
  });

  it.each([
    ['a hidden view', { isActive: () => false }, 4001],
    ['an SSH key session', { ssh: { username: 'name', slots: ['1'], signers: new Map() } }, 1000],
    ['an interrupted browser connection', {}, 1006],
  ])('leaves %s closed', (_description, options, code) => {
    const { sockets } = openConsole(phase3Path, options);
    sockets[0].onclose({ code });
    expect(sockets).toHaveLength(1);
  });
});
