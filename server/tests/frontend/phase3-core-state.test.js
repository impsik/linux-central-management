import { describe, it, expect } from 'vitest';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';

function loadBrowserScript(filePath, baseWindow = {}) {
  const code = fs.readFileSync(filePath, 'utf8');
  const windowObj = {
    ...baseWindow,
    window: null,
    document: baseWindow.document || {},
    console,
    setTimeout,
    clearTimeout,
    setInterval,
    clearInterval,
  };
  windowObj.window = windowObj;
  const context = vm.createContext(windowObj);
  vm.runInContext(code, context, { filename: filePath });
  return context;
}

describe('phase3 shared state helpers', () => {
  const root = path.resolve(path.dirname(new URL(import.meta.url).pathname), '../../..');
  const phase3Path = path.join(root, 'server/app/templates/fleet-phase3.js');

  it('counts completed upgrades against actual targets, including cancelled runs', () => {
    const { summarizeJobRuns } = loadBrowserScript(phase3Path);
    const targets = ['ubuntu', 'rhel', 'debian'];
    const runs = [
      { agent_id: 'ubuntu', status: 'success' },
      { agent_id: 'rhel', status: 'running' },
      { agent_id: 'out-of-scope', status: 'success' },
    ];
    expect(summarizeJobRuns(runs, targets)).toEqual({
      counts: { queued: 1, running: 1, success: 1, failed: 0, cancelled: 0 },
      done: 1, total: 3, allDone: false,
    });
    expect(summarizeJobRuns([
      runs[0],
      { agent_id: 'rhel', status: 'failed' },
      { agent_id: 'debian', status: 'failed', is_cancelled: true },
    ], targets)).toEqual({
      counts: { queued: 0, running: 0, success: 1, failed: 1, cancelled: 1 },
      done: 3, total: 3, allDone: true,
    });
  });

  it('createUiStateAccess reads/writes values consistently', () => {
    const ctx = loadBrowserScript(phase3Path);
    const access = ctx.createUiStateAccess('testScope', { count: 1 });

    expect(access.get('count')).toBe(1);
    access.set('count', 2);
    expect(access.get('count')).toBe(2);

    access.update('count', (v) => (v || 0) + 1);
    expect(access.get('count')).toBe(3);

    access.set('flag', true);
    expect(access.get('flag')).toBe(true);
  });

  it('stopMetricsPollingLifecycle clears active intervals and flags', () => {
    const ctx = loadBrowserScript(phase3Path);
    const access = ctx.createUiStateAccess('metrics', {
      metricsUpdateInterval: 11,
      topProcessesUpdateInterval: 22,
      topProcessesInFlight: true,
      currentMetricsAgentId: 'agent-1',
    });

    const cleared = [];
    ctx.clearInterval = (id) => cleared.push(id);

    ctx.stopMetricsPollingLifecycle(access);

    expect(cleared).toEqual([11, 22]);
    expect(access.get('metricsUpdateInterval')).toBeNull();
    expect(access.get('topProcessesUpdateInterval')).toBeNull();
    // This helper only manages interval lifecycle; other fields are left intact.
    expect(access.get('topProcessesInFlight')).toBe(true);
    expect(access.get('currentMetricsAgentId')).toBe('agent-1');
  });
});
