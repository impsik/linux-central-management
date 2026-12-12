import { describe, it, expect } from 'vitest';
import fs from 'node:fs';
import vm from 'node:vm';

const window = {};
vm.runInNewContext(fs.readFileSync(new URL('../../app/templates/fleet-cronjobs-ui.js', import.meta.url), 'utf8'), { window });
const { policyActivity } = window.fleetCronjobsUi;
const now = Date.parse('2026-12-12T12:15:00Z');
const pending = { previous: '2026-12-12T12:12:00Z', since: now - 1000 };
const response = {
  scanner_enabled: true, config: { mode: 'apply', timezone: 'Europe/Tallinn' },
  next_scan_at: '2026-12-12T12:20:00Z', report: { generated_at: '2026-12-12T12:14:00Z' },
};
const activity = (patch, request = pending) => policyActivity({ ...response, ...patch }, request, now);

describe('CVE policy activity', () => {
  it('explains how to resume with or without a saved approval', () => {
    const paused = { mode: 'disabled', apply_agent_ids: [] };
    expect(activity({ config: paused })[2]).toContain('Allow patching');
    expect(activity({ config: { ...paused, apply_agent_ids: ['a'] } })[2]).toContain('Resume patching');
  });
  it('distinguishes initial, manual and completed scans', () => {
    expect(activity({ report: {} })[1]).toMatch(/first policy scan/);
    expect(activity({ config: { mode: 'dry-run' }, report: {} })[2]).toMatch(/No patches/);
    expect(activity({ report: { generated_at: pending.previous } })[1]).toMatch(/queued/);
    expect(activity({ next_scan_at: null }, null)[0]).toBe('busy');
    expect(activity({})[0]).toBe('success');
    expect(activity({}, null)[0]).toBe('idle');
  });
  it('waits for actual host work, not missing inventory or future scheduled runs', () => {
    const report = { ...response.report, discovery_pending: true, hosts: [{ hostname: 'rhel10', state: 'awaiting_repository_scan' }] };
    expect(activity({ report })[2]).toContain('rhel10');
    expect(activity({ report: { ...report, discovery_pending: false, hosts: [{ state: 'awaiting_inventory' }] } })[0]).not.toBe('busy');
    expect(activity({ report: { ...response.report, counts: { scheduled: 20, deferred: 5 } } })[2]).toMatch(/5 decisions.*Europe\/Tallinn/);
  });
  it('stops the indicator on failed checks, disabled scanning and overdue responses', () => {
    expect(activity({ report: { ...response.report, hosts: [{ state: 'discovery_failed' }] } })[0]).toBe('warning');
    expect(activity({ scanner_enabled: false, report: {} })[0]).toBe('warning');
    expect(activity({ config: { mode: 'disabled' }, report: {} })[0]).toBe('idle');
    expect(activity({ next_scan_at: null, report: {} }, { since: now - 91000 })[1]).toMatch(/delayed/);
  });
});
