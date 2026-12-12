import { describe, it, expect } from 'vitest';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';

class FakeElement {
  constructor(id) {
    this.id = id;
    this.value = '';
    this.checked = false;
    this.disabled = false;
    this.textContent = '';
    this.innerHTML = '';
    this.style = {};
    this.listeners = {};
    this.classList = {
      set: new Set(),
      toggle: (name, force) => {
        if (typeof force === 'boolean') {
          if (force) this.classList.set.add(name); else this.classList.set.delete(name);
          return;
        }
        if (this.classList.set.has(name)) this.classList.set.delete(name);
        else this.classList.set.add(name);
      },
      contains: (name) => this.classList.set.has(name),
    };
  }
  addEventListener(type, cb) {
    this.listeners[type] = this.listeners[type] || [];
    this.listeners[type].push(cb);
  }
  dispatch(type) {
    for (const cb of this.listeners[type] || []) cb({ preventDefault() {}, target: this });
  }
  append(...children) { this.textContent += children.map(node => node.textContent).join(' '); }
  replaceChildren(node) { this.textContent = node.textContent; }
  setAttribute() {}
  querySelectorAll() { return []; }
}

function createDocument(ids) {
  const byId = new Map(ids.map((id) => [id, new FakeElement(id)]));
  return {
    getElementById(id) { return byId.get(id) || null; },
    createElement(tag) { return new FakeElement(tag); },
    _byId: byId,
  };
}

function run(filePath, win) {
  const code = fs.readFileSync(filePath, 'utf8');
  const ctx = vm.createContext(win);
  vm.runInContext(code, ctx, { filename: filePath });
  return ctx;
}

describe('phase3 host-filter behavior flows', () => {
  const root = path.resolve(path.dirname(new URL(import.meta.url).pathname), '../../..');
  const uiPath = path.join(root, 'server/app/templates/fleet-phase3-host-filters-ui.js');
  const vulnPath = path.join(root, 'server/app/templates/fleet-phase3-host-filters-vuln.js');

  it('updates CVE upgrade status and button state across transitions', () => {
    const doc = createDocument([
      'vuln-cve', 'vuln-package', 'vuln-version', 'vuln-apply', 'vuln-clear', 'vuln-status',
      'select-visible-hosts', 'upgrade-selected', 'upgrade-status', 'cve-packages-panel', 'cve-packages-list', 'cve-plan-summary',
    ]);
    const win = { window: null, document: doc, console };
    win.window = win;
    run(vulnPath, win);

    const state = {
      allHosts: [{ agent_id: 'a1' }],
      selectedAgentIds: new Set(['a1']),
      lastRenderedAgentIds: ['a1'],
      lastCveCheck: null,
      lastCveUnionPackages: [],
      selectedCvePackages: new Set(),
    };
    const api = win.phase3HostFiltersVuln.initHostFiltersVuln({
      getState: () => state,
      setState: (patch) => Object.assign(state, patch),
    });

    doc.getElementById('vuln-cve').value = 'CVE-2025-1234';
    api.updateUpgradeControls();
    expect(doc.getElementById('upgrade-selected').disabled).toBe(true);
    expect(doc.getElementById('upgrade-status').textContent).toContain('Search for this CVE');

    state.lastCveCheck = {
      cve: 'CVE-2025-1234',
      resultsByAgentId: { a1: { affected: true, packages: ['openssl'] } },
    };
    state.lastCveUnionPackages = ['openssl'];
    state.selectedCvePackages = new Set(['openssl']);
    api.updateUpgradeControls();

    expect(doc.getElementById('upgrade-selected').disabled).toBe(false);
    expect(doc.getElementById('upgrade-selected').textContent).toBe('Review CVE fix…');
    expect(doc.getElementById('upgrade-status').textContent).toContain('Packages selected: 1');
    expect(doc.getElementById('upgrade-status').textContent).toContain('CVE: CVE-2025-1234');
  });

  it.each([
    ['unknown', [], 'No confirmed result on 1'],
    ['awaiting_fix', ['a3'], 'Awaiting an available fix on 1'],
  ])('shows CVE results without enabling upgrades for %s', async (status, matchedHosts, message) => {
    const doc = createDocument([
      'vuln-cve', 'vuln-package', 'vuln-version', 'vuln-apply', 'vuln-clear', 'vuln-status',
      'select-visible-hosts', 'upgrade-selected', 'upgrade-status', 'cve-packages-panel', 'cve-packages-list', 'cve-plan-summary',
    ]);
    const win = {
      window: null,
      document: doc,
      console,
      fetch: async () => ({ ok: true, json: async () => ({ job_id: 'job-cve-empty' }) }),
    };
    win.window = win;
    run(vulnPath, win);

    const state = {
      allHosts: [{ agent_id: 'a1' }, { agent_id: 'a2' }, { agent_id: 'a3' }],
      selectedAgentIds: new Set(['a1']),
      lastRenderedAgentIds: ['a1', 'a2', 'a3'],
    };
    let applyCount = 0;
    const api = win.phase3HostFiltersVuln.initHostFiltersVuln({
      getState: () => state,
      setState: (patch) => Object.assign(state, patch),
      syncSelectionState: (key, value) => {
        state[key] = value;
        return value;
      },
      applyHostFilters: () => { applyCount += 1; },
      pollJob: async () => ({
        runs: [
          { agent_id: 'a1', status: 'success', stdout: '{"cve":"CVE-2026-3888","status":"no_update","affected":false,"packages":[]}' },
          { agent_id: 'a2', status: 'success', stdout: '{"cve":"CVE-2026-3888","status":"fix_installed","affected":false,"packages":[]}' },
          { agent_id: 'a3', status: 'success', stdout: JSON.stringify({ status, affected: status === 'awaiting_fix', packages: [] }) },
        ],
      }),
    });

    doc.getElementById('vuln-cve').value = 'CVE-2026-3888';
    await api.applyVulnFilter(true);

    expect([...state.vulnFilteredAgentIds]).toEqual(matchedHosts);
    expect(doc.getElementById('upgrade-selected').disabled).toBe(true);
    expect(Array.from(state.selectedAgentIds)).toEqual(['a1']);
    expect(doc.getElementById('vuln-status').textContent).toContain('Fix available on 0/3 hosts');
    expect(doc.getElementById('vuln-status').textContent).toContain('Installed advisory on 1');
    expect(doc.getElementById('vuln-status').textContent).toContain('No installed match on 1');
    expect(doc.getElementById('vuln-status').textContent).toContain(message);
    expect(applyCount).toBe(1);
  });

  it('keeps RPM architecture suffixes in a mixed CVE patch plan', async () => {
    const doc = createDocument(['vuln-cve', 'vuln-status', 'cve-packages-panel', 'cve-packages-list', 'upgrade-selected']);
    const win = {
      window: null, document: doc, console,
      fetch: async () => ({ ok: true, json: async () => ({ job_id: 'mixed' }) }),
    };
    win.window = win;
    run(vulnPath, win);
    const state = { allHosts: [{ agent_id: 'ubuntu' }, { agent_id: 'rhel' }] };
    const api = win.phase3HostFiltersVuln.initHostFiltersVuln({
      getState: () => state,
      setState: (patch) => Object.assign(state, patch),
      pollJob: async () => ({ runs: [
        { agent_id: 'ubuntu', status: 'success', stdout: '{"affected":true,"packages":["libssl3t64:amd64"]}' },
        { agent_id: 'rhel', status: 'success', stdout: '{"affected":true,"packages":["openssl-libs.x86_64"]}' },
      ] }),
    });
    doc.getElementById('vuln-cve').value = 'CVE-2026-3888';
    await api.applyVulnFilter(true);
    expect([...state.vulnFilteredAgentIds]).toEqual(['ubuntu', 'rhel']);
    expect(state.lastCveUnionPackages).toEqual(['libssl3t64:amd64', 'openssl-libs.x86_64']);
  });

  it('looks up recorded CVE results without starting a live job', async () => {
    const doc = createDocument(['vuln-cve', 'vuln-status', 'vuln-apply', 'vuln-check-live', 'upgrade-selected']);
    const requests = [];
    const win = {
      window: null, document: doc, console, URLSearchParams,
      fetch: async (url) => {
        requests.push(url);
        return { ok: true, json: async () => [
          { agent_id: 'affected', affected: true, packages: ['krb5-libs.x86_64'], checked_at: '2026-11-22T10:00:00Z' },
          { agent_id: 'known', affected: false, checked_at: '2026-11-22T09:00:00Z' },
        ] };
      },
    };
    win.window = win;
    run(vulnPath, win);
    const state = { allHosts: [{ agent_id: 'affected' }, { agent_id: 'known' }], selectedAgentIds: new Set(['known']) };
    const api = win.phase3HostFiltersVuln.initHostFiltersVuln({
      getState: () => state,
      setState: (patch) => Object.assign(state, patch),
    });
    doc.getElementById('vuln-cve').value = 'CVE-2026-66046';
    const search = api.applyVulnFilter();
    expect(doc.getElementById('vuln-status').classList.contains('is-busy')).toBe(true);
    await search;
    expect(doc.getElementById('vuln-status').classList.contains('is-busy')).toBe(false);
    expect(requests).toEqual(['/search/cve?cve=CVE-2026-66046&affected=false']);
    expect(Array.from(state.vulnFilteredAgentIds)).toEqual(['affected']);
    expect(state.lastCveCheck.savedPackagesByAgent.get('affected')).toEqual(['krb5-libs.x86_64']);
    expect(state.lastCveUnionPackages).toEqual([]);
    expect(Array.from(state.selectedAgentIds)).toEqual(['known']);
    expect(doc.getElementById('vuln-status').textContent).toContain('Recorded results: 2');
    expect(doc.getElementById('vuln-check-live').disabled).toBe(false);
    expect(doc.getElementById('upgrade-selected').disabled).toBe(true);

    state.selectedAgentIds.clear();
    api.updateUpgradeControls();
    expect(doc.getElementById('upgrade-selected').disabled).toBe(false);
    expect(doc.getElementById('upgrade-selected').textContent).toBe('Check for a fix');
  });

  it('checks missing online CVE results and keeps saved matches', async () => {
    const doc = createDocument(['vuln-cve', 'vuln-status', 'vuln-apply', 'vuln-check-live']);
    const requests = [];
    const win = {
      window: null, document: doc, console, URLSearchParams,
      fetch: async (url, opts) => {
        requests.push([url, opts?.body]);
        return { ok: true, json: async () => url === '/jobs/cve-check'
          ? { job_id: 'job' }
          : [{ agent_id: 'saved', affected: true }] };
      },
    };
    win.window = win;
    run(vulnPath, win);
    const state = {};
    const api = win.phase3HostFiltersVuln.initHostFiltersVuln({
      getState: () => state,
      setState: (patch) => Object.assign(state, patch),
      getLiveTargets: () => ['saved', 'rhel'],
      getCurrentPermissions: () => ({ can_manage_packages: true }),
      pollJob: async () => ({ runs: [
        { agent_id: 'rhel', status: 'success', stdout: '{"affected":true,"packages":["webkit2gtk3-jsc.x86_64"]}' },
      ] }),
    });
    doc.getElementById('vuln-cve').value = 'CVE-2023-4860';
    await api.applyVulnFilter();
    expect(requests.map(([url]) => url)).toEqual(['/search/cve?cve=CVE-2023-4860&affected=false', '/jobs/cve-check']);
    expect(JSON.parse(requests[1][1])).toEqual({ agent_ids: ['rhel'], cve: 'CVE-2023-4860' });
    expect([...state.vulnFilteredAgentIds]).toEqual(['rhel', 'saved']);
    expect(state.lastCveUnionPackages).toEqual(['webkit2gtk3-jsc.x86_64']);
    expect(doc.getElementById('vuln-status').textContent).toContain('Fix available on 1/1 hosts');
  });

  it('preserves the host list and skips live checks on an empty read-only search', async () => {
    const doc = createDocument(['vuln-cve', 'vuln-status', 'vuln-apply', 'vuln-check-live']);
    const requests = [];
    const win = {
      window: null, document: doc, console, URLSearchParams,
      fetch: async (url) => {
        requests.push(url);
        return { ok: true, json: async () => [] };
      },
    };
    win.window = win;
    run(vulnPath, win);
    const state = {};
    const api = win.phase3HostFiltersVuln.initHostFiltersVuln({
      getState: () => state,
      setState: (patch) => Object.assign(state, patch),
      getLiveTargets: () => ['rhel'],
      getCurrentPermissions: () => ({ can_manage_packages: false }),
    });
    doc.getElementById('vuln-cve').value = 'CVE-2023-4860';
    await api.applyVulnFilter();
    expect(requests).toEqual(['/search/cve?cve=CVE-2023-4860&affected=false']);
    expect(state.vulnFilteredAgentIds).toBeNull();
    expect(doc.getElementById('vuln-check-live').disabled).toBe(true);
  });

  it('label clear resets env/role filters and reapplies filtering', () => {
    const doc = createDocument([
      'host-search', 'label-env', 'label-role', 'labels-clear', 'labels-filter-section', 'labels-filter-toggle', 'labels-toggle-btn',
      'select-visible-hosts', 'vuln-filter-section', 'vuln-filter-toggle', 'vuln-toggle-btn', 'ansible-filter-section', 'ansible-filter-toggle', 'ansible-toggle-btn',
    ]);
    const win = { window: null, document: doc, console };
    win.window = win;
    run(uiPath, win);

    const state = { labelEnvFilter: 'prod', labelRoleFilter: 'db' };
    let applyCount = 0;

    win.phase3HostFiltersUi.initHostFiltersUi({
      getState: () => state,
      setState: (patch) => Object.assign(state, patch),
      syncSelectionState: (_, value) => value,
      applyHostFilters: () => { applyCount += 1; },
    });

    doc.getElementById('label-env').value = 'prod';
    doc.getElementById('label-role').value = 'db';
    doc.getElementById('labels-clear').dispatch('click');

    expect(state.labelEnvFilter).toBe('');
    expect(state.labelRoleFilter).toBe('');
    expect(applyCount).toBe(1);
  });

  it('label clear also clears saved view selection and URL view parameter', async () => {
    const doc = createDocument([
      'host-search', 'label-env', 'label-role', 'label-owner',
      'labels-clear', 'labels-filter-section', 'labels-filter-toggle', 'labels-toggle-btn',
      'select-visible-hosts', 'vuln-filter-section', 'vuln-filter-toggle', 'vuln-toggle-btn',
      'ansible-filter-section', 'ansible-filter-toggle', 'ansible-toggle-btn',
      'saved-view-name', 'saved-view-select', 'saved-view-save', 'saved-view-apply',
      'saved-view-delete', 'saved-view-shared', 'saved-view-default', 'saved-view-status',
    ]);
    const win = {
      window: null,
      document: doc,
      console,
      URL,
      location: { href: 'http://example.test/?view=DB+view+test' },
      history: {
        replaceState: (_state, _title, nextUrl) => { win.location.href = String(nextUrl); },
      },
      escapeHtml: (s) => String(s),
      fetch: async () => ({
        ok: true,
        json: async () => ({ items: [] }),
      }),
    };
    win.window = win;
    run(uiPath, win);

    const state = { labelEnvFilter: 'prod', labelRoleFilter: 'db', labelOwnerFilter: 'alice' };
    let applyCount = 0;
    win.phase3HostFiltersUi.initHostFiltersUi({
      getState: () => state,
      setState: (patch) => Object.assign(state, patch),
      syncSelectionState: (_, value) => value,
      applyHostFilters: () => { applyCount += 1; },
    });

    doc.getElementById('saved-view-select').value = 'DB view test@@admin@@1';
    doc.getElementById('label-env').value = 'prod';
    doc.getElementById('label-role').value = 'db';
    doc.getElementById('label-owner').value = 'alice';
    doc.getElementById('labels-clear').dispatch('click');

    expect(doc.getElementById('saved-view-select').value).toBe('');
    expect(win.location.href).toBe('http://example.test/');
    expect(state.labelEnvFilter).toBe('');
    expect(state.labelRoleFilter).toBe('');
    expect(state.labelOwnerFilter).toBe('');
    expect(applyCount).toBe(1);
  });

  it('blank saved view selection clears URL view parameter without changing filters', async () => {
    const doc = createDocument([
      'host-search', 'label-env', 'label-role', 'label-owner',
      'labels-clear', 'labels-filter-section', 'labels-filter-toggle', 'labels-toggle-btn',
      'select-visible-hosts', 'vuln-filter-section', 'vuln-filter-toggle', 'vuln-toggle-btn',
      'ansible-filter-section', 'ansible-filter-toggle', 'ansible-toggle-btn',
      'saved-view-name', 'saved-view-select', 'saved-view-save', 'saved-view-apply',
      'saved-view-delete', 'saved-view-shared', 'saved-view-default', 'saved-view-status',
    ]);
    const win = {
      window: null,
      document: doc,
      console,
      URL,
      location: { href: 'http://example.test/?view=DB+view+test' },
      history: {
        replaceState: (_state, _title, nextUrl) => { win.location.href = String(nextUrl); },
      },
      escapeHtml: (s) => String(s),
      fetch: async () => ({
        ok: true,
        json: async () => ({ items: [] }),
      }),
    };
    win.window = win;
    run(uiPath, win);

    const state = { labelEnvFilter: 'prod', labelRoleFilter: 'db' };
    let applyCount = 0;
    win.phase3HostFiltersUi.initHostFiltersUi({
      getState: () => state,
      setState: (patch) => Object.assign(state, patch),
      syncSelectionState: (_, value) => value,
      applyHostFilters: () => { applyCount += 1; },
    });

    doc.getElementById('saved-view-select').value = '';
    doc.getElementById('saved-view-select').dispatch('change');

    expect(win.location.href).toBe('http://example.test/');
    expect(state.labelEnvFilter).toBe('prod');
    expect(state.labelRoleFilter).toBe('db');
    expect(applyCount).toBe(0);
  });

  it('renders shared saved views owned by another user', async () => {
    const doc = createDocument([
      'host-search', 'label-env', 'label-role', 'label-owner',
      'labels-clear', 'labels-filter-section', 'labels-filter-toggle', 'labels-toggle-btn',
      'select-visible-hosts', 'vuln-filter-section', 'vuln-filter-toggle', 'vuln-toggle-btn',
      'ansible-filter-section', 'ansible-filter-toggle', 'ansible-toggle-btn',
      'saved-view-name', 'saved-view-select', 'saved-view-save', 'saved-view-apply',
      'saved-view-delete', 'saved-view-shared', 'saved-view-default', 'saved-view-status',
    ]);
    const win = {
      window: null,
      document: doc,
      console,
      escapeHtml: (s) => String(s).replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;').replaceAll('"', '&quot;'),
      fetch: async () => ({
        ok: true,
        json: async () => ({
          items: [
            {
              name: 'Prod DBs',
              owner_username: 'admin',
              is_shared: true,
              is_default_startup: false,
              can_edit: false,
              payload: { labelEnvFilter: 'prod', labelRoleFilter: 'db' },
            },
          ],
        }),
      }),
    };
    win.window = win;
    run(uiPath, win);

    win.phase3HostFiltersUi.initHostFiltersUi({
      getState: () => ({}),
      setState: () => {},
      syncSelectionState: (_, value) => value,
      applyHostFilters: () => {},
    });

    await new Promise((resolve) => setTimeout(resolve, 0));

    expect(doc.getElementById('saved-view-select').innerHTML).toContain('Prod DBs (shared by admin)');
  });

  it('saves a regular user personal view without carrying disabled shared state', async () => {
    const doc = createDocument([
      'host-search', 'label-env', 'label-role', 'label-owner',
      'labels-clear', 'labels-filter-section', 'labels-filter-toggle', 'labels-toggle-btn',
      'select-visible-hosts', 'vuln-filter-section', 'vuln-filter-toggle', 'vuln-toggle-btn',
      'ansible-filter-section', 'ansible-filter-toggle', 'ansible-toggle-btn',
      'saved-view-name', 'saved-view-select', 'saved-view-save', 'saved-view-apply',
      'saved-view-delete', 'saved-view-shared', 'saved-view-default', 'saved-view-status',
    ]);
    let posted = null;
    const sharedItem = {
      name: 'Prod DBs',
      owner_username: 'admin',
      is_shared: true,
      is_default_startup: false,
      can_edit: false,
      payload: { labelEnvFilter: 'prod', labelRoleFilter: 'db' },
    };
    const win = {
      window: null,
      document: doc,
      console,
      escapeHtml: (s) => String(s).replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;').replaceAll('"', '&quot;'),
      fetch: async (url, opts = {}) => {
        if (String(url) === '/auth/views' && opts.method === 'POST') {
          posted = JSON.parse(String(opts.body || '{}'));
          return { ok: true, json: async () => ({ ok: true }) };
        }
        return {
          ok: true,
          json: async () => ({ items: [sharedItem] }),
        };
      },
    };
    win.window = win;
    run(uiPath, win);

    win.phase3HostFiltersUi.initHostFiltersUi({
      getState: () => ({}),
      setState: () => {},
      syncSelectionState: (_, value) => value,
      applyHostFilters: () => {},
      getCurrentPermissions: () => ({ role: 'readonly' }),
    });

    await new Promise((resolve) => setTimeout(resolve, 0));

    const shared = doc.getElementById('saved-view-shared');
    doc.getElementById('saved-view-select').value = 'Prod DBs@@admin@@1';
    doc.getElementById('saved-view-select').dispatch('change');
    expect(shared.checked).toBe(true);
    expect(shared.disabled).toBe(true);

    doc.getElementById('saved-view-name').value = 'My view';
    doc.getElementById('saved-view-save').dispatch('click');
    await new Promise((resolve) => setTimeout(resolve, 0));

    expect(posted.name).toBe('My view');
    expect(posted.is_shared).toBe(false);
  });
});
