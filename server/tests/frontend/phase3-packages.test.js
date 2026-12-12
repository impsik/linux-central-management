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
  };
  windowObj.window = windowObj;
  const context = vm.createContext(windowObj);
  const shared = { window: {} };
  vm.runInNewContext(fs.readFileSync(path.join(path.dirname(filePath), 'fleet-phase3.js'), 'utf8'), shared);
  context.activityNotice = shared.window.activityNotice;
  context.showActivity = shared.window.showActivity;
  vm.runInContext(code, context, { filename: filePath });
  return context;
}

describe('phase3 packages UI', () => {
  const root = path.resolve(path.dirname(new URL(import.meta.url).pathname), '../../..');
  const pkgPath = path.join(root, 'server/app/templates/fleet-phase3-packages.js');

  it.each([
    ['upgrade', 'install --only-upgrade'],
    ['reinstall', 'install --reinstall'],
    ['remove', 'remove'],
  ])('builds native interactive commands for %s', (action, aptAction) => {
    const { buildInteractivePackageCommand } = loadBrowserScript(pkgPath).phase3Packages;
    expect(buildInteractivePackageCommand('dpkg', action, ['libc6:amd64']))
      .toBe(`sudo apt-get ${aptAction} -- 'libc6:amd64'`);
    const rpmCommand = buildInteractivePackageCommand('rpm', action, ['bind-libs.x86_64']);
    expect(rpmCommand).toContain('dnf dnf5 yum');
    expect(rpmCommand).toContain(`"$manager" ${action} -- "$@"`);
    expect(rpmCommand).toContain("'bind-libs.x86_64'");
    expect(rpmCommand).not.toContain('apt-get');
    expect(rpmCommand).not.toContain(' -y ');
  });

  it('refuses interactive actions with an unknown manager or invalid package name', () => {
    const { buildInteractivePackageCommand } = loadBrowserScript(pkgPath).phase3Packages;
    expect(() => buildInteractivePackageCommand(null, 'upgrade', ['curl'])).toThrow('package manager is unknown');
    expect(() => buildInteractivePackageCommand('rpm', 'upgrade', ['curl\n'])).toThrow('valid package names');
  });

  it('renders CVE chip and applies cve-only filter', async () => {
    const elements = {
      'packages-list': { innerHTML: '' },
      'packages-meta': { textContent: '' },
      'package-info': { innerHTML: '' },
    };

    const ctx = loadBrowserScript(pkgPath, {
      document: {
        getElementById: (id) => elements[id] || null,
        querySelectorAll: () => [],
      },
      fetch: async () => ({
        ok: true,
        json: async () => ({
          total: 2,
          packages: [
            { name: 'openssl', version: '1.0', cves: ['CVE-2024-0001', 'CVE-2024-0002'] },
            { name: 'curl', version: '1.0', cves: [] },
          ],
        }),
      }),
      escapeHtml: (s) => String(s),
      URLSearchParams,
    });

    await ctx.phase3Packages.loadPackages({ getState: () => ({ packagesCvesOnly: true, packagesSortBy: 'name', selectedPackages: new Set() }) }, 'agent-1');

    expect(elements['packages-list'].innerHTML).toContain('openssl');
    expect(elements['packages-list'].innerHTML).toContain('tabindex="0"');
    expect(elements['packages-list'].innerHTML).toContain('CVE 2');
    expect(elements['packages-list'].innerHTML).not.toContain('curl');
  });

  it('sorts by cve count desc and asc', async () => {
    const elements = {
      'packages-list': { innerHTML: '' },
      'packages-meta': { textContent: '' },
      'package-info': { innerHTML: '' },
    };

    const baseWindow = {
      document: {
        getElementById: (id) => elements[id] || null,
        querySelectorAll: () => [],
      },
      fetch: async () => ({
        ok: true,
        json: async () => ({
          total: 3,
          packages: [
            { name: 'b', version: '1.0', cves: ['CVE-1'] },
            { name: 'a', version: '1.0', cves: ['CVE-1', 'CVE-2'] },
            { name: 'c', version: '1.0', cves: [] },
          ],
        }),
      }),
      escapeHtml: (s) => String(s),
      URLSearchParams,
    };

    const ctx = loadBrowserScript(pkgPath, baseWindow);

    await ctx.phase3Packages.loadPackages({ getState: () => ({ packagesCvesOnly: false, packagesSortBy: 'cve-desc', selectedPackages: new Set() }) }, 'agent-1');
    const descHtml = elements['packages-list'].innerHTML;
    const descOrder = Array.from(new Set(Array.from(descHtml.matchAll(/data-pkg="([^"]+)"/g)).map((m) => m[1])));
    expect(descOrder).toEqual(['a', 'b', 'c']);

    await ctx.phase3Packages.loadPackages({ getState: () => ({ packagesCvesOnly: false, packagesSortBy: 'cve-asc', selectedPackages: new Set() }) }, 'agent-1');
    const ascHtml = elements['packages-list'].innerHTML;
    const ascOrder = Array.from(new Set(Array.from(ascHtml.matchAll(/data-pkg="([^"]+)"/g)).map((m) => m[1])));
    expect(ascOrder).toEqual(['c', 'b', 'a']);
  });

  it('shows full CVE IDs in package details for selected package', async () => {
    const elements = {
      'packages-list': { innerHTML: '' },
      'packages-meta': { textContent: '' },
      'package-info': { hidden: true },
      'package-info-content': { innerHTML: '' },
    };

    const ctx = loadBrowserScript(pkgPath, {
      document: {
        getElementById: (id) => elements[id] || null,
        querySelectorAll: () => [],
      },
      fetch: async (url) => {
        if (String(url).includes('/info')) {
          return {
            ok: true,
            json: async () => ({ name: 'openssl', installed_version: '1.0', candidate_version: '1.1', summary: 'sum', description: 'desc' }),
          };
        }
        return {
          ok: true,
          json: async () => ({
            total: 1,
            packages: [
              { name: 'openssl', version: '1.0', cves: ['CVE-2024-0001', 'CVE-2024-0002'] },
            ],
          }),
        };
      },
      escapeHtml: (s) => String(s),
      URLSearchParams,
    });

    await ctx.phase3Packages.loadPackages({ getState: () => ({ packagesCvesOnly: false, packagesSortBy: 'name', selectedPackages: new Set(), currentPackageName: null }) }, 'agent-1');
    await ctx.phase3Packages.loadPackageInfo({ getState: () => ({}) }, 'agent-1', 'openssl');

    expect(elements['package-info-content'].innerHTML).toContain('CVE-2024-0001');
    expect(elements['package-info-content'].innerHTML).toContain('CVE-2024-0002');
  });

  it('shows DNF links, candidate and scheduled time for only the selected host and architecture', async () => {
    const content = { innerHTML: '' };
    const elements = {
      'packages-list': {}, 'packages-meta': {}, 'package-info': {}, 'package-info-content': content,
    };
    const inventory = {
      package_manager: 'rpm', rpm_cves_checked_at: '2026-12-12T14:00:00Z',
      scheduled_cves: { 'CVE-2026-107364': '2026-12-12T17:13:00Z' },
      packages: [
        { name: 'krb5-libs', arch: 'i686', version: '1', cves: [] },
        { name: 'krb5-libs', arch: 'x86_64', version: '1', candidate_version: '2.el9',
          cves: ['CVE-2026-107364', 'CVE-2026-107708'] },
      ],
    };
    const { phase3Packages } = loadBrowserScript(pkgPath, {
      document: { getElementById: id => elements[id], querySelectorAll: () => [] },
      fetch: async url => ({ ok: true, json: async () => url.endsWith('/info') ? { installed_version: '1' } : inventory }),
      escapeHtml: String, URLSearchParams,
    });
    await phase3Packages.loadPackages({}, 'rhel');
    await phase3Packages.loadPackageInfo({}, 'rhel', 'krb5-libs', 'x86_64');
    expect(content.innerHTML).toContain('2.el9');
    expect(content.innerHTML).toContain('Scheduled by CVE patch policy');
    expect(content.innerHTML).toContain('2026-12-12T17:13:00Z');
    expect(content.innerHTML).toMatch(/CVE-2026-107364.*Other linked CVEs.*CVE-2026-107708/);
    await phase3Packages.loadPackageInfo({}, 'rhel', 'krb5-libs', 'i686');
    expect(content.innerHTML).toContain('Linked CVEs: none');
    await phase3Packages.loadPackageInfo({}, 'other', 'krb5-libs', 'x86_64');
    expect(content.innerHTML).not.toContain('CVE-2026-107364');
    inventory.rpm_cves_checked_at = null;
    await phase3Packages.loadPackages({}, 'rhel');
    await phase3Packages.loadPackageInfo({}, 'rhel', 'krb5-libs', 'i686');
    expect(content.innerHTML).toContain('no recent DNF scan');
  });

  it('moves package focus with the arrows and opens details with Enter without changing the search or bulk selection', () => {
    const document = { querySelectorAll: () => [], addEventListener: () => {} };
    const cards = ['libcurl', 'libcurl-minimal'].map((pkg, index) => ({
      dataset: { pkg },
      matches: selector => selector === '.package-card',
      tabIndex: index === 0 ? 0 : -1,
      focus() { document.activeElement = this; },
    }));
    cards[0].nextElementSibling = cards[1];
    cards[1].previousElementSibling = cards[0];
    const listeners = {};
    const search = {
      value: 'libcurl',
      addEventListener: (type, listener) => { listeners[`search-${type}`] = listener; },
    };
    const list = {
      addEventListener: (type, listener) => { listeners[`list-${type}`] = listener; },
      querySelector: () => cards.find(card => card.tabIndex === 0),
      querySelectorAll: () => cards,
    };
    const info = { hidden: true };
    const elements = {
      'packages-search': search,
      'packages-list': list,
      'package-info': info,
      'package-info-content': {},
    };
    document.getElementById = id => elements[id] || null;
    const selectedPackages = new Set(['libcurl']);
    const state = {
      currentAgentId: 'agent-1', currentPackageName: null, packagesSearchQuery: search.value, selectedPackages,
    };
    const ctx = loadBrowserScript(pkgPath, {
      document,
      fetch: async () => ({ ok: true, json: async () => ({ name: 'libcurl-minimal' }) }),
      escapeHtml: String,
    });
    ctx.phase3Packages.initPackagesSearch({
      getState: () => state,
      setState: patch => Object.assign(state, patch),
    });
    function press(control, key, target) {
      let prevented = false;
      listeners[`${control}-keydown`]({ key, target, preventDefault: () => { prevented = true; } });
      return prevented;
    }

    expect(press('search', 'ArrowDown', search)).toBe(true);
    expect(document.activeElement).toBe(cards[0]);
    expect(press('list', 'ArrowDown', cards[0])).toBe(true);
    expect(document.activeElement).toBe(cards[1]);
    expect(cards.map(card => card.tabIndex)).toEqual([-1, 0]);
    press('list', 'ArrowUp', cards[1]);
    expect(document.activeElement).toBe(cards[0]);
    press('search', 'ArrowUp', search);
    expect(document.activeElement).toBe(cards[1]);
    expect(info.hidden).toBe(true);

    expect(press('list', 'Enter', { matches: () => false })).toBe(false);
    expect(info.hidden).toBe(true);
    expect(press('list', 'Enter', cards[1])).toBe(true);
    expect(info.hidden).toBe(false);
    expect(state.currentPackageName).toBe('libcurl-minimal');
    expect(state.packagesSearchQuery).toBe('libcurl');
    expect(search.value).toBe('libcurl');
    expect(state.selectedPackages).toBe(selectedPackages);
  });

  it('opens details on selection and keeps them hidden when a filter removes that package', async () => {
    const info = { hidden: true };
    const content = { innerHTML: '' };
    const selected = { currentAgentId: 'agent-1', currentPackageName: null };
    const elements = {
      'package-info': info,
      'package-info-content': content,
      'packages-list': { innerHTML: '' },
      'packages-meta': { textContent: '' },
    };
    let finishDetails;
    const details = new Promise(resolve => { finishDetails = resolve; });
    const ctx = loadBrowserScript(pkgPath, {
      document: { getElementById: (id) => elements[id] || null, querySelectorAll: () => [] },
      fetch: async (url) => String(url).endsWith('/info')
        ? details
        : { ok: true, json: async () => ({ total: 0, packages: [] }) },
      escapeHtml: String,
      URLSearchParams,
    });
    const state = {
      getState: () => selected,
      setState: (patch) => Object.assign(selected, patch),
    };

    const selection = ctx.phase3Packages.selectPackage(state, 'expat');
    expect(info.hidden).toBe(false);
    expect(content.innerHTML).toContain('Loading package info');

    selected.packagesSearchQuery = 'openssl';
    await ctx.phase3Packages.loadPackages(state, 'agent-1');
    expect(selected.currentPackageName).toBeNull();
    expect(info.hidden).toBe(true);

    finishDetails({ ok: true, json: async () => ({ name: 'expat', summary: 'Late details' }) });
    await selection;
    expect(info.hidden).toBe(true);
    expect(content.innerHTML).toBe('');
  });

  it.each(['click', 'Escape'])('closes package details using %s without changing search or bulk selections', async (trigger) => {
    const info = { hidden: true };
    const content = { innerHTML: '' };
    let close;
    let keydown;
    let inPackages = true;
    let modalOpen = false;
    let focused = false;
    let active = true;
    let finishDetails;
    const details = new Promise(resolve => { finishDetails = resolve; });
    const search = {
      value: 'expat',
      addEventListener: () => {},
      focus: () => { focused = true; },
    };
    const elements = {
      'packages-search': search,
      'packages-tab': { classList: { contains: () => inPackages } },
      'package-info': info,
      'package-info-content': content,
      'package-info-close': { addEventListener: (event, handler) => { if (event === 'click') close = handler; } },
    };
    const selectedPackages = new Set(['expat']);
    const selected = {
      currentAgentId: 'agent-1', currentPackageName: 'expat', packagesSearchQuery: 'expat', selectedPackages,
    };
    const state = { getState: () => selected, setState: patch => Object.assign(selected, patch) };
    const ctx = loadBrowserScript(pkgPath, {
      document: {
        getElementById: id => elements[id] || null,
        addEventListener: (event, handler) => { if (event === 'keydown') keydown = handler; },
        querySelector: () => modalOpen ? {} : null,
        querySelectorAll: selector => selector === '.package-card.active'
          ? [{ classList: { remove: () => { active = false; } } }]
          : [],
      },
      fetch: () => details,
      escapeHtml: String,
    });

    ctx.phase3Packages.initPackagesSearch(state);
    const pending = ctx.phase3Packages.loadPackageInfo(state, 'agent-1', 'expat');
    expect(info.hidden).toBe(false);
    if (trigger === 'click') {
      close();
    } else {
      let prevented = false;
      const event = { key: 'Escape', preventDefault: () => { prevented = true; } };
      inPackages = false;
      keydown(event);
      inPackages = true;
      modalOpen = true;
      keydown(event);
      modalOpen = false;
      keydown({ ...event, isComposing: true });
      expect(prevented).toBe(false);
      expect(info.hidden).toBe(false);

      keydown(event);
      expect(prevented).toBe(true);
    }

    expect(info.hidden).toBe(true);
    expect(active).toBe(false);
    expect(focused).toBe(true);
    expect(search.value).toBe('expat');
    expect(selected.packagesSearchQuery).toBe('expat');
    expect(selected.selectedPackages).toBe(selectedPackages);
    expect(selected.currentPackageName).toBeNull();

    finishDetails({ ok: true, json: async () => ({ name: 'expat' }) });
    await pending;
    expect(info.hidden).toBe(true);
    expect(content.innerHTML).toBe('');
  });

  it('reports an inventory refresh failure instead of announcing success', async () => {
    const progress = {};
    const elements = {
      'host-package-progress': progress,
      'packages-tab': { classList: { contains: () => true } },
    };
    const ctx = loadBrowserScript(pkgPath, {
      document: { getElementById: (id) => elements[id] || null },
      fetch: async () => ({ ok: true, json: async () => ({ job_id: 'inventory-job' }) }),
      pollJob: async () => ({
        runs: [{ agent_id: 'agent-1', status: 'failed', error: 'package inventory upload failed (HTTP 500)' }],
      }),
      renderJobProgress: (root, state) => { root.state = { ...state }; },
    });

    await ctx.phase3Packages.refreshPackagesNow({ getState: () => ({ currentAgentId: 'agent-1' }) }, 'agent-1');

    expect(progress.state).toMatchObject({
      outcome: 'failed', status: 'package inventory upload failed (HTTP 500)', jobId: 'inventory-job',
    });
  });

  it.each([
    { scenario: 'saved inventory', collectedAt: '2026-11-22T17:00:00Z', packages: [{ name: 'expat' }], expected: 0 },
    { scenario: 'saved inventory with no search matches', collectedAt: '2026-11-22T17:00:00Z', packages: [], expected: 0 },
    { scenario: 'missing inventory', collectedAt: null, packages: [], expected: 1 },
  ])('queues the expected inventory refreshes on opening with $scenario', async ({ collectedAt, packages, expected }) => {
    const elements = {
      'packages-tab': { classList: { contains: () => true } },
      'packages-list': { innerHTML: '' },
      'packages-meta': { textContent: '' },
      'package-info': { hidden: true },
    };
    let refreshes = 0;
    const ctx = loadBrowserScript(pkgPath, {
      document: { getElementById: id => elements[id] || null, querySelectorAll: () => [] },
      fetch: async (url) => {
        if (String(url).includes('/refresh')) {
          refreshes++;
          return { ok: true, json: async () => ({ job_id: 'inventory-job' }) };
        }
        return { ok: true, json: async () => ({ packages, collected_at: collectedAt }) };
      },
      pollJob: () => new Promise(() => {}),
      escapeHtml: String,
      URLSearchParams,
    });
    const state = { getState: () => ({ currentAgentId: 'agent-1' }) };

    await ctx.phase3Packages.loadPackages(state, 'agent-1', { refreshIfMissing: true });
    await ctx.phase3Packages.loadPackages(state, 'agent-1', { refreshIfMissing: true });

    expect(refreshes).toBe(expected);
    if (!packages.length) {
      expect(elements['packages-list'].innerHTML).toContain(
        collectedAt ? 'No packages match your search' : 'No package inventory available yet'
      );
    }
  });

  it('keeps the confirmed refresh status after rendering the package list', async () => {
    const progress = {};
    const elements = {
      'host-package-progress': progress,
      'packages-tab': { classList: { contains: () => true } },
      'packages-list': { innerHTML: '' },
      'packages-meta': { textContent: '' },
      'package-info': { innerHTML: '' },
    };
    const ctx = loadBrowserScript(pkgPath, {
      document: { getElementById: (id) => elements[id] || null, querySelectorAll: () => [] },
      fetch: async (url) => ({
        ok: true,
        json: async () => String(url).includes('/refresh')
          ? { job_id: 'inventory-job' }
          : { total: 1, packages: [{ name: 'expat', version: '2.5.0' }] },
      }),
      pollJob: async () => ({ runs: [{ agent_id: 'agent-1', status: 'success' }] }),
      escapeHtml: String,
      URLSearchParams,
      renderJobProgress: (root, state) => { root.state = { ...state }; },
    });

    await ctx.phase3Packages.refreshPackagesNow({ getState: () => ({ currentAgentId: 'agent-1' }) }, 'agent-1');

    expect(elements['packages-list'].innerHTML).toContain('expat');
    expect(progress.state).toMatchObject({ outcome: 'success', status: 'Package inventory refreshed.' });
  });

  it('keeps the active job and its result associated with the host that started it', async () => {
    const progress = {};
    const elements = {
      'host-package-progress': progress,
      'packages-tab': { classList: { contains: () => true } },
      'packages-list': { innerHTML: '' },
      'packages-meta': { textContent: '' },
      'package-info': {},
    };
    let updateJob;
    let finishJob;
    const ctx = loadBrowserScript(pkgPath, {
      document: { getElementById: (id) => elements[id] || null, querySelectorAll: () => [] },
      fetch: async (url) => ({ ok: true, json: async () => url.includes('/refresh')
        ? { job_id: 'inventory-job' }
        : { packages: [], collected_at: '2026-12-07T18:00:00Z' } }),
      pollJob: async (_jobId, _status, _timeout, onUpdate) => {
        updateJob = onUpdate;
        return new Promise(resolve => { finishJob = resolve; });
      },
      renderJobProgress: (root, state) => { root.state = state && { ...state }; },
      URLSearchParams,
    });
    const state = { currentAgentId: 'agent-1' };
    const view = { getState: () => state };
    const refreshing = ctx.phase3Packages.refreshPackagesNow(view, 'agent-1');
    await Promise.resolve();
    await Promise.resolve();
    await Promise.resolve();
    expect(progress.state).toMatchObject({ outcome: 'active' });
    state.currentAgentId = 'agent-2';
    await ctx.phase3Packages.loadPackages(view, 'agent-2');
    updateJob({ runs: [{ agent_id: 'agent-1', status: 'running' }] });
    expect(progress.state).toBeUndefined();
    finishJob({ runs: [{ agent_id: 'agent-1', status: 'success' }] });
    await refreshing;
    state.currentAgentId = 'agent-1';
    await ctx.phase3Packages.loadPackages(view, 'agent-1');
    expect(progress.state).toMatchObject({ outcome: 'success', status: 'Package inventory refreshed.' });
  });
});
