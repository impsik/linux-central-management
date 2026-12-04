import { describe, it, expect } from 'vitest';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';

function loadScript(filePath, globals = {}) {
  const code = fs.readFileSync(filePath, 'utf8');
  const windowObj = {
    window: null,
    document: {},
    console,
    ...globals,
  };
  windowObj.window = windowObj;
  const context = vm.createContext(windowObj);
  vm.runInContext(code, context, { filename: filePath });
  return context;
}

describe('phase3 host metadata payload normalization', () => {
  const root = path.resolve(path.dirname(new URL(import.meta.url).pathname), '../../..');
  const scriptPath = path.join(root, 'server/app/templates/fleet-phase3-host-actions.js');
  const indexPath = path.join(root, 'server/app/templates/index.html');
  const appPath = path.join(root, 'server/app/templates/fleet-app.js');

  it('trims hostname/role/team/owner and drops blank env keys', () => {
    const ctx = loadScript(scriptPath);
    const fn = ctx.phase3HostActions.normalizeHostMetadataPayload;

    const got = fn({
      hostname: '  web-01  ',
      role: '  app  ',
      team: '  Linux, Database  ',
      owner: '  operator-a  ',
      env: {
        ' FOO ': '  bar ',
        '': 'x',
        '   ': 'y',
      },
    });

    expect(got).toEqual({
      hostname: 'web-01',
      role: 'app',
      team: 'Linux, Database',
      owner: 'operator-a',
      env: { FOO: 'bar' },
    });
  });

  it('preserves explicit blank owner so metadata save can clear host owner access', () => {
    const ctx = loadScript(scriptPath);
    const fn = ctx.phase3HostActions.normalizeHostMetadataPayload;

    const got = fn({
      hostname: 'srv-1',
      role: 'db',
      owner: '   ',
      env: {},
    });

    expect(got.owner).toBe('');
  });

  it('renders labeled metadata fields and a searchable owner selector in the edit dialog', () => {
    const html = fs.readFileSync(indexPath, 'utf8');
    expect(html).toContain('<dialog id="host-meta-dialog"');
    expect(html).toContain('<label for="host-meta-team">Team</label>');
    expect(html).toContain('id="host-meta-team"');
    expect(html).toContain('id="host-meta-owner-search"');
    expect(html).toContain('<select id="host-meta-owner"');
    expect(html).toContain('<option value="">Unassigned</option>');
    expect(html).toContain('<details id="host-meta-advanced"');
  });

  it('shows the assigned owner beside the team and displays Unassigned when cleared', () => {
    const badges = { innerHTML: '' };
    const ctx = loadScript(scriptPath, {
      document: { getElementById: id => id === 'server-info-labels' ? badges : null },
      escapeHtml: value => value.replaceAll('<', '&lt;'),
    });
    const render = ctx.phase3HostActions.renderHostAssignments;

    render({ labels: { team: 'OSS', owner: 'user<1' } });
    expect(badges.innerHTML).toContain('<dt>Team</dt><dd>OSS</dd>');
    expect(badges.innerHTML).toContain('<dt>Owner</dt><dd>user&lt;1</dd>');

    render({ labels: { team: 'OSS' } });
    expect(badges.innerHTML).toContain('<dt>Team</dt><dd>OSS</dd>');
    expect(badges.innerHTML).toContain('<dt>Owner</dt><dd>Unassigned</dd>');
    expect(badges.innerHTML).toContain('<dt>Server role</dt><dd>Unspecified</dd>');
  });

  it('refreshes dashboard host data after metadata save', () => {
    const app = fs.readFileSync(appPath, 'utf8');
    expect(app).toContain('onMetadataSaved: (updatedHost) => {');
    expect(app).toContain('loadHostsTable()');
    expect(app).toContain('loadHosts()');
  });
});
