import { describe, it, expect } from 'vitest';
import fs from 'node:fs';
import vm from 'node:vm';
import path from 'node:path';

describe('hosts row actions menu', () => {
  const root = path.resolve(path.dirname(new URL(import.meta.url).pathname), '../../..');
  const overviewPath = path.join(root, 'server/app/templates/fleet-phase3-overview.js');
  const src = fs.readFileSync(overviewPath, 'utf8');

  it('renders a real host actions menu trigger in the hosts table actions cell', () => {
    expect(src).toContain('host-actions-toggle');
    expect(src).toContain('host-actions-menu');
    expect(src).toContain('Actions ▾');
    expect(src).toContain('aria-haspopup="menu" aria-expanded="false"');
  });

  it('includes only full-upgrade, reboot, and remove actions in the host menu', () => {
    const menu = src.slice(src.indexOf('class="host-actions-menu"'), src.indexOf('const lastSeen ='));
    expect(menu).toContain('host-reboot-action');
    expect(menu).toContain('host-upgrade-reboot-action');
    expect(menu).toContain('host-remove-action');
    expect(menu).toContain('Install all updates and reboot');
    expect(menu).toContain('Reboot');
    expect(menu).toContain('Remove host');

    expect(menu.match(/<button\b/g)).toHaveLength(3);
  });

  it('routes the host full-upgrade action through dist-upgrade and separately queues reboot', () => {
    const marker = "const upgradeRebootBtn = tr.querySelector('.host-upgrade-reboot-action');";
    const start = src.indexOf(marker);
    expect(start).toBeGreaterThanOrEqual(0);
    const section = src.slice(start, start + 4200);

    expect(section).toContain("body: JSON.stringify({ action: 'dist-upgrade', agent_ids: [agentId] })");
    expect(section).toContain("await fetch('/jobs/dist-upgrade'");
    expect(section).toContain("await fetch(`/hosts/${encodeURIComponent(agentId)}/reboot`");
    expect(section).not.toContain("await fetch('/patching/campaigns/security-updates'");
  });

  it.each([
    // trigger top, viewport width/height, expected menu left/top and height limit
    [100, 1280, 800, 982, 136, 656],
    [760, 1280, 800, 982, 556, 748],
    [110, 250, 220, 8, 8, 98],
    [50, 320, 220, 22, 86, 126],
  ])('positions a menu at y=%i in a %i × %i viewport', (top, width, height, left, y, limit) => {
    const core = fs.readFileSync(path.join(root, 'server/app/templates/fleet-phase3-core-ui.js'), 'utf8');
    const window = { addEventListener() {} };
    const document = { documentElement: { clientWidth: width, clientHeight: height }, addEventListener() {} };
    vm.runInNewContext(core, { window, document });
    const trigger = { getBoundingClientRect: () => ({ top, bottom: top + 32, left: width - 80, right: width }) };
    const panel = {
      style: { maxHeight: '40px' },
      getBoundingClientRect() {
        expect(this.style.maxHeight).toBe('none');
        return { width: parseFloat(this.style.width), height: 200 };
      },
    };
    window.fleetMenus.positionByTrigger(trigger, panel);
    expect(panel.style).toMatchObject({
      top: y + 'px', left: left + 'px', maxHeight: limit + 'px', width: Math.min(width - 16, 290) + 'px',
    });
  });
});
