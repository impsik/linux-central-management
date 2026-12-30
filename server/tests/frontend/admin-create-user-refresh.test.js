import { describe, it, expect, vi } from 'vitest';
import vm from 'node:vm';
import fs from 'node:fs';
import path from 'node:path';

describe('admin create-user refresh behavior', () => {
  const root = path.resolve(path.dirname(new URL(import.meta.url).pathname), '../../..');
  const filePath = path.join(root, 'server/app/templates/fleet-phase3-auth-ui.js');
  const src = fs.readFileSync(filePath, 'utf8');

  it('refreshes admin users and audit after successful user creation', () => {
    expect(src).toContain("if (typeof window.loadAdminUsers === 'function')");
    expect(src).toContain('await window.loadAdminUsers()');
    expect(src).toContain("if (typeof window.loadAdminAudit === 'function')");
    expect(src).toContain('await window.loadAdminAudit()');
  });

  it.each([true, false])('redirects after password reset only when login_required is true (%s)', async (loginRequired) => {
    const replace = vi.fn();
    const fields = new Map();
    function getElementById(id) {
      if (!fields.has(id)) {
        fields.set(id, { value: 'sample', addEventListener(event, handler) { this[event] = handler; } });
      }
      return fields.get(id);
    }
    const context = vm.createContext({
      window: { location: { replace } },
      document: { getElementById },
      fetch: async () => ({ ok: true, json: async () => ({ login_required: loginRequired }) }),
      showToast: vi.fn(),
      setResetStatus: vi.fn(),
    });
    vm.runInContext(src, context);
    context.initAdminPanel();
    const button = getElementById('reset-password-btn');
    button.click({ preventDefault() {} });
    await vi.waitFor(() => expect(button.disabled).toBe(false));
    expect(getElementById('reset-password').value).toBe('');
    if (loginRequired) expect(replace).toHaveBeenCalledWith('/login');
    else expect(replace).not.toHaveBeenCalled();
  });
});
