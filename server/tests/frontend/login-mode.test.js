import { describe, expect, it, vi } from 'vitest';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const html = readFileSync(new URL('../../app/templates/login.html', import.meta.url), 'utf8');
const script = html.match(/<script nonce="__CSP_NONCE__">([\s\S]*?)<\/script>/)[1];

async function openLoginPage(adEnabled) {
  const elements = new Map();
  const document = {
    getElementById(id) {
      if (id === 'toast-container') return null;
      if (!elements.has(id)) {
        const events = new Map();
        elements.set(id, {
          value: '',
          style: {},
          classList: { toggle: vi.fn() },
          focus: vi.fn(),
          addEventListener: (type, handler) => events.set(type, handler),
          click: () => events.get('click')?.(),
        });
      }
      return elements.get(id);
    },
  };
  const fetch = vi.fn(async (path) => path === '/auth/admin-info'
    ? { ok: true, json: async () => ({ ad_enabled: adEnabled }) }
    : { ok: false, json: async () => ({ detail: 'Test response' }) });
  const context = vm.createContext({ document, fetch, setTimeout: vi.fn(), console: { error: vi.fn() } });
  await vm.runInContext(script, context);
  return {
    get: id => elements.get(id),
    login: () => vm.runInContext('login()', context),
    fetch,
  };
}

describe('login mode switch', () => {
  it('switches back to Active Directory in the same page and uses the correct endpoint', async () => {
    const { get, fetch, login } = await openLoginPage(true);
    const mode = get('login-mode');
    const toggle = get('local-link');
    expect(mode.textContent).toBe('Active Directory');
    expect(toggle.textContent).toBe('Use a Local User');

    toggle.click();
    expect(mode.textContent).toBe('Local user');
    expect(toggle.textContent).toBe('Back to Active Directory');
    expect(toggle.style.display).toBe('block');
    expect(get('local-actions').style.display).toBe('block');
    await login();
    expect(fetch).toHaveBeenLastCalledWith('/auth/login', expect.objectContaining({ method: 'POST' }));

    get('p').value = 'test-password';
    toggle.click();
    expect(mode.textContent).toBe('Active Directory');
    expect(toggle.textContent).toBe('Use a Local User');
    expect(get('local-actions').style.display).toBe('none');
    expect(get('btn').style.display).toBe('');
    expect(get('p').value).toBe('');
    expect(get('u').focus).toHaveBeenCalled();
    await login();
    expect(fetch).toHaveBeenLastCalledWith('/auth/ad/login', expect.objectContaining({ method: 'POST' }));
  });

  it('offers local login when Active Directory is disabled', async () => {
    const { get, login, fetch } = await openLoginPage(false);
    expect(get('login-mode').textContent).toBe('Local user');
    expect(get('local-link').style.display).toBe('none');
    expect(get('btn').textContent).toBe('Login');
    await login();
    expect(fetch).toHaveBeenLastCalledWith('/auth/login', expect.objectContaining({ method: 'POST' }));
  });
});
