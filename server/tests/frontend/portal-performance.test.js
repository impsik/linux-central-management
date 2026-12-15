import { afterEach, expect, it, vi } from 'vitest';
import fs from 'node:fs';
import vm from 'node:vm';

const template = name => fs.readFileSync(new URL('../../app/templates/' + name, import.meta.url), 'utf8');
const source = template('fleet-performance.js');

afterEach(() => vi.useRealTimers());

async function dashboard() {
  vi.useFakeTimers();
  const element = () => ({
    parentElement: {}, setAttribute() {}, append() {}, replaceChildren() {}, getClientRects: () => [{}],
  });
  const fields = { open: element() };
  for (const [, id] of template('performance.html').matchAll(/id="perf-([^"]+)"/g)) fields[id] = element();
  fields.panel.hidden = true;
  const document = { getElementById: id => fields[id.slice(5)], createElement: element };
  const schedule = { mode: 'interval', scope: 'inventory', at: '02:00', zone: 'Europe/Tallinn' };
  const fetch = vi.fn(async () => ({
    ok: true, json: async () => ({
      online: true, enabled: true, activity: {}, last: {}, releases: ['noble'], jobs: [], interval: 43200, schedule,
    }),
  }));
  vm.runInNewContext(source, { window: {}, document, fetch, setTimeout, clearTimeout });
  fields.open.onclick();
  await vi.advanceTimersByTimeAsync(0);
  return { fields, fetch, document };
}

it('handles select change without input and preserves unsaved time across refreshes', async () => {
  const { fields, fetch } = await dashboard();
  expect(fields.at.disabled).toBe(true);
  fields.mode.value = 'daily';
  fields.form.onchange();
  expect(fields.at.parentElement.hidden).toBe(false);
  expect(fields.zone.disabled).toBe(false);
  fields.at.value = '03:15';
  fields.form.oninput();
  await vi.advanceTimersByTimeAsync(5000);
  expect(fetch).toHaveBeenCalledTimes(2);
  expect(fields.mode.value).toBe('daily');
  expect(fields.at.value).toBe('03:15');
  expect(fields.sync.disabled).toBe(true);
  expect(fields.save.disabled).toBe(false);
});

it('does not poll while the tab is hidden or the performance panel is closed', async () => {
  const { fields, fetch, document } = await dashboard();
  document.hidden = true;
  await vi.advanceTimersByTimeAsync(15000);
  expect(fetch).toHaveBeenCalledTimes(1);
  document.hidden = false;
  await vi.advanceTimersByTimeAsync(5000);
  expect(fetch).toHaveBeenCalledTimes(2);
  fields.open.onclick();
  await vi.advanceTimersByTimeAsync(15000);
  expect(fetch).toHaveBeenCalledTimes(2);
});
