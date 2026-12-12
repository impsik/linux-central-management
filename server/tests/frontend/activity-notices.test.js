import { describe, expect, it } from 'vitest';
import fs from 'node:fs';
import vm from 'node:vm';

const script = fs.readFileSync(new URL('../../app/templates/fleet-phase3.js', import.meta.url), 'utf8');
const window = {};
vm.runInNewContext(script, { window });

describe('shared activity notices', () => {
  it('escapes search text and separates the headline from the explanation', () => {
    const classes = new Set();
    const status = { classList: { toggle: (key, on) => on ? classes.add(key) : classes.delete(key) } };
    window.showActivity(status, 'Searching <hosts>', 'Looking for <b>abc</b> & def.');
    expect(classes.has('is-busy')).toBe(true);
    expect(status.innerHTML).toContain('<strong>Searching &lt;hosts&gt;</strong>');
    expect(status.innerHTML).toContain('class="activity-detail">Looking for &lt;b&gt;abc&lt;/b&gt; &amp; def.');
    expect(window.activityNotice('Searching <hosts>', 'Looking for <b>abc</b> & def.')).toContain(status.innerHTML);
  });

  it('removes the accessible busy notice when a table reaches an empty or error state', () => {
    const body = {};
    window.setTableState(body, 3, 'loading', 'Loading…');
    expect(body.innerHTML).toContain('class="scan-notice is-busy" role="status"');
    for (const kind of ['empty', 'error']) {
      window.setTableState(body, 3, kind, 'No data');
      expect(body.innerHTML).not.toContain('is-busy');
      expect(body.innerHTML).not.toContain('activity-detail');
    }
  });
});
