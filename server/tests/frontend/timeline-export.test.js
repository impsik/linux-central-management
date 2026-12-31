import fs from 'node:fs';
import vm from 'node:vm';
import { expect, it } from 'vitest';

const app = fs.readFileSync(new URL('../../app/templates/fleet-app.js', import.meta.url), 'utf8');
const download = app.slice(app.indexOf('function downloadHostTimeline('), app.indexOf('let hostPatchRequest;'));

function exportTimeline(items, kind) {
  let exported;
  const browser = {
    hostTimelineFilteredItems: () => items,
    hostTimelineFilter: 'all',
    Blob, showToast() {},
    document: { createElement: () => ({ click() {}, remove() {} }), body: { appendChild() {} } },
    URL: { createObjectURL(blob) { exported = blob; }, revokeObjectURL() {} },
  };
  vm.runInNewContext(download, browser);
  browser.downloadHostTimeline(kind);
  return exported.text();
}

it('exports formula-like timeline text as literal CSV cells, preserving numeric exit codes and raw JSON', async () => {
  const items = ['=1+2', '+name', '-name', '@name', '  =1', '＝1'].map(created_by => ({ exit_code: -1, created_by }));
  const csv = await exportTimeline(items, 'csv');
  expect(csv.split('\n').slice(1)).toEqual(items.map(item => ",,,,-1,,,'" + item.created_by));
  expect(JSON.parse(await exportTimeline(items, 'json'))).toEqual(items);
});

it('keeps quotes, separators and line breaks inside a single timeline CSV cell', async () => {
  const items = [{ created_by: 'team, "one"\rname' }, { created_by: '\tuser' }, { created_by: 'a;b' }];
  const csv = await exportTimeline(items, 'csv');
  expect(csv).toContain(',,,,,,,"team, ""one""\rname"\n,,,,,,,"\'\tuser"\n,,,,,,,"a;b"');
});
