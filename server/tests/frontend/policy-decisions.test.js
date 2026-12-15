import fs from 'node:fs';
import vm from 'node:vm';
import { describe, expect, it } from 'vitest';

const window = {};
vm.runInNewContext(fs.readFileSync(new URL('../../app/templates/fleet-cronjobs-ui.js', import.meta.url), 'utf8'), {window});
const {planGroup, decisionLabel} = window.fleetCronjobsUi;

describe('CVE policy filters and preview wording', () => {
  it.each([
    ['scheduled', 'nightly', 'nightly', 'Would install nightly'],
    ['scheduled', 'weekly', 'weekly', 'Would install weekly'],
    ['scheduled', 'immediate', 'window', 'Would install during maintenance'],
    ['immediate', 'immediate', 'immediate', 'Would install immediately'],
    ['report', 'report', 'report', 'Report only'],
    ['review', 'review', 'review', 'Manual review'],
    ['below_minimum', 'below_minimum', 'below_minimum', 'Below minimum threshold'],
    ['excluded', 'immediate', 'excluded', 'Excluded'],
    ['awaiting_fix', 'nightly', 'awaiting_fix', 'Waiting for an available fix'],
  ])('classifies %s with action %s', (decision, action, group, label) => {
    const row = {decision, action};
    expect(planGroup(row)).toBe(group);
    expect(decisionLabel(row, 'dry-run')).toBe(label);
    if (decision === 'scheduled') expect(decisionLabel(row, 'apply')).toBe('Scheduled');
  });
});
