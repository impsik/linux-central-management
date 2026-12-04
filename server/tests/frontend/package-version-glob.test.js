import { describe, expect, it } from 'vitest';
import fs from 'node:fs';
import vm from 'node:vm';

const window = {};
const source = fs.readFileSync(new URL('../../app/templates/fleet-phase3.js', import.meta.url), 'utf8');
vm.runInNewContext(source, { window });

describe('package version glob', () => {
  it.each([
    ['7:9.1-3', '7:9.1-3', true],
    ['7:9.1-4', '7:9.1-3', false],
    ['4.2.3~ds-2.1ubuntu0.1', '4.2.*ubuntu0.?', true],
    ['4.2.3~ds-2.1ubuntu0.10', '4.2.*ubuntu0.?', false],
    ['1.2+vendor(a)-2', '1.2+vendor(a)*', true],
    ['1.2+vendorb-2', '1.2+vendor(a)*', false],
    ['12.1', '**.1', true],
    ['12.1', '', false],
  ])('matches %s against %s as %s', (version, glob, expected) => {
    expect(window.matchesGlob(version, glob)).toBe(expected);
  });
});
