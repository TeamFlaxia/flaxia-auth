// Design-language guardrail: the Flaxia design language (vendored from the
// flaxia-design-language repo) is the colour contract for the auth UI.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { contrastRatio, resolvePairColor } from '@flaxia/design-language';
import { runCheck } from '@flaxia/design-language/check';

const CONFIG_PATH = fileURLToPath(new URL('../design.config.json', import.meta.url));
const { spec, structure, drift, mirrors, colors } = runCheck(CONFIG_PATH);

test('design language spec is structurally valid', () => {
  assert.deepEqual(structure, []);
});

test('theme tokens match the design language contract', () => {
  assert.deepEqual(drift, []);
});

test('inline token blocks mirror the Flaxia tokens', () => {
  assert.deepEqual(mirrors, []);
});

test('no unapproved colour literals (baseline ratchet)', () => {
  assert.deepEqual(
    colors.unsupported,
    [],
    'Use HEX or rgb()/rgba() from the design language; hsl()/oklch()/lab()/color() bypass the palette.',
  );
  assert.deepEqual(
    colors.violations,
    [],
    'New raw colours must go through a design-language token. Add the colour to the design language deliberately, or reuse an existing token.',
  );
});

test('the colour baseline has no stale entries', () => {
  assert.deepEqual(
    colors.stale,
    [],
    'Baseline entries that are already approved or no longer used must be removed: npx flaxia-design update',
  );
});

test('required contrast pairs meet their minimums in both themes', () => {
  const failures: string[] = [];
  for (const pair of spec.accessibility.contrast.requiredPairs) {
    const foreground = resolvePairColor(spec, pair.theme, pair.foreground);
    const background = resolvePairColor(spec, pair.theme, pair.background);
    const ratio = contrastRatio(foreground, background);
    if (ratio + 1e-9 < pair.min) {
      failures.push(`${pair.theme}: ${pair.foreground} on ${pair.background} = ${ratio.toFixed(2)}:1 (< ${pair.min}:1)`);
    }
  }
  assert.deepEqual(failures, []);
});

test('the auth UI carries no baselined colour debt', () => {
  assert.equal(colors.stats.baselined, 0, 'the login and consent pages are fully inside the design language');
});
