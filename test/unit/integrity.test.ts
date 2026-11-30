import { describe, expect, it } from 'vitest';
import { canonicalDevice, computeMac, verifyMac, type IntegrityFields } from '../../src/core/integrity';
import { makeRing } from '../helpers';

const base: IntegrityFields = {
  id: 'dev',
  subjectId: 'sub',
  slot: 0,
  role: 'primary',
  status: 'active',
  pendingKind: null,
  secretHash: 'hash',
  pepperId: 'p2',
  createdAt: 1000,
  activatesAt: null,
  revokedAt: null,
};

const ring = makeRing('p2');
const sealed = { ...base, mac: computeMac(ring, base) };

const mutations: Partial<IntegrityFields>[] = [
  { id: 'x' },
  { subjectId: 'x' },
  { slot: 1 },
  { role: 'backup' },
  { status: 'revoked' },
  { pendingKind: 'recovery' },
  { secretHash: 'x' },
  { pepperId: 'p1' },
  { createdAt: 1 },
  { activatesAt: 5 },
  { revokedAt: 5 },
];

describe('integrity mac', () => {
  it('is deterministic and verifies untouched rows', () => {
    expect(computeMac(ring, base)).toBe(sealed.mac);
    expect(verifyMac(ring, sealed)).toBe(true);
  });

  it.each(mutations)('detects direct mutation %o', (patch) => {
    expect(verifyMac(ring, { ...sealed, ...patch })).toBe(false);
  });

  it('ignores fields outside the canonical set', () => {
    const extended = { ...sealed, label: 'Chrome', lastUsedAt: 99, version: 7 };
    expect(verifyMac(ring, extended)).toBe(true);
  });

  it('denies unknown pepper, bad numbers and bad mac', () => {
    expect(verifyMac(ring, { ...sealed, pepperId: 'gone' })).toBe(false);
    expect(verifyMac(ring, { ...sealed, slot: Number.NaN })).toBe(false);
    expect(verifyMac(ring, { ...sealed, mac: undefined as unknown as string })).toBe(false);
    expect(() => computeMac(ring, { ...base, slot: Number.NaN })).toThrow();
  });

  it('keeps verifying after the current pepper rotates', () => {
    expect(verifyMac(makeRing('p1'), sealed)).toBe(true);
  });

  it('has unambiguous field boundaries', () => {
    const left = canonicalDevice({ ...base, id: 'ab', subjectId: 'c' });
    const right = canonicalDevice({ ...base, id: 'a', subjectId: 'bc' });
    expect(left).not.toBe(right);
  });
});
