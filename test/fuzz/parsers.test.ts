import * as fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import { ipPrefix } from '../../src/core/client-hash';
import { generateRecoveryCode, normalizeCode } from '../../src/core/crypto';
import { canonicalDevice, computeMac, verifyMac } from '../../src/core/integrity';
import { formatToken, parseToken } from '../../src/core/token';
import { makeRing } from '../helpers';

const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_'.split('');
const bytes = (size: number) => fc.uint8Array({ minLength: size, maxLength: size });

describe('token parser', () => {
  it('never throws and only accepts canonical tokens', () => {
    fc.assert(
      fc.property(fc.anything(), (input) => {
        const parsed = parseToken(input);
        if (parsed) expect(formatToken(parsed)).toBe(input);
      }),
    );
  });

  it('accepts generated tokens and stays canonical under single-char mutation', () => {
    fc.assert(
      fc.property(bytes(16), bytes(32), fc.nat(68), fc.constantFrom(...ALPHABET), (id, secret, index, char) => {
        const token = formatToken({
          deviceId: Buffer.from(id).toString('base64url'),
          secret: Buffer.from(secret).toString('base64url'),
        });
        expect(parseToken(token)).not.toBeNull();
        const mutated = token.slice(0, index) + char + token.slice(index + 1);
        const parsed = parseToken(mutated);
        if (parsed) expect(formatToken(parsed)).toBe(mutated);
      }),
    );
  });
});

describe('recovery code normalization', () => {
  it('never throws and only yields 20 crockford chars', () => {
    fc.assert(
      fc.property(fc.oneof(fc.string(), fc.anything()), (input) => {
        const code = normalizeCode(input, 20);
        if (code !== null) expect(code).toMatch(/^[0-9A-HJKMNP-TV-Z]{20}$/);
      }),
    );
  });

  it('normalizes every generated code', () => {
    fc.assert(
      fc.property(bytes(13), (entropy) => {
        const code = generateRecoveryCode(() => Buffer.from(entropy));
        expect(normalizeCode(code, 20)).toBe(code.replaceAll('-', ''));
      }),
    );
  });
});

describe('canonical mac', () => {
  const ring = makeRing('p1');
  const nullableInt = fc.option(fc.integer(), { nil: null });
  const device = fc.record({
    id: fc.string(),
    subjectId: fc.string(),
    slot: fc.integer({ min: -1, max: 10 }),
    role: fc.constantFrom('primary', 'backup'),
    status: fc.constantFrom('active', 'pending', 'revoked'),
    pendingKind: fc.option(fc.constantFrom('recovery', 'backup'), { nil: null }),
    secretHash: fc.string(),
    pepperId: fc.constantFrom('p1', 'p2'),
    createdAt: fc.integer({ min: 0 }),
    activatesAt: nullableInt,
    revokedAt: nullableInt,
  });

  it('is equal exactly when the canonical form is equal', () => {
    fc.assert(
      fc.property(device, device, (a, b) => {
        expect(computeMac(ring, a) === computeMac(ring, b)).toBe(canonicalDevice(a) === canonicalDevice(b));
      }),
    );
  });

  it('verifies sealed rows and rejects any id mutation', () => {
    fc.assert(
      fc.property(device, (row) => {
        const sealed = { ...row, mac: computeMac(ring, row) };
        expect(verifyMac(ring, sealed)).toBe(true);
        expect(verifyMac(ring, { ...sealed, id: `${row.id}x` })).toBe(false);
      }),
    );
  });
});

describe('ipPrefix', () => {
  it('never throws on arbitrary strings', () => {
    fc.assert(fc.property(fc.string(), (input) => void ipPrefix(input)));
  });

  it('prefixes every valid address', () => {
    fc.assert(
      fc.property(fc.oneof(fc.ipV4(), fc.ipV6()), (ip) => {
        expect(ipPrefix(ip)).toMatch(/\/(24|64)$/);
      }),
    );
  });
});