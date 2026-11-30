import { describe, expect, it } from 'vitest';
import {
  createKeyRing,
  decodeBase64Url,
  encodeBase32,
  encodeBase64Url,
  generateGrantCode,
  generateRecoveryCode,
  hashWithPepper,
  normalizeCode,
  safeEqual,
  verifyHash,
} from '../../src/core/crypto';
import { makeRing, seededRandom } from '../helpers';

describe('base64url', () => {
  it('round-trips and enforces size', () => {
    const bytes = Buffer.from('0123456789abcdef');
    const text = encodeBase64Url(bytes);
    expect(decodeBase64Url(text, 16)).toEqual(bytes);
    expect(decodeBase64Url(text, 15)).toBeNull();
  });

  it('rejects non-canonical input and foreign characters', () => {
    expect(decodeBase64Url('AAAAAAAAAAAAAAAAAAAAAB', 16)).toBeNull();
    expect(decodeBase64Url('AAAA+AAAAAAAAAAAAAAAAA', 16)).toBeNull();
    expect(decodeBase64Url('AAAAAAAAAAAAAAAAAAAAAA==', 16)).toBeNull();
  });
});

describe('base32', () => {
  it('encodes known vectors', () => {
    expect(encodeBase32(Buffer.alloc(5))).toBe('00000000');
    expect(encodeBase32(Buffer.alloc(5, 0xff))).toBe('ZZZZZZZZ');
    expect(encodeBase32(Buffer.from([0x00, 0x44, 0x32, 0x14, 0xc7]))).toBe('01234567');
  });

  it('encodes 20 bytes to 32 chars', () => {
    expect(encodeBase32(Buffer.alloc(20, 7))).toHaveLength(32);
  });
});

describe('code normalization', () => {
  it('forgives typing noise', () => {
    expect(normalizeCode('abcde-fghjk-mnpqr-stvwx', 20)).toBe('ABCDEFGHJKMNPQRSTVWX');
    expect(normalizeCode(' oOiIlL ', 6)).toBe('001111');
  });

  it('rejects invalid input', () => {
    expect(normalizeCode('UUUUU', 5)).toBeNull();
    expect(normalizeCode('ABCD', 5)).toBeNull();
    expect(normalizeCode('ßßßßß', 5)).toBeNull();
    expect(normalizeCode(12345, 5)).toBeNull();
  });
});

describe('generated codes', () => {
  it('formats recovery codes as 4 groups', () => {
    const code = generateRecoveryCode(seededRandom('recovery'));
    const compact = code.replaceAll('-', '');
    expect(code.split('-').map((group) => group.length)).toEqual([5, 5, 5, 5]);
    expect(compact).toMatch(/^[0-9A-HJKMNP-TV-Z]{20}$/);
    expect(normalizeCode(code, 20)).toBe(compact);
  });

  it('generates 160-bit grant codes', () => {
    const random = seededRandom('grant');
    const first = generateGrantCode(random);
    expect(first).toMatch(/^[0-9A-HJKMNP-TV-Z]{32}$/);
    expect(generateGrantCode(random)).not.toBe(first);
  });

  it('rejects random sources returning the wrong size', () => {
    expect(() => generateGrantCode(() => Buffer.alloc(3))).toThrow();
  });
});

describe('key ring', () => {
  it('rejects weak or inconsistent config', () => {
    expect(() => createKeyRing({ current: 'p1', keys: { p1: Buffer.alloc(31) } })).toThrow();
    expect(() => createKeyRing({ current: 'p9', keys: { p1: Buffer.alloc(32) } })).toThrow();
    expect(() => createKeyRing({ current: 'bad id', keys: { 'bad id': Buffer.alloc(32) } })).toThrow();
  });

  it('derives separated keys per purpose and per pepper', () => {
    const ring = makeRing();
    const keys = [ring.hashKey('p1'), ring.integrityKey('p1'), ring.cancelKey('p1'), ring.hashKey('p2')];
    expect(new Set(keys.map((key) => key?.toString('hex'))).size).toBe(4);
    expect(ring.hashKey('missing')).toBeUndefined();
  });
});

describe('pepper hashing', () => {
  it('is deterministic and verifiable', () => {
    const ring = makeRing('p1');
    const hash = hashWithPepper(ring, 'p1', 'secret');
    expect(hashWithPepper(ring, 'p1', 'secret')).toBe(hash);
    expect(verifyHash(ring, 'secret', { hash, pepperId: 'p1' })).toBe(true);
    expect(verifyHash(ring, 'other', { hash, pepperId: 'p1' })).toBe(false);
  });

  it('denies missing or unknown stored hashes', () => {
    const ring = makeRing('p1');
    const hash = hashWithPepper(ring, 'p1', 'secret');
    expect(verifyHash(ring, 'secret', null)).toBe(false);
    expect(verifyHash(ring, 'secret', { hash, pepperId: 'gone' })).toBe(false);
  });

  it('verifies old hashes after pepper rotation', () => {
    const hash = hashWithPepper(makeRing('p1'), 'p1', 'secret');
    const rotated = makeRing('p2');
    expect(verifyHash(rotated, 'secret', { hash, pepperId: 'p1' })).toBe(true);
    expect(hashWithPepper(rotated, 'p2', 'secret')).not.toBe(hash);
  });
});

describe('safeEqual', () => {
  it('compares equal and unequal inputs, including different lengths', () => {
    expect(safeEqual('abc', 'abc')).toBe(true);
    expect(safeEqual('abc', 'abd')).toBe(false);
    expect(safeEqual('abc', 'abcd')).toBe(false);
  });
});