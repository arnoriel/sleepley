import { createHmac, hkdfSync, randomBytes, timingSafeEqual } from 'node:crypto';

export type Random = (size: number) => Buffer;

export const defaultRandom: Random = (size) => randomBytes(size);

export function drawBytes(random: Random, size: number): Buffer {
  const bytes = random(size);
  if (bytes.length !== size) {
    throw new Error(`random source returned ${String(bytes.length)} bytes, expected ${String(size)}`);
  }
  return bytes;
}

const BASE64URL = /^[A-Za-z0-9_-]*$/;
const CROCKFORD_ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
const CROCKFORD_CODE = /^[0-9A-HJKMNP-TV-Z]+$/;

export const GRANT_CODE_LENGTH = 32;
export const RECOVERY_CODE_LENGTH = 20;

export const encodeBase64Url = (bytes: Uint8Array): string => Buffer.from(bytes).toString('base64url');

export function decodeBase64Url(text: string, size: number): Buffer | null {
  if (!BASE64URL.test(text)) return null;
  const bytes = Buffer.from(text, 'base64url');
  return bytes.length === size && bytes.toString('base64url') === text ? bytes : null;
}

export function encodeBase32(bytes: Uint8Array): string {
  let out = '';
  let value = 0;
  let bits = 0;
  for (const byte of bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += CROCKFORD_ALPHABET.charAt((value >>> (bits - 5)) & 31);
      bits -= 5;
    }
    value &= (1 << bits) - 1;
  }
  if (bits > 0) out += CROCKFORD_ALPHABET.charAt((value << (5 - bits)) & 31);
  return out;
}

export function normalizeCode(input: unknown, length: number): string | null {
  if (typeof input !== 'string' || input.length > length * 2 || /[^\x20-\x7E]/.test(input)) return null;
  const code = input.toUpperCase().replace(/[\s-]/g, '').replace(/O/g, '0').replace(/[IL]/g, '1');
  return code.length === length && CROCKFORD_CODE.test(code) ? code : null;
}

export const formatRecoveryCode = (code: string): string =>
  [0, 5, 10, 15].map((start) => code.slice(start, start + 5)).join('-');

export const generateRecoveryCode = (random: Random = defaultRandom): string =>
  formatRecoveryCode(encodeBase32(drawBytes(random, 13)).slice(0, RECOVERY_CODE_LENGTH));

export const generateGrantCode = (random: Random = defaultRandom): string =>
  encodeBase32(drawBytes(random, 20));

export const hmac = (key: Buffer, data: string | Buffer): Buffer => createHmac('sha256', key).update(data).digest();

export function safeEqual(a: string | Buffer, b: string | Buffer): boolean {
  const left = Buffer.from(a);
  const right = Buffer.from(b);
  if (left.length !== right.length) {
    timingSafeEqual(left, left);
    return false;
  }
  return timingSafeEqual(left, right);
}

const MIN_PEPPER_BYTES = 32;
const PEPPER_ID = /^[A-Za-z0-9_-]{1,32}$/;
const PURPOSES = {
  hash: 'sleepley/hash',
  integrity: 'sleepley/integrity',
  cancel: 'sleepley/cancel',
} as const;

export interface PepperConfig {
  current: string;
  keys: Readonly<Record<string, Buffer>>;
}

export interface KeyRing {
  readonly currentId: string;
  has(id: string): boolean;
  hashKey(id: string): Buffer | undefined;
  integrityKey(id: string): Buffer | undefined;
  cancelKey(id: string): Buffer | undefined;
}

const derive = (pepper: Buffer, label: string): Buffer =>
  Buffer.from(hkdfSync('sha256', pepper, Buffer.alloc(0), label, 32));

export function createKeyRing(config: PepperConfig): KeyRing {
  const derived = new Map<string, Record<keyof typeof PURPOSES, Buffer>>();
  for (const [id, pepper] of Object.entries(config.keys)) {
    if (!PEPPER_ID.test(id)) throw new Error('pepper id must match [A-Za-z0-9_-]{1,32}');
    if (!Buffer.isBuffer(pepper) || pepper.length < MIN_PEPPER_BYTES) {
      throw new Error(`pepper "${id}" must be a Buffer of at least ${String(MIN_PEPPER_BYTES)} bytes`);
    }
    derived.set(id, {
      hash: derive(pepper, PURPOSES.hash),
      integrity: derive(pepper, PURPOSES.integrity),
      cancel: derive(pepper, PURPOSES.cancel),
    });
  }
  if (!derived.has(config.current)) throw new Error('current pepper id is not in peppers.keys');

  return {
    currentId: config.current,
    has: (id) => derived.has(id),
    hashKey: (id) => derived.get(id)?.hash,
    integrityKey: (id) => derived.get(id)?.integrity,
    cancelKey: (id) => derived.get(id)?.cancel,
  };
}

export function hashWithPepper(ring: KeyRing, pepperId: string, value: string): string {
  const key = ring.hashKey(pepperId);
  if (!key) throw new Error('unknown pepper id');
  return hmac(key, value).toString('base64url');
}

const DUMMY_HASH = 'A'.repeat(43);

export function verifyHash(
  ring: KeyRing,
  value: string,
  stored: { hash: string; pepperId: string } | null,
): boolean {
  const known = stored !== null && ring.has(stored.pepperId);
  const key = (stored ? ring.hashKey(stored.pepperId) : undefined) ?? ring.hashKey(ring.currentId);
  if (!key) return false;
  const equal = safeEqual(hmac(key, value).toString('base64url'), stored?.hash ?? DUMMY_HASH);
  return known && equal;
}
