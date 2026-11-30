import { isIP } from 'node:net';
import { hmac, safeEqual, type KeyRing } from './crypto';

const UA_MAX_LENGTH = 256;

const v4Prefix = (octets: readonly (string | number)[]): string => `${octets.slice(0, 3).join('.')}.0/24`;

function expandIPv6(ip: string): number[] | null {
  const colon = ip.lastIndexOf(':');
  const tail = ip.slice(colon + 1);
  let text = ip;
  if (tail.includes('.')) {
    const [a = 0, b = 0, c = 0, d = 0] = tail.split('.').map(Number);
    text = `${ip.slice(0, colon + 1)}${((a << 8) | b).toString(16)}:${((c << 8) | d).toString(16)}`;
  }
  const [head = '', rest, extra] = text.split('::');
  if (extra !== undefined) return null;
  const left = head ? head.split(':') : [];
  const right = rest ? rest.split(':') : [];
  const fill = rest === undefined ? 0 : 8 - left.length - right.length;
  if (fill < 0) return null;
  const groups = [...left, ...Array<string>(fill).fill('0'), ...right].map((group) => Number.parseInt(group, 16));
  return groups.length === 8 && groups.every((group) => Number.isInteger(group)) ? groups : null;
}

export function ipPrefix(ip: string): string | null {
  const bare = ip.split('%')[0] ?? '';
  const version = isIP(bare);
  if (version === 4) return v4Prefix(bare.split('.'));
  if (version !== 6) return null;

  const groups = expandIPv6(bare);
  if (!groups) return null;
  if (groups.slice(0, 5).every((group) => group === 0) && groups[5] === 0xffff) {
    const high = groups[6] ?? 0;
    const low = groups[7] ?? 0;
    return v4Prefix([high >> 8, high & 255, low >> 8]);
  }
  return `${groups
    .slice(0, 4)
    .map((group) => group.toString(16))
    .join(':')}::/64`;
}

export const normalizeUserAgent = (userAgent: string): string =>
  userAgent
    .slice(0, UA_MAX_LENGTH)
    .replace(/[^\x20-\x7E]/g, '')
    .replace(/\d[\d._]*/g, '')
    .replace(/\s+/g, ' ')
    .trim()
    .toLowerCase();

export function clientHash(ring: KeyRing, pepperId: string, ip: string, userAgent: string): string | null {
  const key = ring.hashKey(pepperId);
  const prefix = ipPrefix(ip);
  if (!key || !prefix) return null;
  return hmac(key, `${prefix}|${normalizeUserAgent(userAgent)}`).toString('base64url');
}

export const sameClient = (a: string | null, b: string | null): boolean =>
  a !== null && b !== null && safeEqual(a, b);
