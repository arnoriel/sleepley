import { describe, expect, it } from 'vitest';
import { clientHash, ipPrefix, normalizeUserAgent, sameClient } from '../../src/core/client-hash';
import { makeRing } from '../helpers';

const ring = makeRing('p1');
const chrome = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36';

describe('ipPrefix', () => {
  it('truncates IPv4 to /24', () => {
    expect(ipPrefix('203.0.113.77')).toBe('203.0.113.0/24');
  });

  it('truncates IPv6 to /64, including compressed forms', () => {
    expect(ipPrefix('2001:db8:1:2:3:4:5:6')).toBe('2001:db8:1:2::/64');
    expect(ipPrefix('2001:db8::1')).toBe('2001:db8:0:0::/64');
    expect(ipPrefix('::')).toBe('0:0:0:0::/64');
  });

  it('maps IPv4-mapped IPv6 to the IPv4 /24 and strips zone ids', () => {
    expect(ipPrefix('::ffff:203.0.113.9')).toBe('203.0.113.0/24');
    expect(ipPrefix('fe80::1%eth0')).toBe('fe80:0:0:0::/64');
  });

  it('returns null for invalid input', () => {
    for (const input of ['', 'abc', '1.2.3', '1.2.3.4.5', '::g', '1::2::3']) expect(ipPrefix(input)).toBeNull();
  });
});

describe('normalizeUserAgent', () => {
  it('ignores versions and case but keeps the browser family', () => {
    expect(normalizeUserAgent(chrome)).toBe(normalizeUserAgent(chrome.replace('120', '121').toUpperCase()));
    expect(normalizeUserAgent(chrome)).not.toBe(normalizeUserAgent(chrome.replace('Chrome', 'Firefox')));
  });

  it('caps length and strips non-printable characters', () => {
    expect(normalizeUserAgent(`a\u0000b${'x'.repeat(1000)}`).length).toBeLessThanOrEqual(256);
    expect(normalizeUserAgent('a\u0000b')).toBe('ab');
  });
});

describe('clientHash', () => {
  const hash = (ip: string, ua = chrome, pepperId = 'p1') => clientHash(ring, pepperId, ip, ua);

  it('matches within the same prefix and user agent', () => {
    expect(sameClient(hash('203.0.113.1'), hash('203.0.113.200'))).toBe(true);
    expect(sameClient(hash('2001:db8:1:2::1'), hash('2001:db8:1:2:ffff::9'))).toBe(true);
  });

  it('differs across prefix, user agent and pepper', () => {
    expect(sameClient(hash('203.0.113.1'), hash('203.0.114.1'))).toBe(false);
    expect(sameClient(hash('203.0.113.1'), hash('203.0.113.1', 'curl/8'))).toBe(false);
    expect(sameClient(hash('203.0.113.1'), hash('203.0.113.1', chrome, 'p2'))).toBe(false);
  });

  it('fails closed on invalid ip or unknown pepper', () => {
    expect(hash('not-an-ip')).toBeNull();
    expect(hash('203.0.113.1', chrome, 'gone')).toBeNull();
    expect(sameClient(null, null)).toBe(false);
    expect(sameClient(hash('203.0.113.1'), null)).toBe(false);
  });
});
