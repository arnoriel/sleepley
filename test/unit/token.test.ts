import { describe, expect, it } from 'vitest';
import { formatToken, newDeviceId, newSecret, parseToken, TOKEN_MAX_LENGTH } from '../../src/core/token';
import { seededRandom } from '../helpers';

const makeParts = (seed: string) => {
  const random = seededRandom(seed);
  return { deviceId: newDeviceId(random), secret: newSecret(random) };
};

describe('token', () => {
  const parts = makeParts('token');
  const token = formatToken(parts);

  it('round-trips within the length limit', () => {
    expect(token).toMatch(/^v1\.[\w-]{22}\.[\w-]{43}$/);
    expect(token.length).toBeLessThanOrEqual(TOKEN_MAX_LENGTH);
    expect(parseToken(token)).toEqual(parts);
  });

  it('is deterministic with an injected random source', () => {
    expect(formatToken(makeParts('token'))).toBe(token);
    expect(formatToken(makeParts('other'))).not.toBe(token);
  });

  it('rejects malformed tokens', () => {
    const malformed = [
      token.replace('v1', 'v2'),
      `${token}A`,
      token.slice(0, -1),
      `${token}.x`,
      `${token}\n`,
      `v1.${'A'.repeat(500)}`,
      'v1..',
      '',
    ];
    for (const input of malformed) expect(parseToken(input)).toBeNull();
  });

  it('rejects non-string input', () => {
    for (const input of [undefined, null, 1, {}, ['x'], Buffer.from(token)]) expect(parseToken(input)).toBeNull();
  });

  it('rejects non-canonical encodings', () => {
    expect(parseToken(`v1.${'A'.repeat(22)}.${'A'.repeat(43)}`)).not.toBeNull();
    expect(parseToken(`v1.${'A'.repeat(21)}B.${'A'.repeat(43)}`)).toBeNull();
    expect(parseToken(`v1.${'A'.repeat(22)}.${'A'.repeat(42)}B`)).toBeNull();
  });
});
