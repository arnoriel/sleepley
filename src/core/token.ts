import { decodeBase64Url, defaultRandom, drawBytes, encodeBase64Url, type Random } from './crypto';

export const TOKEN_MAX_LENGTH = 128;

const DEVICE_ID_BYTES = 16;
const SECRET_BYTES = 32;
const TOKEN_PATTERN = /^v1\.([A-Za-z0-9_-]{22})\.([A-Za-z0-9_-]{43})$/;

export interface TokenParts {
  deviceId: string;
  secret: string;
}

export const newDeviceId = (random: Random = defaultRandom): string =>
  encodeBase64Url(drawBytes(random, DEVICE_ID_BYTES));

export const newSecret = (random: Random = defaultRandom): string =>
  encodeBase64Url(drawBytes(random, SECRET_BYTES));

export const formatToken = ({ deviceId, secret }: TokenParts): string => `v1.${deviceId}.${secret}`;

export function parseToken(raw: unknown): TokenParts | null {
  if (typeof raw !== 'string' || raw.length > TOKEN_MAX_LENGTH) return null;
  const [, deviceId, secret] = TOKEN_PATTERN.exec(raw) ?? [];
  if (!deviceId || !secret) return null;
  if (!decodeBase64Url(deviceId, DEVICE_ID_BYTES) || !decodeBase64Url(secret, SECRET_BYTES)) return null;
  return { deviceId, secret };
}
