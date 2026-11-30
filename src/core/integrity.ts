import { hmac, safeEqual, type KeyRing } from './crypto';

export interface IntegrityFields {
  id: string;
  subjectId: string;
  slot: number;
  role: string;
  status: string;
  pendingKind: string | null;
  secretHash: string;
  pepperId: string;
  createdAt: number;
  activatesAt: number | null;
  revokedAt: number | null;
}

const CANONICAL_TAG = 'sleepley/device/v1';

function assertInteger(value: number | null): void {
  if (value !== null && !Number.isSafeInteger(value)) throw new Error('integrity field must be a safe integer');
}

export function canonicalDevice(device: IntegrityFields): string {
  assertInteger(device.slot);
  assertInteger(device.createdAt);
  assertInteger(device.activatesAt);
  assertInteger(device.revokedAt);
  return JSON.stringify([
    CANONICAL_TAG,
    device.id,
    device.subjectId,
    device.slot,
    device.role,
    device.status,
    device.pendingKind,
    device.secretHash,
    device.pepperId,
    device.createdAt,
    device.activatesAt,
    device.revokedAt,
  ]);
}

export function computeMac(ring: KeyRing, device: IntegrityFields): string {
  const key = ring.integrityKey(device.pepperId);
  if (!key) throw new Error('unknown pepper id');
  return hmac(key, canonicalDevice(device)).toString('base64url');
}

export function verifyMac(ring: KeyRing, device: IntegrityFields & { mac: string }): boolean {
  try {
    return safeEqual(computeMac(ring, device), device.mac);
  } catch {
    return false;
  }
}
