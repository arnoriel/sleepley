import { createHash } from 'node:crypto';
import { createKeyRing, type Random } from '../src/core/crypto';

export function seededRandom(seed: string): Random {
  let counter = 0;
  return (size) => {
    const chunks: Buffer[] = [];
    for (let length = 0; length < size; length += 32) {
      chunks.push(createHash('sha256').update(`${seed}:${String(counter)}`).digest());
      counter += 1;
    }
    return Buffer.concat(chunks).subarray(0, size);
  };
}

export const makeRing = (current = 'p1') =>
  createKeyRing({ current, keys: { p1: Buffer.alloc(32, 1), p2: Buffer.alloc(32, 2) } });
