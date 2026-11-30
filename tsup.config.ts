import { defineConfig } from 'tsup';
import { define } from './config/define';

const shared = {
  target: 'node20',
  platform: 'node',
  treeshake: true,
  define,
} as const;

export default defineConfig([
  {
    ...shared,
    entry: {
      index: 'src/index.ts',
      express: 'src/middleware/express.ts',
      fastify: 'src/middleware/fastify.ts',
      web: 'src/middleware/web.ts',
      testing: 'src/adapters/conformance.ts',
    },
    format: ['esm', 'cjs'],
    dts: true,
  },
  {
    ...shared,
    entry: { 'cli/index': 'src/cli/index.ts' },
    format: ['esm'],
  },
]);
