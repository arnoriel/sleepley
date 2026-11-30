import { defineConfig } from 'vitest/config';
import { define } from './config/define';

export default defineConfig({
  define,
  test: {
    environment: 'node',
    include: ['test/**/*.test.ts'],
    passWithNoTests: true,
    coverage: {
      provider: 'v8',
      include: ['src/**'],
      reporter: ['text', 'lcov'],
    },
  },
});
