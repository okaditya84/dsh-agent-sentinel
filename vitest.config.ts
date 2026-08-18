import { defineConfig } from 'vitest/config'

export default defineConfig({
  test: {
    globals: true,
    environment: 'node',
    include: ['tests/**/*.spec.ts'],
    coverage: {
      provider: 'v8',
      reporter: ['text', 'json', 'html'],
      include: ['src/**/*.ts'],
      exclude: ['src/types.ts', 'src/vendor/**/*.ts'],
      thresholds: {
        lines: 90,
        functions: 95,
        branches: 65,
        statements: 90
      }
    }
  }
})
