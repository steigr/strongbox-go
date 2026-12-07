import { defineConfig } from '@playwright/test';

export default defineConfig({
  testDir: './tests',
  // One browser at a time: every test talks to the same Strongbox instance.
  workers: 1,
  timeout: 60_000,
  use: { baseURL: 'http://trunc.test:18080' },
  webServer: {
    command: 'go run ./server -addr 127.0.0.1:18080',
    url: 'http://127.0.0.1:18080/',
    reuseExistingServer: true,
  },
});
