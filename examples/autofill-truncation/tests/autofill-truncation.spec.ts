import { test as base, expect, chromium, type BrowserContext } from '@playwright/test';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

// Official Strongbox AutoFill extension (Chrome Web Store id). Its installed
// manifest carries a "key", so loading it unpacked keeps this id, which the
// native messaging host manifest allows.
const EXTENSION_ID = 'mnilpkfepdibngheginihjpknnopchbn';
const NATIVE_HOST = 'com.markmcguill.strongbox.json';
const APP_SUPPORT = path.join(os.homedir(), 'Library/Application Support');
const BROWSERS = ['Google/Chrome', 'Chromium', 'BraveSoftware/Brave-Browser', 'Microsoft Edge', 'Vivaldi'];

// Same payload as mkkdbx.py: 8-byte blocks "<7-digit offset>|".
const payload = (n: number) =>
  Array.from({ length: Math.ceil(n / 8) }, (_, i) => `${String(i * 8).padStart(7, '0')}|`).join('').slice(0, n);

function findExtension(): string {
  if (process.env.STRONGBOX_EXTENSION) return process.env.STRONGBOX_EXTENSION;
  for (const b of BROWSERS) {
    const dir = path.join(APP_SUPPORT, b, 'Default/Extensions', EXTENSION_ID);
    if (fs.existsSync(dir)) {
      const versions = fs.readdirSync(dir).sort();
      return path.join(dir, versions[versions.length - 1]);
    }
  }
  throw new Error('Strongbox AutoFill extension not found; install it in Chrome or set STRONGBOX_EXTENSION');
}

function findNativeHost(): string {
  for (const b of BROWSERS) {
    const f = path.join(APP_SUPPORT, b, 'NativeMessagingHosts', NATIVE_HOST);
    if (fs.existsSync(f)) return f;
  }
  throw new Error(`${NATIVE_HOST} not found; enable browser AutoFill in Strongbox's settings`);
}

const test = base.extend<{ context: BrowserContext }>({
  context: async ({}, use) => {
    const ext = findExtension();
    const profile = fs.mkdtempSync(path.join(os.tmpdir(), 'strongbox-autofill-'));
    // Chromium looks up native messaging hosts in <profile>/NativeMessagingHosts.
    fs.mkdirSync(path.join(profile, 'NativeMessagingHosts'));
    fs.copyFileSync(findNativeHost(), path.join(profile, 'NativeMessagingHosts', NATIVE_HOST));
    const context = await chromium.launchPersistentContext(profile, {
      channel: 'chromium',
      headless: !!process.env.HEADLESS,
      args: [`--disable-extensions-except=${ext}`, `--load-extension=${ext}`],
    });
    if (!context.serviceWorkers().length) await context.waitForEvent('serviceworker');
    await use(context);
    await context.close();
    fs.rmSync(profile, { recursive: true, force: true });
  },
  page: async ({ context }, use) => use(await context.newPage()),
});

for (const size of [8191, 8192, 8193, 16384, 32768]) {
  test(`custom field of ${size} bytes is filled completely`, async ({ page }) => {
    const entry = `trunc-${size}`;
    await page.goto('/');

    // Focusing a login field opens Strongbox's inline menu.
    await page.click('#username');
    const menu = page.frameLocator(`iframe[src^="chrome-extension://${EXTENSION_ID}/iframe.html"]`);
    await menu.getByText('Search').click();
    await menu.getByRole('textbox', { name: 'search' }).fill(entry);

    // Open the entry's details (chevron) and AutoFill its "secret" field.
    const item = menu.getByRole('menuitem').filter({ hasText: entry });
    await item.getByRole('button').last().click();
    const field = menu.locator('label', { hasText: /^secret$/ }).locator('xpath=..');
    await field.locator('input').hover();
    await field.getByRole('button', { name: 'AutoFill' }).click();

    await expect.poll(async () => (await page.inputValue('#username')).length).toBeGreaterThan(0);
    const filled = await page.inputValue('#username');
    console.log(`${entry}: expected ${size} bytes, AutoFill filled ${filled.length}`);
    // What arrives is always an intact prefix of the stored value...
    expect(payload(size).startsWith(filled)).toBe(true);
    // ...but for fields over 8192 bytes Strongbox cuts it off.
    expect(filled.length).toBe(size);
  });
}
