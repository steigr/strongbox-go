# Strongbox AutoFill truncation

Reproduces Strongbox cutting field values off at **8192 bytes**, using only
the official [Strongbox AutoFill](https://chromewebstore.google.com/detail/strongbox-autofill/mnilpkfepdibngheginihjpknnopchbn)
browser extension. No code from this repository talks to Strongbox here.

Reported upstream as Strongbox GitHub issue 892.

A Playwright test opens a login page on `http://trunc.test:18080`, uses the
extension's inline menu to open an entry's details, and clicks **AutoFill**
on its `secret` custom field. It then compares what landed in the page with
the value stored in the database.

```
trunc-8191:  expected 8191 bytes,  AutoFill filled 8191
trunc-8192:  expected 8192 bytes,  AutoFill filled 8192
trunc-8193:  expected 8193 bytes,  AutoFill filled 8192
trunc-16384: expected 16384 bytes, AutoFill filled 8192
trunc-32768: expected 32768 bytes, AutoFill filled 8192
```

The tests assert the correct behaviour (the full value), so the three tests
for fields over 8192 bytes **fail while the bug exists**. The filled value
is always an intact prefix of the stored one.

The extension's details view shows the same 8192 bytes, and the
`strongbox` CLI gets the same truncated values. The cut happens inside the
Strongbox app before it answers over native messaging.

Storage is not affected. Editing an 8191-byte field in the Strongbox app,
appending two bytes and saving writes all 8193 bytes to the KDBX, and
re-saving keeps every larger field intact. Over AutoFill, the same field
still comes back as 8192 bytes.

## Requirements

- macOS with Strongbox and its browser AutoFill enabled. The test reuses the
  native messaging host manifest that Strongbox installs for Chrome or
  Chromium.
- The Strongbox AutoFill extension installed in Chrome, Chromium, Brave, Edge
  or Vivaldi (default profile), or `STRONGBOX_EXTENSION` set to its unpacked
  directory.
- Go, Node.js and [uv](https://docs.astral.sh/uv/).
- `trunc.test` resolving to the local machine:

  ```bash
  echo 127.0.0.1 trunc.test | sudo tee -a /etc/hosts
  ```

## Running it

1. Create the test database (master password `strongbox-test`):

   ```bash
   uv run --with pykeepass python mkkdbx.py truncation-test.kdbx
   ```

   Entries `trunc-4096` … `trunc-32768` each hold a protected `secret` and an
   unprotected `plain` custom field of exactly that many bytes. The payload
   is made of 8-byte blocks `<offset>|`, so the last block shows where a
   value was cut. Passwords are kept short on purpose: Strongbox's password
   audit freezes at 100% CPU on multi-kilobyte passwords.

2. Add `truncation-test.kdbx` to Strongbox, enable AutoFill for it and
   unlock it.

3. Install dependencies and run the tests. Playwright starts the dev server
   in `server/` itself.

   ```bash
   npm install
   npx playwright install chromium
   npm test
   ```

   Set `HEADLESS=1` to run without a browser window.
