"""Create the test database for the AutoFill truncation example.

Usage: uv run --with pykeepass python mkkdbx.py truncation-test.kdbx

Each entry trunc-<n> has custom fields "secret" (protected) and "plain"
holding exactly n bytes. Passwords stay short: Strongbox's password audit
freezes on multi-kilobyte passwords.
"""
import sys

from pykeepass import create_database

PASSWORD = "strongbox-test"
SIZES = [4096, 8191, 8192, 8193, 16384, 32768]


def payload(n):
    # 8-byte blocks "<7-digit offset>|", so a cut point is identifiable.
    return "".join(f"{i:07d}|" for i in range(0, n, 8))[:n]


kp = create_database(sys.argv[1], password=PASSWORD)
for n in SIZES:
    e = kp.add_entry(kp.root_group, f"trunc-{n}", "user", "pw", url="https://trunc.test")
    e.notes = f"payload size {n}"
    e.set_custom_property("secret", payload(n), protect=True)
    e.set_custom_property("plain", payload(n), protect=False)
kp.save()
print("wrote", sys.argv[1])
