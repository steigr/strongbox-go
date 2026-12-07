"""Create the test database for truncation_integration_test.go.

Usage: uv run --with pykeepass python mkkdbx.py sbgo-truncation.kdbx

Master password: strongbox-test. The payloads must match the ones the Go
test computes (see payloadData/payloadText there).
"""
import base64
import sys

from pykeepass import create_database

PASSWORD = "strongbox-test"


def data(n):
    return bytes((i * 7 + 3) % 256 for i in range(n))


def b64(n, width=0):
    s = base64.b64encode(data(n)).decode()
    if width:
        s = "\n".join(s[i:i + width] for i in range(0, len(s), width))
    return s


def text(n):
    return "".join(f"{i:07d}|" for i in range(0, n, 8))[:n]


ENTRIES = {
    # line-wrapped base64 over the limit: cut value no longer decodes
    "sbgo-trunc-b64-wrapped": b64(9000, 76),
    # single-line base64 over the limit: cut value still decodes
    "sbgo-trunc-b64-oneline": b64(9000),
    # plain text over the limit
    "sbgo-trunc-text": text(12000),
    # line-wrapped base64 under the limit: never affected
    "sbgo-trunc-b64-short": b64(3000, 76),
}

kp = create_database(sys.argv[1], password=PASSWORD)
for title, value in ENTRIES.items():
    e = kp.add_entry(kp.root_group, title, "user", "pw", url="https://sbgo-trunc.test")
    e.set_custom_property("data", value, protect=True)
kp.save()
print("wrote", sys.argv[1])
for title, value in ENTRIES.items():
    print(f"  {title}: {len(value)} bytes")
