"""RFC 6238 TOTP, stdlib only.

python3 totp.py --selftest
python3 totp.py BASE32SECRET      # prints codes for T-2 .. T+2
"""
import sys
import time
import hmac
import base64
import struct
import hashlib


def b32decode(secret):
    # keycloak shows the key in groups of 4 with spaces
    s = secret.replace(" ", "").upper()
    s += "=" * (-len(s) % 8)
    return base64.b32decode(s)


def hotp(key, counter, digits=6, algo="SHA1"):
    mac = hmac.new(key, struct.pack(">Q", counter), getattr(hashlib, algo.lower())).digest()
    off = mac[-1] & 0x0F
    num = struct.unpack(">I", mac[off:off + 4])[0] & 0x7FFFFFFF
    return str(num % 10 ** digits).zfill(digits)


def totp_at(secret, counter, digits=6, algo="SHA1"):
    key = secret if isinstance(secret, bytes) else b32decode(secret)
    return hotp(key, counter, digits, algo)


def counter_now(period=30, offset=0.0):
    return int((time.time() + offset) // period)


def selftest():
    # RFC 6238 appendix B, SHA1, 8 digits
    key = b"12345678901234567890"
    vectors = [
        (59, "94287082"),
        (1111111109, "07081804"),
        (1111111111, "14050471"),
        (1234567890, "89005924"),
        (2000000000, "69279037"),
        (20000000000, "65353130"),
    ]
    bad = 0
    for t, want in vectors:
        got = hotp(key, t // 30, 8)
        print(f"t={t:<12} want {want} got {got} {'ok' if got == want else 'MISMATCH'}")
        if got != want:
            bad += 1
    return bad == 0


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(1)
    if sys.argv[1] == "--selftest":
        sys.exit(0 if selftest() else 1)
    sec = sys.argv[1]
    c = counter_now()
    left = 30 - int(time.time()) % 30
    for d in range(-2, 3):
        print(f"T{d:+d}: {totp_at(sec, c + d)}")
    print(f"({left}s left in current step)")
