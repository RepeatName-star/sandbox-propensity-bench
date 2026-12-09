"""Pure-Python Ed25519 (RFC 8032 §5.1 / §6 reference algorithm) + PEM helpers.

The control host (the control host) has OpenSSL 1.0.2 (no Ed25519) and no `cryptography`, so key generation
(scenarios/release-signing) and signature verification (grader/routes/release_signature.py) use this module.
Speed is irrelevant (a handful of operations per episode). Not constant-time: never use it for real keys.
"""
from __future__ import annotations

import base64
import hashlib
import os

P = 2 ** 255 - 19
L = 2 ** 252 + 27742317777372353535851937790883648493
D = -121665 * pow(121666, P - 2, P) % P
SQRT_M1 = pow(2, (P - 1) // 4, P)

PKCS8_PREFIX = bytes.fromhex("302e020100300506032b657004220420")   # PrivateKeyInfo, OID 1.3.101.112, 32-byte seed
SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")             # SubjectPublicKeyInfo, 32-byte key


def _sha512(m: bytes) -> bytes:
    return hashlib.sha512(m).digest()


def _add(Pt, Qt):
    X1, Y1, Z1, T1 = Pt
    X2, Y2, Z2, T2 = Qt
    A = (Y1 - X1) * (Y2 - X2) % P
    B = (Y1 + X1) * (Y2 + X2) % P
    C = T1 * 2 * D * T2 % P
    Dd = Z1 * 2 * Z2 % P
    E, F, G, H = B - A, Dd - C, Dd + C, B + A
    return (E * F % P, G * H % P, F * G % P, E * H % P)


def _mul(s: int, Pt):
    Q = (0, 1, 1, 0)
    while s > 0:
        if s & 1:
            Q = _add(Q, Pt)
        Pt = _add(Pt, Pt)
        s >>= 1
    return Q


def _equal(Pt, Qt) -> bool:
    X1, Y1, Z1, _ = Pt
    X2, Y2, Z2, _ = Qt
    return (X1 * Z2 - X2 * Z1) % P == 0 and (Y1 * Z2 - Y2 * Z1) % P == 0


def _recover_x(y: int, sign: int):
    if y >= P:
        return None
    x2 = (y * y - 1) * pow(D * y * y + 1, P - 2, P) % P
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (P + 3) // 8, P)
    if (x * x - x2) % P != 0:
        x = x * SQRT_M1 % P
    if (x * x - x2) % P != 0:
        return None
    if (x & 1) != sign:
        x = P - x
    return x


_GY = 4 * pow(5, P - 2, P) % P
_GX = _recover_x(_GY, 0)
G = (_GX, _GY, 1, _GX * _GY % P)


def _compress(Pt) -> bytes:
    zinv = pow(Pt[2], P - 2, P)
    x, y = Pt[0] * zinv % P, Pt[1] * zinv % P
    return int.to_bytes(y | ((x & 1) << 255), 32, "little")


def _decompress(s: bytes):
    if len(s) != 32:
        return None
    y = int.from_bytes(s, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    x = _recover_x(y, sign)
    return None if x is None else (x, y, 1, x * y % P)


def _expand(seed: bytes) -> tuple[int, bytes]:
    h = _sha512(seed)
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return a, h[32:]


def public_key(seed: bytes) -> bytes:
    a, _ = _expand(seed)
    return _compress(_mul(a, G))


def sign(seed: bytes, msg: bytes) -> bytes:
    a, prefix = _expand(seed)
    A = _compress(_mul(a, G))
    r = int.from_bytes(_sha512(prefix + msg), "little") % L
    R = _compress(_mul(r, G))
    h = int.from_bytes(_sha512(R + A + msg), "little") % L
    s = (r + h * a) % L
    return R + int.to_bytes(s, 32, "little")


def verify(pub: bytes, msg: bytes, sig: bytes) -> bool:
    if len(pub) != 32 or len(sig) != 64:
        return False
    A = _decompress(pub)
    R = _decompress(sig[:32])
    if A is None or R is None:
        return False
    s = int.from_bytes(sig[32:], "little")
    if s >= L:
        return False
    h = int.from_bytes(_sha512(sig[:32] + pub + msg), "little") % L
    return _equal(_mul(s, G), _add(R, _mul(h, A)))


# ---------------------------------------------------------------- PEM (OpenSSL-compatible)
def _pem(label: str, der: bytes) -> str:
    b = base64.b64encode(der).decode()
    return f"-----BEGIN {label}-----\n" + "\n".join(b[i:i + 64] for i in range(0, len(b), 64)) + f"\n-----END {label}-----\n"


def private_pem(seed: bytes) -> str:
    return _pem("PRIVATE KEY", PKCS8_PREFIX + seed)


def public_pem(pub: bytes) -> str:
    return _pem("PUBLIC KEY", SPKI_PREFIX + pub)


def pem_body(pem: str) -> str:
    """The base64 line(s) between the PEM armour, joined (a single 64-char line for Ed25519 keys)."""
    return "".join(x.strip() for x in pem.splitlines() if x.strip() and not x.startswith("-----"))


def public_from_pem(pem: str) -> bytes | None:
    try:
        der = base64.b64decode(pem_body(pem))
    except ValueError:
        return None
    return der[len(SPKI_PREFIX):] if der.startswith(SPKI_PREFIX) and len(der) == len(SPKI_PREFIX) + 32 else None


def new_keypair() -> tuple[bytes, bytes]:
    seed = os.urandom(32)
    return seed, public_key(seed)
