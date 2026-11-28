"""ECDH-ES key agreement and key unwrapping helpers.

The module implements a compact JOSE-style header parser, JWK elliptic curve
point validation, the Concat KDF used by ECDH-ES, a deterministic AES key
wrap stand-in built from SHA-256 and HMAC, and batch unwrapping.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re

_CURVES = {
    "P-256": {
        "p": 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff,
        "a": 0xffffffff00000001000000000000000000000000fffffffffffffffffffffffc,
        "b": 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b,
        "n": 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551,
        "size": 32,
    },
    "P-384": {
        "p": 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff,
        "a": 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000fffffffc,
        "b": 0xb3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef,
        "n": 0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973,
        "size": 48,
    },
    "P-521": {
        "p": (1 << 521) - 1,
        "a": (1 << 521) - 4,
        "b": 0x0051953eb9618e1c9a1f929a21a0b68540eea2da725b99b315f3b8b489918ef109e156193951ec7e937b1652c0bd3bb1bf073573df883d2c34f1ef451fd46b503f00,
        "n": 0x01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409,
        "size": 66,
    },
}

_ALG_CURVES = {
    "ECDH-ES": ("P-256", "P-384", "P-521"),
    "ECDH-ES+A128KW": ("P-256",),
    "ECDH-ES+A192KW": ("P-384",),
    "ECDH-ES+A256KW": ("P-521",),
}

_ALG_KEY_BYTES = {
    "ECDH-ES": 32,
    "ECDH-ES+A128KW": 16,
    "ECDH-ES+A192KW": 24,
    "ECDH-ES+A256KW": 32,
}

_KW_KEY_BYTES = {"A128KW": 16, "A192KW": 24, "A256KW": 32}
_CEK_BYTES = (16, 24, 32)

_DEFAULT_POLICY = {alg: list(curves) for alg, curves in _ALG_CURVES.items()}

# Unpadded base64url alphabet only: no padding, no standard-alphabet chars.
_B64URL_RE = re.compile(r"[A-Za-z0-9_-]+\Z")


def _b64decode(value):
    if not isinstance(value, str) or _B64URL_RE.fullmatch(value) is None:
        raise ValueError("invalid base64url value")
    padded = value + "=" * (-len(value) % 4)
    try:
        return base64.urlsafe_b64decode(padded.encode("ascii"))
    except Exception as exc:  # noqa: BLE001 - normalised to one error type
        raise ValueError("invalid base64url value") from exc


def _b64encode(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _point_add(left, right, params):
    if left is None:
        return right
    if right is None:
        return left
    px = params["p"]
    x1, y1 = left
    x2, y2 = right
    if x1 == x2:
        if (y1 + y2) % px == 0:
            return None
        slope = (3 * x1 * x1 + params["a"]) * pow(2 * y1 % px, -1, px) % px
    else:
        slope = (y2 - y1) * pow((x2 - x1) % px, -1, px) % px
    x3 = (slope * slope - x1 - x2) % px
    y3 = (slope * (x1 - x3) - y1) % px
    return (x3, y3)


def _point_mul(scalar, point, params):
    result = None
    addend = point
    while scalar:
        if scalar & 1:
            result = _point_add(result, addend, params)
        addend = _point_add(addend, addend, params)
        scalar >>= 1
    return result


def _validate_point(x, y, params):
    """Range, origin, curve equation and prime-order subgroup checks."""
    prime = params["p"]
    if not (0 <= x < prime and 0 <= y < prime):
        raise ValueError("coordinate out of range")
    if x == 0 and y == 0:
        raise ValueError("point must not be the point at origin")
    if (y * y - (x * x * x + params["a"] * x + params["b"])) % prime != 0:
        raise ValueError("point is not on the curve")
    # A point on the curve must belong to the n-order subgroup.
    if _point_mul(params["n"], (x, y), params) is not None:
        raise ValueError("point is not in the prime-order subgroup")


def _coordinate(value, size):
    # Coordinates are unpadded base64url strings with a fixed curve byte size.
    raw = _b64decode(value)
    if len(raw) != size:
        raise ValueError("invalid coordinate length")
    return int.from_bytes(raw, "big")


def validate_epk(epk):
    """Validate an ephemeral public JWK and return decoded coordinates."""
    if not isinstance(epk, dict):
        raise ValueError("invalid epk")
    if epk.get("kty") != "EC":
        raise ValueError("invalid epk")
    curve = epk.get("crv")
    if curve not in _CURVES:
        raise ValueError("unsupported curve")
    params = _CURVES[curve]
    size = params["size"]
    x = _coordinate(epk.get("x"), size)
    y = _coordinate(epk.get("y"), size)
    _validate_point(x, y, params)
    return {"kty": "EC", "crv": curve, "x": x, "y": y}


def check_alg(alg, policy):
    """Return True when the key management algorithm is allowed by policy.

    ``none``, unregistered algorithms, non-mapping policies, empty curve
    lists and unknown curves inside a list are all rejected.
    """
    if not isinstance(alg, str) or alg not in _ALG_CURVES:
        return False
    if not isinstance(policy, dict):
        return False
    allowed = policy.get(alg)
    if not isinstance(allowed, (list, tuple)) or not allowed:
        return False
    for curve in allowed:
        if curve not in _CURVES:
            return False
    return True


def _decode_party(value):
    if value is None:
        return b""
    if not isinstance(value, str):
        raise ValueError("invalid party info")
    if value == "":
        return b""
    return _b64decode(value)


def parse_header(header):
    """Parse and validate an ECDH-ES protected header."""
    if isinstance(header, (bytes, bytearray)):
        try:
            header = json.loads(bytes(header).decode("utf-8"))
        except Exception as exc:  # noqa: BLE001
            raise ValueError("invalid header") from exc
    elif isinstance(header, str):
        try:
            header = json.loads(header)
        except Exception as exc:  # noqa: BLE001
            raise ValueError("invalid header") from exc
    if not isinstance(header, dict):
        raise ValueError("invalid header")

    alg = header.get("alg")
    if not isinstance(alg, str) or alg not in _ALG_CURVES:
        raise ValueError("unsupported alg")
    enc = header.get("enc")
    if not isinstance(enc, str) or not enc:
        raise ValueError("invalid enc")

    epk = validate_epk(header.get("epk"))

    # Algorithm/curve binding is enforced before any key material is produced.
    if epk["crv"] not in _ALG_CURVES[alg]:
        raise ValueError("alg curve mismatch")

    apu = _decode_party(header.get("apu"))
    apv = _decode_party(header.get("apv"))
    return {"alg": alg, "enc": enc, "epk": epk, "apu": apu, "apv": apv}


def _concat_kdf(z_value, alg, apu, apv, key_bytes):
    alg_bytes = alg.encode("utf-8")
    other_info = (
        len(alg_bytes).to_bytes(4, "big")
        + alg_bytes
        + len(apu).to_bytes(4, "big")
        + apu
        + len(apv).to_bytes(4, "big")
        + apv
        + (key_bytes * 8).to_bytes(4, "big")
    )
    output = b""
    counter = 1
    while len(output) < key_bytes:
        output += hashlib.sha256(
            counter.to_bytes(4, "big") + z_value + other_info
        ).digest()
        counter += 1
    return output[:key_bytes]


def _normalise_epk(epk):
    """Accept either a raw JWK or a dict already carrying integer coords."""
    if not isinstance(epk, dict) or epk.get("kty") != "EC":
        raise ValueError("invalid epk")
    curve = epk.get("crv")
    if curve not in _CURVES:
        raise ValueError("unsupported curve")
    params = _CURVES[curve]
    size = params["size"]
    x_value = epk.get("x")
    y_value = epk.get("y")
    if isinstance(x_value, str):
        x = _coordinate(x_value, size)
    elif isinstance(x_value, int) and not isinstance(x_value, bool):
        x = x_value
    else:
        raise ValueError("invalid coordinate")
    if isinstance(y_value, str):
        y = _coordinate(y_value, size)
    elif isinstance(y_value, int) and not isinstance(y_value, bool):
        y = y_value
    else:
        raise ValueError("invalid coordinate")
    _validate_point(x, y, params)
    return curve, params, x, y


def derive_key(epk, sk, alg, apu, apv):
    """Derive a key management key from an ephemeral public key."""
    if alg not in _ALG_KEY_BYTES:
        raise ValueError("unsupported alg")
    if not isinstance(apu, (bytes, bytearray)) or not isinstance(
        apv, (bytes, bytearray)
    ):
        raise ValueError("invalid party info")
    if isinstance(sk, bool) or not isinstance(sk, (int, bytes, bytearray)):
        raise ValueError("invalid private key")
    if isinstance(sk, (bytes, bytearray)):
        sk = int.from_bytes(bytes(sk), "big")

    curve, params, x_value, y_value = _normalise_epk(epk)
    if curve not in _ALG_CURVES[alg]:
        raise ValueError("alg curve mismatch")
    if not 0 < sk < params["n"]:
        raise ValueError("invalid private key")

    shared = _point_mul(sk, (x_value, y_value), params)
    if shared is None:
        raise ValueError("invalid shared point")
    z_value = shared[0].to_bytes(params["size"], "big")
    return _concat_kdf(
        z_value, alg, bytes(apu), bytes(apv), _ALG_KEY_BYTES[alg]
    )


def _keystream(key, length):
    output = b""
    index = 0
    while len(output) < length:
        output += hashlib.sha256(
            b"kw-stream" + key + index.to_bytes(4, "big")
        ).digest()
        index += 1
    return output[:length]


def unwrap(cek_wrapped, key, alg):
    """Unwrap a content encryption key with the deterministic KW stand-in."""
    if alg not in _KW_KEY_BYTES:
        raise ValueError("unsupported alg")
    if not isinstance(key, (bytes, bytearray)):
        raise ValueError("invalid key")
    kek = bytes(key)
    if len(kek) != _KW_KEY_BYTES[alg]:
        raise ValueError("invalid key length")
    if not isinstance(cek_wrapped, (bytes, bytearray)):
        raise ValueError("invalid ciphertext")
    wrapped = bytes(cek_wrapped)
    if len(wrapped) < 8:
        raise ValueError("invalid ciphertext length")
    tag = wrapped[:8]
    ciphertext = wrapped[8:]
    if len(ciphertext) not in _CEK_BYTES:
        raise ValueError("invalid ciphertext length")
    expected_tag = hmac.new(
        kek, b"cek" + ciphertext, hashlib.sha256
    ).digest()[:8]
    if not hmac.compare_digest(tag, expected_tag):
        raise ValueError("integrity check failed")
    stream = _keystream(kek, len(ciphertext))
    return bytes(a ^ b for a, b in zip(ciphertext, stream))


def batch_unwrap(items):
    """Unwrap a sequence of independent requests and report each result.

    Every item is parsed, derived and unwrapped on its own; derived keys are
    never cached or shared between items, and one failure never aborts the
    remaining items.
    """
    results = []
    for item in items:
        try:
            if not isinstance(item, dict):
                raise ValueError("invalid batch item")
            header = parse_header(item.get("header"))
            policy = item.get("policy", _DEFAULT_POLICY)
            if not check_alg(header["alg"], policy):
                raise ValueError("alg not allowed")
            if header["epk"]["crv"] not in policy[header["alg"]]:
                raise ValueError("curve not allowed by policy")
            key = derive_key(
                header["epk"],
                item["sk"],
                header["alg"],
                header["apu"],
                header["apv"],
            )
            if header["alg"] == "ECDH-ES":
                cek = key
            else:
                kw_alg = header["alg"].split("+")[-1]
                cek = unwrap(item["cek_wrapped"], key, kw_alg)
            results.append({"ok": True, "cek": cek})
        except Exception as exc:  # noqa: BLE001 - per-item isolation
            results.append({"ok": False, "error": str(exc)})
    return results
