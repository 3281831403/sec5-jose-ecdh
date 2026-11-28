"""Public contract tests for ECDH-ES key agreement."""

from __future__ import annotations

import pytest

from joseecdh import batch_unwrap, derive_key, parse_header, unwrap, validate_epk

EPK = {
    "kty": "EC",
    "crv": "P-256",
    "x": "6mjXtv7fC3GHiTjVHXH4cp4Ky4wsbfiz156KS5CUnuA",
    "y": "KidEyXLJ_OeHAUqWSo6gyE1xT-qk3oI_6FoiSk3QSPo",
}

HEADER = {
    "alg": "ECDH-ES",
    "enc": "A256GCM",
    "epk": EPK,
    "apu": "QWxpY2U",
    "apv": "Qm9i",
}

OFF_CURVE = {
    "kty": "EC",
    "crv": "P-256",
    "x": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE",
    "y": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE",
}

KEY_256 = bytes(range(32))
CEK_256 = bytes(range(32, 64))
WRAP_256 = bytes.fromhex(
    "c55301cd20ea5f0df2a4f7d58fae28e0107e3ee5bc0c1e30ba3f3fae833b976c"
    "cf2d69d7939932ca"
)

BATCH_ITEMS = [
    {
        "header": {"alg": "ECDH-ES+A128KW", "enc": "A128GCM", "epk": EPK},
        "sk": 5,
        "cek_wrapped": bytes.fromhex("9408db49ec3de3adc1117cd18df8b0e408d0a7940a76c5f0"),
    },
    {
        "header": {"alg": "ECDH-ES+A128KW", "enc": "A128GCM", "epk": EPK},
        "sk": 7,
        "cek_wrapped": bytes.fromhex("87fce7efaddaa318f45deb46f047cea864b4f20b24436030"),
    },
]


def test_parse_header_decodes_party_info() -> None:
    parsed = parse_header(HEADER)
    assert parsed["alg"] == "ECDH-ES"
    assert parsed["apu"] == b"Alice"
    assert parsed["apv"] == b"Bob"


def test_validate_epk_rejects_off_curve_point() -> None:
    with pytest.raises(ValueError):
        validate_epk(OFF_CURVE)


def test_unwrap_a256kw_roundtrip() -> None:
    try:
        recovered = unwrap(WRAP_256, KEY_256, "A256KW")
    except ValueError:
        recovered = None
    assert recovered == CEK_256


def test_derive_key_empty_party_info_vector() -> None:
    assert (
        derive_key(EPK, 5, "ECDH-ES", b"", b"").hex()
        == "9940f78398a878976e2faeb17d5778b5f7bad8094a23320b7ca958c268a105ad"
    )


def test_batch_unwrap_uses_per_item_key() -> None:
    results = batch_unwrap(BATCH_ITEMS)
    assert [item["ok"] for item in results] == [True, True]
    assert results[0]["cek"] != results[1]["cek"]