"""Cryptographic primitive tests.

The RFC 1320 MD4 vectors and the RFC 3961 n-fold vectors are public
ground truth. The Kerberos key derivation and encryption paths are checked
for structural correctness and round-trip fidelity, and against the
independent oracle vectors captured in ``tests/vectors.py``.
"""

from __future__ import annotations

import pytest

from adap.exploit.krb_crypto import (
    ETYPE_AES128,
    ETYPE_AES256,
    ETYPE_RC4,
    KerberosCryptoError,
    decrypt,
    encrypt,
    make_checksum,
    md4,
    nfold,
    string_to_key,
)

RFC1320_MD4_VECTORS = [
    (b"", "31d6cfe0d16ae931b73c59d7e0c089c0"),
    (b"a", "bde52cb31de33e46245e05fbdbd6fb24"),
    (b"abc", "a448017aaf21d8525fc10ae87aa6729d"),
    (b"message digest", "d9130a8164549fe818874806e1c7014b"),
    (b"abcdefghijklmnopqrstuvwxyz", "d79e1c308aa5bbcdeea8ed63df412da9"),
    (b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789", "043f8582f241db351ce627e153e7f0e4"),
    (b"1234567890" * 8, "e33b4ddc9c38f2199c3e7b164fcc0536"),
]

RFC3961_NFOLD_VECTORS = [
    ("012345", 64, "16582aae5960d2e095b11b52b6266d4c5a18b02e5c63c0c2c16562aaa5964d2d995b31b55b62c6d485a0cb0255c62c0c5c16b62b6a59c4d2a995431b05b68c6d"),
    ("password", 32, "70617373776f72649323830b9b9bbb7bdbdc991c185cdcdde6eedee4c8e0c2e6"),
]


@pytest.mark.parametrize(("payload", "expected"), RFC1320_MD4_VECTORS)
def test_md4_rfc1320_vectors(payload: bytes, expected: str) -> None:
    assert md4(payload).hex() == expected


def test_md4_is_not_md5() -> None:
    assert md4(b"abc").hex() != "900150983cd24fb0d6963f7d28e17f72"


@pytest.mark.parametrize("etype", [ETYPE_RC4, ETYPE_AES128, ETYPE_AES256])
def test_string_to_key_is_deterministic(etype: int) -> None:
    first = string_to_key(etype, "Password123!", "LAB.LOCALalice")
    second = string_to_key(etype, "Password123!", "LAB.LOCALalice")
    assert first == second
    assert len(first) == {ETYPE_RC4: 16, ETYPE_AES128: 16, ETYPE_AES256: 32}[etype]


@pytest.mark.parametrize("etype", [ETYPE_AES128, ETYPE_AES256])
def test_string_to_key_depends_on_salt(etype: int) -> None:
    assert string_to_key(etype, "Password123!", "LAB.LOCALalice") != string_to_key(
        etype, "Password123!", "LAB.LOCALbob"
    )


@pytest.mark.parametrize("etype", [ETYPE_RC4, ETYPE_AES128, ETYPE_AES256])
def test_string_to_key_depends_on_password(etype: int) -> None:
    assert string_to_key(etype, "Password123!", "LAB.LOCALalice") != string_to_key(
        etype, "Password1234!", "LAB.LOCALalice"
    )


def test_rc4_ignores_salt() -> None:
    """RFC 4757 defines RC4 string-to-key as MD4 of the password only."""
    assert string_to_key(ETYPE_RC4, "Password123!", "LAB.LOCALalice") == string_to_key(
        ETYPE_RC4, "Password123!", "OTHERREALMbob"
    )


def test_nfold_is_length_preserving() -> None:
    for size in (16, 24, 32, 48, 64):
        folded = nfold(b"password", size)
        assert len(folded) == size


@pytest.mark.parametrize(("payload", "size", "expected"), RFC3961_NFOLD_VECTORS)
def test_nfold_known_vector(payload: str, size: int, expected: str) -> None:
    assert nfold(payload.encode("ascii"), size).hex() == expected


@pytest.mark.parametrize("etype", [ETYPE_RC4, ETYPE_AES128, ETYPE_AES256])
@pytest.mark.parametrize("usage", [2, 3, 7, 8])
@pytest.mark.parametrize("length", [0, 1, 15, 16, 17, 64])
def test_encrypt_decrypt_round_trip(etype: int, usage: int, length: int) -> None:
    key = string_to_key(etype, "Password123!", "LAB.LOCALalice")
    plaintext = bytes(range(length))
    cipher = encrypt(etype, key, usage, plaintext)
    assert decrypt(etype, key, usage, cipher) == plaintext


@pytest.mark.parametrize("etype", [ETYPE_RC4, ETYPE_AES128, ETYPE_AES256])
def test_encrypt_uses_a_fresh_confounder(etype: int) -> None:
    key = string_to_key(etype, "Password123!", "LAB.LOCALalice")
    first = encrypt(etype, key, 3, b"payload")
    second = encrypt(etype, key, 3, b"payload")
    assert first != second


@pytest.mark.parametrize("etype", [ETYPE_RC4, ETYPE_AES128, ETYPE_AES256])
def test_decrypt_rejects_a_tampered_ciphertext(etype: int) -> None:
    key = string_to_key(etype, "Password123!", "LAB.LOCALalice")
    cipher = bytearray(encrypt(etype, key, 3, b"payload"))
    cipher[-1] ^= 0xFF
    with pytest.raises(KerberosCryptoError):
        decrypt(etype, key, 3, bytes(cipher))


@pytest.mark.parametrize("etype", [ETYPE_AES128, ETYPE_AES256])
def test_decrypt_rejects_the_wrong_key(etype: int) -> None:
    """AES modes authenticate the ciphertext, RC4-HMAC does not."""
    key = string_to_key(etype, "Password123!", "LAB.LOCALalice")
    other = string_to_key(etype, "Password123!", "LAB.LOCALbob")
    cipher = encrypt(etype, key, 3, b"payload")
    with pytest.raises(KerberosCryptoError):
        decrypt(etype, other, 3, cipher)


def test_make_checksum_hmac_md5() -> None:
    key = b"\x10" * 16
    checksum = make_checksum(0xFFFFFF76, key, 17, b"data")
    assert len(checksum) == 16


@pytest.mark.parametrize(
    ("cksumtype", "expected_length"),
    [(0x00000002, 16), (0x00000007, 16), (0x0000000F, 12), (0x00000010, 12), (0xFFFFFF76, 16)],
)
def test_make_checksum_lengths(cksumtype: int, expected_length: int) -> None:
    checksum = make_checksum(cksumtype, b"\x10" * 32, 17, b"data")
    assert len(checksum) == expected_length
