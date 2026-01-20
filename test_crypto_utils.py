import os

from crypto_utils import (
    pkcs7_pad,
    pkcs7_unpad,
    aes_cbc_encrypt,
    aes_cbc_decrypt,
    compute_hmac,
    verify_hmac,
    encrypt_and_mac,
    verify_mac_and_decrypt,
    generate_random_bytes,
    generate_iv,
    generate_nonce,
    constant_time_compare,
)


def test_pkcs7_padding_basic():
    data = b"hello"
    padded = pkcs7_pad(data)
    assert pkcs7_unpad(padded) == data
    print("\nPKCS#7 basic padding")


def test_pkcs7_padding_full_block():
    data = b"A" * 16
    padded = pkcs7_pad(data)
    assert len(padded) == 32
    assert pkcs7_unpad(padded) == data
    print("PKCS#7 full block padding")


def test_pkcs7_padding_empty():
    data = b""
    padded = pkcs7_pad(data)
    assert pkcs7_unpad(padded) == data
    print("PKCS#7 empty input")


def test_pkcs7_invalid_padding():
    bad = b"ICE ICE BABY\x04\x04\x04\x05"
    try:
        pkcs7_unpad(bad)
        assert False, "Invalid padding not detected"
    except ValueError:
        print("PKCS#7 invalid padding detected")


def test_aes_cbc_encrypt_decrypt():
    key = os.urandom(16)
    plaintext = b"Secret message"

    ciphertext, iv = aes_cbc_encrypt(plaintext, key)
    recovered = aes_cbc_decrypt(ciphertext, key, iv)

    assert recovered == plaintext
    print("AES-CBC encrypt/decrypt")


def test_aes_cbc_wrong_key():
    key = os.urandom(16)
    wrong_key = os.urandom(16)
    plaintext = b"Attack at dawn"

    ciphertext, iv = aes_cbc_encrypt(plaintext, key)

    try:
        aes_cbc_decrypt(ciphertext, wrong_key, iv)
        assert False, "Decryption with wrong key should fail"
    except ValueError:
        print("AES-CBC wrong key detected")


def test_hmac_basic():
    key = b"mac-key"
    message = b"authenticated data"

    tag = compute_hmac(key, message)

    assert verify_hmac(key, message, tag)
    assert not verify_hmac(key, message + b"!", tag)
    print("HMAC compute/verify")


def test_constant_time_compare():
    a = b"abc"
    b = b"abc"
    c = b"abd"

    assert constant_time_compare(a, b)
    assert not constant_time_compare(a, c)
    print("Constant-time comparison")


def test_encrypt_then_mac_roundtrip():
    enc_key = os.urandom(16)
    mac_key = os.urandom(32)
    header = b"\x01client01\x00\x01"
    plaintext = b"Top secret payload"

    ciphertext, iv, tag = encrypt_and_mac(plaintext, enc_key, mac_key, header)

    recovered = verify_mac_and_decrypt(header, iv, ciphertext, tag, enc_key, mac_key)

    assert recovered == plaintext
    print("Encrypt-then-MAC round trip")


def test_encrypt_then_mac_ciphertext_tamper():
    enc_key = os.urandom(16)
    mac_key = os.urandom(32)
    header = b"\x01client01\x00\x01"
    plaintext = b"Sensitive data"

    ciphertext, iv, tag = encrypt_and_mac(plaintext, enc_key, mac_key, header)

    tampered = bytearray(ciphertext)
    tampered[0] ^= 0x01

    try:
        verify_mac_and_decrypt(header, iv, bytes(tampered), tag, enc_key, mac_key)
        assert False, "Ciphertext tampering not detected"
    except ValueError:
        print("Ciphertext tampering detected")


def test_encrypt_then_mac_iv_tamper():
    enc_key = os.urandom(16)
    mac_key = os.urandom(32)
    header = b"\x01client01\x00\x01"
    plaintext = b"Sensitive data"

    ciphertext, iv, tag = encrypt_and_mac(plaintext, enc_key, mac_key, header)

    bad_iv = bytearray(iv)
    bad_iv[0] ^= 0x01

    try:
        verify_mac_and_decrypt(header, bytes(bad_iv), ciphertext, tag, enc_key, mac_key)
        assert False
    except ValueError:
        print("IV tampering detected")


def test_encrypt_then_mac_hmac_tamper():
    enc_key = os.urandom(16)
    mac_key = os.urandom(32)
    header = b"\x01client01\x00\x01"
    plaintext = b"Sensitive data"

    ciphertext, iv, tag = encrypt_and_mac(plaintext, enc_key, mac_key, header)

    bad_tag = bytearray(tag)
    bad_tag[0] ^= 0x01

    try:
        verify_mac_and_decrypt(header, iv, ciphertext, bytes(bad_tag), enc_key, mac_key)
        assert False
    except ValueError:
        print("HMAC tampering detected")


def test_random_generators():
    r1 = generate_random_bytes(16)
    r2 = generate_random_bytes(16)
    assert r1 != r2

    iv1 = generate_iv()
    iv2 = generate_iv()
    assert iv1 != iv2

    n1 = generate_nonce()
    n2 = generate_nonce()
    assert n1 != n2

    print("Random generators")


if __name__ == "__main__":
    test_pkcs7_padding_basic()
    test_pkcs7_padding_full_block()
    test_pkcs7_padding_empty()
    test_pkcs7_invalid_padding()

    test_aes_cbc_encrypt_decrypt()
    test_aes_cbc_wrong_key()

    test_hmac_basic()
    test_constant_time_compare()

    test_encrypt_then_mac_roundtrip()
    test_encrypt_then_mac_ciphertext_tamper()
    test_encrypt_then_mac_iv_tamper()
    test_encrypt_then_mac_hmac_tamper()

    test_random_generators()

    print("\nALL TESTS PASSED")
