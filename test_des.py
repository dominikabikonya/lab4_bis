"""Тести: п'ять тестових векторів, парність і слабкі ключі,
обов'язкові тести циклу шифрування/розшифрування та перевірка MAC.

Запуск: python3 -m pytest -v
"""

import hashlib
import os
import shutil
import struct
import subprocess
import sys
import zlib
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

import des

HERE = Path(__file__).resolve().parent
RUN = HERE / "run.sh"

# На Linux і macOS тести ганяють саме run.sh, на Windows команди sh немає,
# тому той самий CLI викликається напряму через інтерпретатор Python.
USE_SH = os.name != "nt" and shutil.which("sh") is not None


def cli(*args):
    """Команда запуску програми для поточної платформи."""
    base = ["sh", str(RUN)] if USE_SH else [sys.executable, str(HERE / "des.py")]
    return base + list(args)


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def make_png():
    """Зібрати в пам'яті коректне RGB PNG-зображення 2x2."""
    def chunk(tag, payload):
        crc = zlib.crc32(tag + payload) & 0xFFFFFFFF
        return struct.pack(">I", len(payload)) + tag + payload + struct.pack(">I", crc)

    ihdr = chunk(b"IHDR", struct.pack(">IIBBBBB", 2, 2, 8, 2, 0, 0, 0))
    rows = b"\x00\xff\x00\x00\x00\xff\x00" + b"\x00\x00\x00\xff\xff\xff\xff"
    return (b"\x89PNG\r\n\x1a\n" + ihdr + chunk(b"IDAT", zlib.compress(rows))
            + chunk(b"IEND", b""))


# тестові вектори

def test_vector1_block_with_rounds():
    key = des.parse_key("133457799BBCDFF1")
    pt = bytes.fromhex("0123456789ABCDEF")
    ct, rounds = des.trace_block(pt, key)
    assert ct.hex().upper() == "85E813540F0AB405"
    assert len(rounds) == 16
    assert des.decrypt_block(ct, key) == pt


def test_vector2_fips81_block():
    key = des.parse_key("0123456789ABCDEF")
    ct = des.encrypt_block(b"Now is t", key)
    assert ct.hex().upper() == "3FA40E8A984D4815"
    assert des.decrypt_block(ct, key) == b"Now is t"


def test_vector3_fips81_cbc_chain():
    key = des.parse_key("0123456789ABCDEF")
    iv = bytes.fromhex("1234567890ABCDEF")
    pt = b"Now is the time for all "
    out = des.cbc_encrypt(pt, key, iv)
    assert out[:8] == iv
    assert out[8:32].hex().upper() == (
        "E5C7CDDE872BF27C" "43E934008C389C0F" "683788499A7C05F6"
    )
    assert len(out[8:]) == 32          # 24 байти даних + повний блок доповнення
    assert des.cbc_decrypt(out, key) == pt


def test_vector4_mac():
    key = des.parse_key("0123456789ABCDEF")
    assert des.cbc_mac(b"Now is the time for all ", key).hex().upper() == "11B27D834A55577B"


def test_vector5_mac_empty_file():
    key = des.parse_key("0123456789ABCDEF")
    assert des.cbc_mac(b"", key).hex().upper() == "086F9A1D74C94D4E"


# парність і слабкі ключі

def test_parity_check_and_fix():
    key = bytes.fromhex("0023456789ABCDEF")
    assert des.bad_parity_bytes(key) == [0]
    assert des.fix_parity(key) == bytes.fromhex("0123456789ABCDEF")
    assert des.bad_parity_bytes(des.fix_parity(key)) == []


@pytest.mark.parametrize("key_hex", des.WEAK_KEYS)
def test_weak_keys_rejected(key_hex):
    with pytest.raises(ValueError, match="слабкий"):
        des.parse_key(key_hex)


@pytest.mark.parametrize("key_hex", des.SEMI_WEAK_KEYS)
def test_semi_weak_keys_rejected(key_hex):
    with pytest.raises(ValueError, match="напівслабкий"):
        des.parse_key(key_hex)


def test_bad_key_format():
    with pytest.raises(ValueError):
        des.parse_key("12345")
    with pytest.raises(ValueError):
        des.parse_key("ZZ3457799BBCDFF1")


# обов'язкові тести

@pytest.mark.parametrize(("name", "data"), [
    ("empty.bin", b""),
    ("one_byte.bin", b"A"),
    ("exact_block.bin", b"12345678"),
    ("block_plus_one.bin", b"B" * 25),          # 8k+1
    ("image.png", make_png()),
    ("cyrillic.txt", "Привіт! Перевірка кирилиці в DES-CBC.".encode()),
])
def test_file_roundtrip_sha256(tmp_path, name, data):
    key_hex = "133457799BBCDFF1"
    src, enc, dec = tmp_path / name, tmp_path / f"{name}.enc", tmp_path / f"{name}.dec"
    src.write_bytes(data)

    r = subprocess.run(cli("enc", key_hex, str(src), str(enc)),
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    # IV (8 байтів) + дані, доповнені PKCS#7 до кратності 8
    assert len(enc.read_bytes()) == 8 + (len(data) // 8 + 1) * 8

    r = subprocess.run(cli("dec", key_hex, str(enc), str(dec)),
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    assert sha256(dec.read_bytes()) == sha256(data)


def test_mac_cli_and_tampering(tmp_path):
    key_hex, other_key_hex = "0123456789ABCDEF", "133457799BBCDFF1"
    f = tmp_path / "message.txt"
    f.write_bytes(b"Now is the time for all ")

    r = subprocess.run(cli("mac", key_hex, str(f)), capture_output=True, text=True)
    tag = r.stdout.strip()
    assert r.returncode == 0 and tag == "11B27D834A55577B"

    # правильний ключ і незмінений файл -> OK, код 0
    r = subprocess.run(cli("verify", key_hex, str(f), tag), capture_output=True, text=True)
    assert r.returncode == 0 and r.stdout.strip() == "OK"

    # чужий ключ -> FAIL, код 1
    r = subprocess.run(cli("verify", other_key_hex, str(f), tag), capture_output=True, text=True)
    assert r.returncode == 1 and r.stdout.strip() == "FAIL"

    # змінений один байт -> FAIL, код 1
    bad = bytearray(f.read_bytes())
    bad[5] ^= 0x01
    g = tmp_path / "tampered.txt"
    g.write_bytes(bytes(bad))
    r = subprocess.run(cli("verify", key_hex, str(g), tag), capture_output=True, text=True)
    assert r.returncode == 1 and r.stdout.strip() == "FAIL"


# Encrypt-then-MAC і доповнення

def test_encrypt_then_mac():
    k_enc = des.parse_key("133457799BBCDFF1")
    k_mac = des.parse_key("0123456789ABCDEF")
    msg = "Конфіденційне повідомлення".encode()

    blob, tag = des.encrypt_then_mac(msg, k_enc, k_mac)
    assert des.verify_and_decrypt(blob, tag.hex(), k_enc, k_mac) == msg

    # однаковий ключ для шифрування і MAC заборонений
    with pytest.raises(ValueError, match="різними"):
        des.encrypt_then_mac(msg, k_enc, k_enc)

    # зіпсований шифротекст не доходить до розшифрування
    bad = bytearray(blob)
    bad[-1] ^= 0x80
    with pytest.raises(ValueError, match="MAC не збігається"):
        des.verify_and_decrypt(bytes(bad), tag.hex(), k_enc, k_mac)


def test_pkcs7_full_block_when_length_divisible():
    assert des.pad(b"ABCDEFGH") == b"ABCDEFGH" + b"\x08" * 8
    assert des.unpad(des.pad(b"ABCDEFGH")) == b"ABCDEFGH"
    with pytest.raises(ValueError):
        des.unpad(b"ABCDEFG\x09")