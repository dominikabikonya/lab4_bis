"""Аналітична частина лабораторної роботи 4.

Експерименти:
  1) лавинний ефект (зміна 1 біта відкритого тексту і 1 біта ключа) + гістограма;
  2) поширення помилки в режимі CBC;
  3) ECB проти CBC на BMP-зображенні;
  4) властивості ключа та оцінка часу повного перебору 2^56 ключів;
  5) підробка CBC-MAC і два способи закрити вразливість.

Запуск: python3 analysis.py
"""

import os
import struct
import time
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

import des

OUT = Path(__file__).resolve().parent / "output"


def hamming(a, b):
    """Відстань Геммінга між двома послідовностями байтів."""
    return sum(bin(x ^ y).count("1") for x, y in zip(a, b))


# -------------------------------------------- 0) ланцюжок CBC для звіту

def cbc_chain_table():
    """Покрокова таблиця режиму CBC для вектора FIPS 81."""
    print("\n=== Ланцюжок CBC (вектор FIPS 81) ===")
    key = des.parse_key("0123456789ABCDEF")
    iv = bytes.fromhex("1234567890ABCDEF")
    data = des.pad(b"Now is the time for all ")
    keys = des.subkeys(key)
    prev = iv
    print(f"{'Блок':>4} | {'P_i':^16} | {'P_i ^ C_i-1':^16} | {'C_i':^16}")
    for i in range(0, len(data), 8):
        block = data[i:i + 8]
        x = des.xor(block, prev)
        prev = des.process_block(x, keys)
        print(f"{i // 8 + 1:>4} | {block.hex().upper()} | {x.hex().upper()} "
              f"| {prev.hex().upper()}")


# ------------------------------------------------- 1) лавинний ефект

def avalanche(trials=500):
    """Змінюємо 1 біт відкритого тексту або 1 активний біт ключа."""
    print("\n=== Лавинний ефект ===")
    pt_flips, key_flips = [], []
    for _ in range(trials):
        pt = os.urandom(8)
        key = des.fix_parity(os.urandom(8))
        if des.weak_kind(key):
            continue
        keys = des.subkeys(key)
        base = des.process_block(pt, keys)

        # один біт відкритого тексту
        i = os.urandom(1)[0] % 64
        pt2 = bytearray(pt)
        pt2[i // 8] ^= 1 << (i % 8)
        pt_flips.append(hamming(base, des.process_block(bytes(pt2), keys)))

        # один активний біт ключа (біти парності на шифр не впливають)
        b = os.urandom(1)[0] % 8
        bit = os.urandom(1)[0] % 7 + 1
        key2 = bytearray(key)
        key2[b] ^= 1 << bit
        keys2 = des.subkeys(bytes(key2), allow_weak=True)
        key_flips.append(hamming(base, des.process_block(pt, keys2)))

    print(f"випробувань: {len(pt_flips)}")
    print(f"зміна 1 біта тексту -> у середньому {sum(pt_flips)/len(pt_flips):.2f} / 64 "
          f"бітів шифротексту (min {min(pt_flips)}, max {max(pt_flips)})")
    print(f"зміна 1 біта ключа  -> у середньому {sum(key_flips)/len(key_flips):.2f} / 64 "
          f"бітів шифротексту (min {min(key_flips)}, max {max(key_flips)})")

    fig, ax = plt.subplots(1, 2, figsize=(10, 4))
    for a, vals, title in ((ax[0], pt_flips, "зміна 1 біта відкритого тексту"),
                           (ax[1], key_flips, "зміна 1 біта ключа")):
        a.hist(vals, bins=range(16, 50), edgecolor="white")
        a.axvline(32, color="black", label="ідеал 32 біти")
        a.set_title(title)
        a.set_xlabel("змінено бітів шифротексту")
        a.set_ylabel("частота")
        a.legend()
    plt.tight_layout()
    plt.savefig(OUT / "avalanche.png", dpi=150)
    plt.close(fig)
    print("гістограму збережено ->", OUT / "avalanche.png")


# ------------------------------------- 2) поширення помилки в CBC

def cbc_error():
    """Інвертуємо 1 біт у блоці C1 і дивимось, що буде після розшифрування."""
    print("\n=== Поширення помилки в CBC ===")
    key = des.parse_key("133457799BBCDFF1")
    iv = bytes.fromhex("0102030405060708")
    pt = b"BLOCK_0_BLOCK_1_BLOCK_2_BLOCK_3_"
    ct = bytearray(des.cbc_encrypt_raw(pt, key, iv))
    ct[8] ^= 0x01                       # перший байт блоку C1
    dec = des.cbc_decrypt_raw(bytes(ct), key, iv)
    for i in range(4):
        a, b = pt[i * 8:(i + 1) * 8], dec[i * 8:(i + 1) * 8]
        print(f"P{i}: було {a!r} стало {b!r} змінено {hamming(a, b)}/64 бітів")


# ----------------------------------------- 3) ECB проти CBC на BMP

def make_bmp(w=128, h=128):
    """Синтетичне нестиснуте 24-бітне BMP з великими однотонними ділянками."""
    row_size = (w * 3 + 3) & ~3
    pixels = bytearray()
    for y in range(h):
        row = bytearray(row_size)
        for x in range(w):
            dx, dy = x - w // 2, y - h // 2
            if x < 12 or x >= w - 12 or y < 12 or y >= h - 12:
                px = (40, 40, 200)                       # рамка
            elif dx * dx + dy * dy < (w // 3) ** 2:
                px = (220, 180, 30)                      # коло
            else:
                px = (245, 245, 245)                     # фон
            row[x * 3:x * 3 + 3] = bytes(px)
        pixels += row
    size = 54 + len(pixels)
    head = struct.pack("<2sIHHI", b"BM", size, 0, 0, 54)
    head += struct.pack("<IiiHHIIiiII", 40, w, h, 1, 24, 0, len(pixels),
                        2835, 2835, 0, 0)
    return head + bytes(pixels)


def ecb_vs_cbc():
    """Шифруємо пікселі BMP поблоково без зчеплення і в режимі CBC."""
    print("\n=== ECB проти CBC ===")
    key = des.parse_key("133457799BBCDFF1")
    iv = bytes.fromhex("1234567890ABCDEF")
    bmp = make_bmp()
    head, body = bmp[:54], bmp[54:]      # заголовок не шифруємо

    keys = des.subkeys(key)
    ecb = bytearray()
    for i in range(0, len(body) - len(body) % 8, 8):
        ecb += des.process_block(body[i:i + 8], keys)
    ecb += body[len(body) - len(body) % 8:]

    cbc = des.cbc_encrypt_raw(body, key, iv)[:len(body)]

    (OUT / "bmp_orig.bmp").write_bytes(bmp)
    (OUT / "bmp_ecb.bmp").write_bytes(head + bytes(ecb))
    (OUT / "bmp_cbc.bmp").write_bytes(head + cbc)

    # скільки однакових блоків шифротексту трапилось у кожному режимі
    def repeats(data):
        blocks = [data[i:i + 8] for i in range(0, len(data) - 7, 8)]
        return len(blocks) - len(set(blocks)), len(blocks)

    r_ecb, total = repeats(bytes(ecb))
    r_cbc, _ = repeats(cbc)
    print(f"повторюваних блоків шифротексту: ECB {r_ecb} з {total}, CBC {r_cbc} з {total}")
    print("файли збережено:", ", ".join(f.name for f in
          (OUT / "bmp_orig.bmp", OUT / "bmp_ecb.bmp", OUT / "bmp_cbc.bmp")))


# ---------------------------------- 4) властивості ключа і перебір

def key_properties():
    """Парність, слабкий ключ, властивість доповнення, оцінка перебору."""
    print("\n=== Властивості ключа ===")
    pt = bytes.fromhex("0123456789ABCDEF")
    k = bytes.fromhex("133457799BBCDFF1")

    # 1. ключі, що відрізняються лише бітами парності
    k_par = bytes(b ^ 0x01 for b in k)
    c1 = des.process_block(pt, des.subkeys(k, allow_weak=True))
    c2 = des.process_block(pt, des.subkeys(k_par, allow_weak=True))
    assert c1 == c2
    print(f"парність: E({k.hex().upper()}, P) = E({k_par.hex().upper()}, P) "
          f"= {c1.hex().upper()}")

    # 2. слабкий ключ: усі підключі однакові, тому E(E(P)) = P
    weak = bytes.fromhex("0101010101010101")
    wk = des.subkeys(weak, allow_weak=True)
    assert len(set(wk)) == 1
    once = des.process_block(pt, wk)
    assert des.process_block(once, wk) == pt
    print(f"слабкий ключ 0101010101010101: E_K(E_K(P)) = P, усі 16 підключів однакові")

    # 3. властивість доповнення E(~K, ~P) = ~E(K, P)
    inv = lambda s: bytes(~b & 0xFF for b in s)
    assert des.process_block(inv(pt), des.subkeys(inv(k), allow_weak=True)) == inv(c1)
    print("доповнення: E(~K, ~P) = ~E(K, P) — підтверджено")

    # 4. оцінка повного перебору
    n = 20000
    keys = des.subkeys(k)
    t0 = time.perf_counter()
    block = pt
    for _ in range(n):
        block = des.process_block(block, keys)
    speed = n / (time.perf_counter() - t0)
    total = 2 ** 56
    years = total / speed / (365.25 * 24 * 3600)
    hours_hw = total / 1e11 / 3600
    print(f"швидкість цієї реалізації: {speed:,.0f} операцій DES/с "
          f"-> перебір 2^56 ключів ~{years:,.0f} років")
    print(f"апаратний кластер FPGA/ASIC (~10^11 ключів/с) -> "
          f"~{hours_hw:.1f} год (~{hours_hw / 24:.1f} доби)")


# ------------------------------------------- 5) підробка CBC-MAC

def mac_forgery():
    """Склеювання двох повідомлень дає третє з уже відомим тегом."""
    print("\n=== Підробка CBC-MAC ===")
    key = des.parse_key("0123456789ABCDEF")       # атакуючому невідомий
    m1 = b"Transfer $100 to Alice"
    m2 = b"Pay $9999 to Mallory!"
    t1, t2 = des.cbc_mac(m1, key), des.cbc_mac(m2, key)
    print(f"T1 = {t1.hex().upper()}  T2 = {t2.hex().upper()}")

    forged = des.pad(m1) + des.xor(m2[:8], t1) + m2[8:]
    t_forged = des.cbc_mac(forged, key)
    assert t_forged == t2
    print(f"MAC склеєного повідомлення = {t_forged.hex().upper()} = T2 "
          f"(ключ не знадобився)")

    # захист 1: EMAC — останній блок ще раз шифруємо окремим ключем K2.
    # Атакуючий бачить лише E_K2(T1) і не знає самого T1, тому в XOR
    # йому нічого підставити: спроба з видимим тегом дає хибний MAC.
    k2 = des.parse_key("133457799BBCDFF1")
    emac = lambda m: des.encrypt_block(des.cbc_mac(m, key), k2)
    e1, e2 = emac(m1), emac(m2)
    attempt = des.pad(m1) + des.xor(m2[:8], e1) + m2[8:]
    assert emac(attempt) != e2
    print(f"EMAC: видимі теги {e1.hex().upper()} / {e2.hex().upper()}; "
          f"спроба склеювання дає {emac(attempt).hex().upper()} != {e2.hex().upper()}")

    # захист 2: довжина повідомлення першим блоком
    lmac = lambda m: des.cbc_mac(len(m).to_bytes(8, "big") + m, key)
    assert lmac(forged) != lmac(m2)
    print(f"префікс довжини: {lmac(forged).hex().upper()} != {lmac(m2).hex().upper()} "
          f"— підробка не проходить")


def main():
    OUT.mkdir(exist_ok=True)
    cbc_chain_table()
    avalanche()
    cbc_error()
    ecb_vs_cbc()
    key_properties()
    mac_forgery()


if __name__ == "__main__":
    main()
