"""Лабораторна робота 4. DES, режим CBC та код автентичності CBC-MAC.

Ядро шифру (перестановки, S-блоки, розклад ключів, 16 раундів Фейстеля),
доповнення PKCS#7, режим CBC, CBC-MAC і схема Encrypt-then-MAC
реалізовані самостійно, без сторонніх бібліотек.
"""

import getpass
import hmac
import os
import sys

# таблиці DES

# Початкова перестановка IP: перемішує 64 біти вхідного блоку
IP = (
    58, 50, 42, 34, 26, 18, 10, 2,
    60, 52, 44, 36, 28, 20, 12, 4,
    62, 54, 46, 38, 30, 22, 14, 6,
    64, 56, 48, 40, 32, 24, 16, 8,
    57, 49, 41, 33, 25, 17, 9, 1,
    59, 51, 43, 35, 27, 19, 11, 3,
    61, 53, 45, 37, 29, 21, 13, 5,
    63, 55, 47, 39, 31, 23, 15, 7,
)

# Кінцева перестановка FP = IP^-1
FP = (
    40, 8, 48, 16, 56, 24, 64, 32,
    39, 7, 47, 15, 55, 23, 63, 31,
    38, 6, 46, 14, 54, 22, 62, 30,
    37, 5, 45, 13, 53, 21, 61, 29,
    36, 4, 44, 12, 52, 20, 60, 28,
    35, 3, 43, 11, 51, 19, 59, 27,
    34, 2, 42, 10, 50, 18, 58, 26,
    33, 1, 41, 9, 49, 17, 57, 25,
)

# Розширення E: 32 біти правої половини -> 48 бітів
E = (
    32, 1, 2, 3, 4, 5,
    4, 5, 6, 7, 8, 9,
    8, 9, 10, 11, 12, 13,
    12, 13, 14, 15, 16, 17,
    16, 17, 18, 19, 20, 21,
    20, 21, 22, 23, 24, 25,
    24, 25, 26, 27, 28, 29,
    28, 29, 30, 31, 32, 1,
)

# Перестановка P: перемішує 32 біти після S-блоків
P = (
    16, 7, 20, 21, 29, 12, 28, 17,
    1, 15, 23, 26, 5, 18, 31, 10,
    2, 8, 24, 14, 32, 27, 3, 9,
    19, 13, 30, 6, 22, 11, 4, 25,
)

# PC-1: з 64 бітів ключа вибирає 56 активних (біти парності відкидаються)
PC1 = (
    57, 49, 41, 33, 25, 17, 9,
    1, 58, 50, 42, 34, 26, 18,
    10, 2, 59, 51, 43, 35, 27,
    19, 11, 3, 60, 52, 44, 36,
    63, 55, 47, 39, 31, 23, 15,
    7, 62, 54, 46, 38, 30, 22,
    14, 6, 61, 53, 45, 37, 29,
    21, 13, 5, 28, 20, 12, 4,
)

# PC-2: з 56-бітного регістра CD робить 48-бітний раундовий підключ
PC2 = (
    14, 17, 11, 24, 1, 5,
    3, 28, 15, 6, 21, 10,
    23, 19, 12, 4, 26, 8,
    16, 7, 27, 20, 13, 2,
    41, 52, 31, 37, 47, 55,
    30, 40, 51, 45, 33, 48,
    44, 49, 39, 56, 34, 53,
    46, 42, 50, 36, 29, 32,
)

# Кількість лівих циклічних зсувів у кожному з 16 раундів
SHIFTS = (1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1)

# Вісім S-блоків 4x16
S_BOXES = (
    (  # S1
        (14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7),
        (0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8),
        (4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0),
        (15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13),
    ),
    (  # S2
        (15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10),
        (3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5),
        (0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15),
        (13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9),
    ),
    (  # S3
        (10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8),
        (13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1),
        (13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7),
        (1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12),
    ),
    (  # S4
        (7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15),
        (13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9),
        (10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4),
        (3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14),
    ),
    (  # S5
        (2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9),
        (14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6),
        (4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14),
        (11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3),
    ),
    (  # S6
        (12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11),
        (10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8),
        (9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6),
        (4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13),
    ),
    (  # S7
        (4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1),
        (13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6),
        (1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2),
        (6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12),
    ),
    (  # S8
        (13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7),
        (1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2),
        (7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8),
        (2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11),
    ),
)

# 4 слабкі ключі DES (усі 16 підключів однакові)
WEAK_KEYS = (
    "0101010101010101",
    "FEFEFEFEFEFEFEFE",
    "E0E0E0E0F1F1F1F1",
    "1F1F1F1F0E0E0E0E",
)

# 12 напівслабких ключів DES (працюють парами: E_K1(E_K2(P)) = P)
SEMI_WEAK_KEYS = (
    "01FE01FE01FE01FE", "FE01FE01FE01FE01",
    "1FE01FE00EF10EF1", "E01FE01FF10EF10E",
    "01E001E001F101F1", "E001E001F101F101",
    "1FFE1FFE0EFE0EFE", "FE1FFE1FFE0EFE0E",
    "011F011F010E010E", "1F011F010E010E01",
    "E0FEE0FEF1FEF1FE", "FEE0FEE0FEF1FEF1",
)

BLOCK = 8                 # розмір блоку DES у байтах
ZERO_IV = b"\x00" * BLOCK  # нульовий вектор ініціалізації для MAC


# робота з ключем

def permute(value, table, width):
    """Переставити біти числа за таблицею (біти нумеруються з 1, від старшого)."""
    res = 0
    for pos in table:
        res = (res << 1) | ((value >> (width - pos)) & 1)
    return res


def rotate28(half, shift):
    """Циклічний лівий зсув 28-бітної половини ключа."""
    return ((half << shift) | (half >> (28 - shift))) & 0x0FFFFFFF


def bad_parity_bytes(key):
    """Індекси байтів ключа, у яких порушено непарну парність."""
    return [i for i, b in enumerate(key) if bin(b).count("1") % 2 == 0]


def fix_parity(key):
    """Виправити молодший біт кожного байта так, щоб одиниць було непарно."""
    out = bytearray()
    for b in key:
        top7 = b & 0xFE
        out.append(top7 | (1 if bin(top7).count("1") % 2 == 0 else 0))
    return bytes(out)


def weak_kind(key):
    """Повернути 'слабкий', 'напівслабкий' або '' для 8-байтового ключа."""
    h = key.hex().upper()
    if h in WEAK_KEYS:
        return "слабкий"
    if h in SEMI_WEAK_KEYS:
        return "напівслабкий"
    # той самий ключ з іншими бітами парності дає ті самі підключі,
    # тому перевіряємо ще й сам 56-бітний ключ після PC-1
    h_fixed = fix_parity(key).hex().upper()
    if h_fixed in WEAK_KEYS:
        return "слабкий"
    if h_fixed in SEMI_WEAK_KEYS:
        return "напівслабкий"
    return ""


def parse_key(key_hex, warn=True):
    """Перевірити 16-символьний hex-ключ: формат, парність, слабкі ключі."""
    s = key_hex.strip()
    if len(s) != 16:
        raise ValueError(f"ключ має містити 16 hex-символів (отримано {len(s)})")
    try:
        key = bytes.fromhex(s)
    except ValueError:
        raise ValueError("ключ має містити лише символи 0-9 та A-F")

    bad = bad_parity_bytes(key)
    if bad and warn:
        print(f"[попередження] порушено біт парності в байтах {bad}", file=sys.stderr)

    kind = weak_kind(key)
    if kind:
        raise ValueError(f"відхилено {kind} ключ DES: {s.upper()}")
    return key


def subkeys(key, allow_weak=False):
    """Згенерувати 16 раундових підключів K1..K16 по 48 бітів."""
    if len(key) != 8:
        raise ValueError("ключ DES має містити рівно 8 байтів")
    if not allow_weak:
        kind = weak_kind(key)
        if kind:
            raise ValueError(f"відхилено {kind} ключ DES: {key.hex().upper()}")

    cd = permute(int.from_bytes(key, "big"), PC1, 64)
    c, d = (cd >> 28) & 0x0FFFFFFF, cd & 0x0FFFFFFF
    keys = []
    for shift in SHIFTS:
        c, d = rotate28(c, shift), rotate28(d, shift)
        keys.append(permute((c << 28) | d, PC2, 56))
    return keys


# ядро DES

def feistel(right, subkey):
    """Функція Фейстеля f(R, K_i): розширення E, XOR з підключем, S-блоки, P."""
    x = permute(right, E, 32) ^ subkey
    out = 0
    for i in range(8):
        chunk = (x >> (42 - 6 * i)) & 0x3F      # 6 бітів для i-го S-блоку
        row = ((chunk >> 4) & 0x2) | (chunk & 0x1)  # крайні біти - номер рядка
        col = (chunk >> 1) & 0x0F                   # 4 середніх біти - стовпець
        out = (out << 4) | S_BOXES[i][row][col]
    return permute(out, P, 32)


def process_block(block, keys):
    """Один блок через IP, 16 раундів із заданим порядком підключів і FP."""
    if len(block) != 8:
        raise ValueError(f"блок має містити 8 байтів (отримано {len(block)})")
    x = permute(int.from_bytes(block, "big"), IP, 64)
    left, right = (x >> 32) & 0xFFFFFFFF, x & 0xFFFFFFFF
    for k in keys:
        left, right = right, left ^ feistel(right, k)
    # перед фінальною перестановкою половини міняються місцями: R16 || L16
    return permute((right << 32) | left, FP, 64).to_bytes(8, "big")


def encrypt_block(block, key, allow_weak=False):
    """Зашифрувати один 8-байтовий блок."""
    return process_block(block, subkeys(key, allow_weak))


def decrypt_block(block, key, allow_weak=False):
    """Розшифрувати один блок: ті самі раунди, підключі у зворотному порядку."""
    return process_block(block, subkeys(key, allow_weak)[::-1])


def trace_block(block, key, decrypt=False, allow_weak=False):
    """Повернути результат і список (раунд, K_i, L_i, R_i) для всіх 16 раундів."""
    keys = subkeys(key, allow_weak)
    if decrypt:
        keys = keys[::-1]
    x = permute(int.from_bytes(block, "big"), IP, 64)
    left, right = (x >> 32) & 0xFFFFFFFF, x & 0xFFFFFFFF
    rounds = []
    for i, k in enumerate(keys, 1):
        left, right = right, left ^ feistel(right, k)
        rounds.append((i, k, left, right))
    result = permute((right << 32) | left, FP, 64).to_bytes(8, "big")
    return result, rounds


# доповнення, CBC і CBC-MAC

def xor(a, b):
    """Побайтовий XOR двох однакових за довжиною послідовностей."""
    return bytes(x ^ y for x, y in zip(a, b))


def pad(data):
    """Доповнення PKCS#7: якщо довжина кратна 8, додається цілий блок 08...08."""
    n = BLOCK - len(data) % BLOCK
    return data + bytes([n]) * n


def unpad(data):
    """Перевірити й зняти доповнення PKCS#7."""
    if not data or len(data) % BLOCK:
        raise ValueError("некоректна довжина даних для зняття доповнення")
    n = data[-1]
    if not 1 <= n <= BLOCK:
        raise ValueError("некоректне значення байта доповнення")
    if not hmac.compare_digest(data[-n:], bytes([n]) * n):
        raise ValueError("некоректні байти доповнення PKCS#7")
    return data[:-n]


def cbc_encrypt_raw(data, key, iv):
    """Шифрування в режимі CBC із заданим IV, без додавання IV до результату."""
    if len(iv) != BLOCK:
        raise ValueError("IV має містити 8 байтів")
    keys = subkeys(key)
    data = pad(data)
    prev, out = iv, bytearray()
    for i in range(0, len(data), BLOCK):
        prev = process_block(xor(data[i:i + BLOCK], prev), keys)  # C_i = E(P_i ^ C_i-1)
        out += prev
    return bytes(out)


def cbc_decrypt_raw(data, key, iv):
    """Розшифрування CBC із заданим IV та зняттям доповнення."""
    if len(iv) != BLOCK:
        raise ValueError("IV має містити 8 байтів")
    if not data or len(data) % BLOCK:
        raise ValueError("довжина шифротексту має бути кратною 8 байтам")
    keys = subkeys(key)[::-1]
    prev, out = iv, bytearray()
    for i in range(0, len(data), BLOCK):
        block = data[i:i + BLOCK]
        out += xor(process_block(block, keys), prev)  # P_i = D(C_i) ^ C_i-1
        prev = block
    return unpad(bytes(out))


def cbc_encrypt(data, key, iv=None):
    """Зашифрувати файл: результат = IV (8 байтів) || шифротекст."""
    iv = os.urandom(BLOCK) if iv is None else iv
    return iv + cbc_encrypt_raw(data, key, iv)


def cbc_decrypt(data, key):
    """Прочитати IV з початку даних і розшифрувати решту."""
    if len(data) < 2 * BLOCK:
        raise ValueError("дані закороткі: потрібно 8 байтів IV + хоча б один блок")
    return cbc_decrypt_raw(data[BLOCK:], key, data[:BLOCK])


def cbc_mac(data, key):
    """CBC-MAC: режим CBC з нульовим IV, тегом є останній блок шифротексту."""
    return cbc_encrypt_raw(data, key, ZERO_IV)[-BLOCK:]


def verify_mac(data, key, tag_hex):
    """Перевірити тег MAC (порівняння за константний час)."""
    s = tag_hex.strip()
    if len(s) != 16:
        return False
    try:
        tag = bytes.fromhex(s)
    except ValueError:
        return False
    return hmac.compare_digest(cbc_mac(data, key), tag)


def encrypt_then_mac(data, key_enc, key_mac, iv=None):
    """Encrypt-then-MAC: спершу шифруємо, потім MAC від IV || шифротекст."""
    if key_enc == key_mac:
        raise ValueError("ключі шифрування та MAC мають бути різними")
    blob = cbc_encrypt(data, key_enc, iv)
    return blob, cbc_mac(blob, key_mac)


def verify_and_decrypt(blob, tag_hex, key_enc, key_mac):
    """Перевірити MAC і лише після успішної перевірки розшифрувати."""
    if key_enc == key_mac:
        raise ValueError("ключі шифрування та MAC мають бути різними")
    if not verify_mac(blob, key_mac, tag_hex):
        raise ValueError("MAC не збігається: розшифрування скасовано")
    return cbc_decrypt(blob, key_enc)


# CLI

USAGE = """Використання:
  sh run.sh enc    KEYHEX|- вхідний_файл вихідний_файл
  sh run.sh dec    KEYHEX|- вхідний_файл вихідний_файл
  sh run.sh mac    KEYHEX|- вхідний_файл            -> 16 hex-символів
  sh run.sh verify KEYHEX|- вхідний_файл TAGHEX     -> OK або FAIL
  sh run.sh trace  KEYHEX|- БЛОК_HEX [--decrypt]
  sh run.sh interactive

Замість KEYHEX можна передати '-', тоді ключ вводиться з клавіатури
без відображення на екрані (getpass)."""


def ask_key(arg):
    """Взяти ключ з аргументу або запитати приховано з клавіатури."""
    if arg == "-":
        return parse_key(getpass.getpass("Введіть 16-символьний hex-ключ DES: "))
    return parse_key(arg)


def show_trace(key, block_hex, decrypt=False):
    """Вивести таблицю підключів і значень L, R після кожного раунду."""
    if len(block_hex.strip()) != 16:
        raise ValueError("блок має містити 16 hex-символів")
    block = bytes.fromhex(block_hex.strip())
    result, rounds = trace_block(block, key, decrypt)
    print("Режим:", "розшифрування" if decrypt else "шифрування")
    print("Ключ:", key.hex().upper())
    print("Вхід:", block.hex().upper())
    print("-" * 44)
    print(f"{'Раунд':>5} | {'K_i':^12} | {'L_i':^8} | {'R_i':^8}")
    print("-" * 44)
    for i, k, left, right in rounds:
        print(f"{i:>5} | {k:012X} | {left:08X} | {right:08X}")
    print("-" * 44)
    print("Результат:", result.hex().upper())
    return 0


def interactive():
    """Інтерактивний режим: операція і ключ запитуються з клавіатури."""
    print("DES-CBC / CBC-MAC, інтерактивний режим")
    mode = input("Операція [enc/dec/mac/verify/trace]: ").strip().lower()
    if mode not in ("enc", "dec", "mac", "verify", "trace"):
        print("невідома операція:", mode, file=sys.stderr)
        return 2
    key = parse_key(getpass.getpass("Введіть 16-символьний hex-ключ DES: "))

    if mode in ("enc", "dec"):
        src = input("Файл на вході: ").strip()
        dst = input("Файл на виході: ").strip()
        data = open(src, "rb").read()
        out = cbc_encrypt(data, key) if mode == "enc" else cbc_decrypt(data, key)
        open(dst, "wb").write(out)
        print("Готово ->", dst)
        return 0
    if mode == "mac":
        print(cbc_mac(open(input("Файл: ").strip(), "rb").read(), key).hex().upper())
        return 0
    if mode == "verify":
        data = open(input("Файл: ").strip(), "rb").read()
        tag = input("Очікуваний тег (16 hex-символів): ")
        ok = verify_mac(data, key, tag)
        print("OK" if ok else "FAIL")
        return 0 if ok else 1
    block = input("Блок (16 hex-символів): ")
    return show_trace(key, block, input("Напрям [enc/dec]: ").strip().lower() == "dec")


def main(argv=None):
    args = sys.argv[1:] if argv is None else argv
    if not args or args[0] in ("-h", "--help"):
        print(USAGE)
        return 0 if args else 2
    cmd = args[0].lower()
    try:
        if cmd == "interactive" and len(args) == 1:
            return interactive()

        if cmd in ("enc", "dec") and len(args) == 4:
            key = ask_key(args[1])
            data = open(args[2], "rb").read()
            out = cbc_encrypt(data, key) if cmd == "enc" else cbc_decrypt(data, key)
            open(args[3], "wb").write(out)
            return 0

        if cmd == "mac" and len(args) == 3:
            key = ask_key(args[1])
            print(cbc_mac(open(args[2], "rb").read(), key).hex().upper())
            return 0

        if cmd == "verify" and len(args) == 4:
            key = ask_key(args[1])
            ok = verify_mac(open(args[2], "rb").read(), key, args[3])
            print("OK" if ok else "FAIL")
            return 0 if ok else 1

        if cmd == "trace" and len(args) in (3, 4):
            if len(args) == 4 and args[3] != "--decrypt":
                raise ValueError("останнім аргументом може бути лише --decrypt")
            key = ask_key(args[1])
            return show_trace(key, args[2], len(args) == 4)

        raise ValueError(f"невірна команда або кількість аргументів: {' '.join(args)}")
    except Exception as e:
        print("Помилка:", e, file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
