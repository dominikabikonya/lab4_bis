#!/usr/bin/env sh
# Демонстрація обов'язкових тестів і сценарію Encrypt-then-MAC через CLI.
set -u
cd "$(dirname "$0")"
D=demo_files; rm -rf "$D"; mkdir -p "$D"
KEY=133457799BBCDFF1      # ключ шифрування
KMAC=0123456789ABCDEF     # ключ MAC

# той самий пошук інтерпретатора, що й у run.sh (на Windows python3 — заглушка)
PY=""
for cand in python3 python py; do
    if "$cand" -c "import sys; raise SystemExit(0 if sys.version_info[0] == 3 else 1)" >/dev/null 2>&1; then
        PY="$cand"; break
    fi
done
[ -z "$PY" ] && { echo "Не знайдено Python 3" >&2; exit 2; }

printf '' > "$D/empty.bin"
printf 'A' > "$D/one_byte.bin"
printf '12345678' > "$D/exact_block.bin"
"$PY" -c "open('$D/block_plus_one.bin','wb').write(b'B'*25)"
"$PY" -c "open('$D/cyrillic.txt','w',encoding='utf-8').write('Привіт! Текст кирилицею для DES-CBC.')"
"$PY" -c "
import analysis; open('$D/image.bmp','wb').write(analysis.make_bmp(32,32))"

echo '--- цикл enc -> dec, порівняння через SHA-256 ---'
for f in empty.bin one_byte.bin exact_block.bin block_plus_one.bin cyrillic.txt image.bmp; do
  sh run.sh enc  $KEY "$D/$f" "$D/$f.enc"
  sh run.sh dec  $KEY "$D/$f.enc" "$D/$f.dec"
  a=$(sha256sum "$D/$f"     | cut -c1-16)
  b=$(sha256sum "$D/$f.dec" | cut -c1-16)
  if [ "$a" = "$b" ]; then r='збігається'; else r='РОЗБІЖНІСТЬ'; fi
  printf '%-20s %6s байт  sha256 %s / %s  %s\n' "$f" "$(wc -c < "$D/$f")" "$a" "$b" "$r"
done

echo
echo '--- MAC: правильний ключ, чужий ключ, змінений байт ---'
printf 'Now is the time for all ' > "$D/msg.txt"
TAG=$(sh run.sh mac $KMAC "$D/msg.txt")
echo "тег MAC = $TAG"
printf 'правильний ключ: '; sh run.sh verify $KMAC "$D/msg.txt" "$TAG"; echo "  код виходу $?"
printf 'чужий ключ:      '; sh run.sh verify $KEY  "$D/msg.txt" "$TAG"; echo "  код виходу $?"
cp "$D/msg.txt" "$D/msg_bad.txt"
"$PY" -c "
p='$D/msg_bad.txt'; d=bytearray(open(p,'rb').read()); d[5]^=1; open(p,'wb').write(bytes(d))"
printf 'змінено 1 байт:  '; sh run.sh verify $KMAC "$D/msg_bad.txt" "$TAG"; echo "  код виходу $?"

echo
echo '--- Encrypt-then-MAC з різними ключами ---'
sh run.sh enc $KEY "$D/cyrillic.txt" "$D/protected.enc"   # 1. шифруємо
T=$(sh run.sh mac $KMAC "$D/protected.enc")               # 2. MAC від IV||шифротексту
echo "ключ шифрування $KEY, ключ MAC $KMAC, тег $T"
printf 'одержувач перевіряє MAC: '; sh run.sh verify $KMAC "$D/protected.enc" "$T"
sh run.sh dec $KEY "$D/protected.enc" "$D/protected.dec"  # 3. лише тоді розшифровує
echo "розшифровано: $(cat "$D/protected.dec")"
"$PY" -c "
d=bytearray(open('$D/protected.enc','rb').read()); d[-1]^=0x80
open('$D/protected_bad.enc','wb').write(bytes(d))"
printf 'підмінений шифротекст:   '; sh run.sh verify $KMAC "$D/protected_bad.enc" "$T"
echo '(MAC не збігається -> розшифрування навіть не починається)'