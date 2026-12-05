#!/usr/bin/env sh
# Запуск програми: sh run.sh enc|dec|mac|verify|trace|interactive ...
DIR="$(cd -- "$(dirname -- "$0")" && pwd)"

# Шукаємо робочий інтерпретатор Python 3. Перевіряємо не лише наявність
# команди, а й те, що вона справді запускається: у Git Bash на Windows
# команда python3 часто є заглушкою Microsoft Store.
PY=""
for cand in python3 python py; do
    if "$cand" -c "import sys; raise SystemExit(0 if sys.version_info[0] == 3 else 1)" >/dev/null 2>&1; then
        PY="$cand"
        break
    fi
done

if [ -z "$PY" ]; then
    echo "Не знайдено Python 3. Встановіть його або запустіть: python des.py ..." >&2
    exit 2
fi

exec "$PY" "$DIR/des.py" "$@"