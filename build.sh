#!/usr/bin/env bash
# 빌드: ./build.sh        → build/Side-Button-Guard.exe (윈도우 64비트, mingw-w64 로 리눅스에서도 만들어요)
# 시험: ./build.sh test   → 떨림 막기 규칙·update.txt 읽기 시험 (그 컴퓨터의 gcc 로)
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p build

if [[ "${1:-}" == test ]]; then
  ${HOSTCC:-gcc} -std=c11 -Wall -Wextra -Werror -o build/test tests/test_debounce.c
  ./build/test
  ${HOSTCC:-gcc} -std=c11 -Wall -Wextra -Werror -o build/test_manifest tests/test_manifest.c
  ./build/test_manifest
  exit 0
fi

CC=${CC:-x86_64-w64-mingw32-gcc}
WINDRES=${WINDRES:-x86_64-w64-mingw32-windres}
$WINDRES -I src -i src/app.rc -o build/app.res.o
$CC -std=c11 -Os -s -Wall -Wextra -Werror -Wno-missing-field-initializers -municode -mwindows -fno-ident \
  -o build/Side-Button-Guard.exe src/main.c build/app.res.o \
  -lcomctl32 -lversion -lbcrypt -lwinhttp -ladvapi32 -lshell32 -lole32 -luuid -static-libgcc
ls -l build/Side-Button-Guard.exe
