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

# AURORA_HOST(예: example.com) 를 주면 GitHub 에서 업데이트를 받지 못할 때 그 Aurora 앱 보관함에서 받아요
defs=()
if [[ -n "${AURORA_HOST:-}" ]]; then
  if [[ ! "$AURORA_HOST" =~ ^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$ ]]; then
    echo "AURORA_HOST 모양이 이상해요 (호스트 이름만, 예: example.com)" >&2
    exit 1
  fi
  defs+=("-DSBG_AURORA_HOST=L\"$AURORA_HOST\"")
fi

CC=${CC:-x86_64-w64-mingw32-gcc}
WINDRES=${WINDRES:-x86_64-w64-mingw32-windres}
$WINDRES -I src -i src/app.rc -o build/app.res.o
$CC -std=c11 -Os -s -Wall -Wextra -Werror -Wno-missing-field-initializers -municode -mwindows -fno-ident "${defs[@]}" \
  -o build/Side-Button-Guard.exe src/main.c build/app.res.o \
  -lcomctl32 -lversion -lbcrypt -lwinhttp -ladvapi32 -lshell32 -lole32 -luuid -static-libgcc
ls -l build/Side-Button-Guard.exe
