#!/bin/sh
# ./build.sh : host stub tests (+ pattern checks against work/gz.exe), then the mingw DLL.
set -e
cd "$(dirname "$0")"
mkdir -p out
gcc -O2 -Wall -Wextra -pthread -o out/harness test/harness.c
./out/harness "${GZ_EXE:?set GZ_EXE to your GenerationZero_F.exe}"
if command -v x86_64-w64-mingw32-gcc >/dev/null; then
  x86_64-w64-mingw32-gcc -O2 -Wall -shared -static-libgcc -o out/xinput9_1_0.dll src/xinput_proxy.c xinput9_1_0.def -Wl,--kill-at
  sha256sum out/xinput9_1_0.dll
else echo "mingw gcc NOT FOUND: DLL not built"; exit 3; fi
