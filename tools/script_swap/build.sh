#!/bin/sh
# Builds ScriptSwap.asi (a ViceHook plugin) on Linux with clang-cl and the MSVC SDK cargo-xwin downloaded,
# after running the core test natively.
#   VICEHOOK_SDK  the SDK folder of a ViceHook release zip (inc/, lib/ViceHook.lib)
set -eu
cd "$(dirname "$0")"
XWIN=${XWIN:-$HOME/.cache/cargo-xwin/xwin}
SDK=${VICEHOOK_SDK:?set VICEHOOK_SDK to the SDK folder of a ViceHook release}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
g++ -std=c++17 -Wall -Wextra -o "$tmp/test_swap_core" test_swap_core.cpp swap_core.cpp
"$tmp/test_swap_core"
for src in ScriptSwap swap_core; do
  clang-cl --target=x86_64-pc-windows-msvc /nologo /O2 /W3 /EHsc /std:c++17 /MT \
    /imsvc "$XWIN/crt/include" /imsvc "$XWIN/sdk/include/ucrt" /imsvc "$XWIN/sdk/include/um" \
    /imsvc "$XWIN/sdk/include/shared" /I "$SDK/inc" /D_CRT_SECURE_NO_WARNINGS /c $src.cpp /Fo"$tmp/$src.obj"
done
lld-link /nologo /dll /machine:x64 /out:ScriptSwap.asi "$tmp/ScriptSwap.obj" "$tmp/swap_core.obj" \
  "$SDK/lib/ViceHook.lib" /libpath:"$XWIN/crt/lib/x86_64" /libpath:"$XWIN/sdk/lib/um/x86_64" \
  /libpath:"$XWIN/sdk/lib/ucrt/x86_64" user32.lib kernel32.lib
echo "ScriptSwap.asi: $(wc -c < ScriptSwap.asi) bytes"
