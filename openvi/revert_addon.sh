#!/bin/sh
# Undo an add-on pack on an install: unlist it from common.rpf's dlclist and delete its folder.
# With --all, also put back every converted archive table (*.rpf.tocbak journals), an exe patched
# on disk (game_scarlett_master.exe.orig) and remove the larp marker file, returning the install to stock.
# usage: sh revert_addon.sh GAME_DIR NEW [--all]      (run from openvi/, with the RPF9_* settings set)
set -e
L="${1:?usage: revert_addon.sh GAME_DIR NEW [--all]}"
NEW="${2:?usage: revert_addon.sh GAME_DIR NEW [--all]}"
: "${RPF9_CRYPT_CFG:?set RPF9_CRYPT_CFG (see README)}" "${RPF9_KEYBANK:?set RPF9_KEYBANK (see README)}"

if [ -f "$L/common.rpf.addonbak" ]; then
  echo "restoring common.rpf's dlclist member..."
  python3 patch_stock_member.py restore "$L/common.rpf"
fi

echo "removing pack/$NEW..."
rm -rf "${L:?}/pack/$NEW"

if [ "$3" = "--all" ]; then
  echo "restoring converted archive tables from their journals..."
  find "$L" -name '*.rpf.tocbak' | while read -r journal; do
    python3 rpf9_patch.py restore "${journal%.tocbak}" && rm -f "$journal"
  done
  if [ -f "$L/game_scarlett_master.exe.orig" ]; then
    mv -f "$L/game_scarlett_master.exe.orig" "$L/game_scarlett_master.exe"
    echo "exe restored"
  fi
  rm -f "$L/rpf9-identity"
fi
echo done
