"""Patch a GTA VI install so modified or newly built RPF9 archives load, with no emulator.

Two exe patches, both sites found from the exe itself (no build-specific offsets):
  - verify bypass: the TOC integrity wrapper (found by its byte signature, VERIFY_SIGNATURE)
    becomes `mov eax,1; ret`;
  - TOC cipher -> identity: the table block cipher (`toc_block` in RPF9_CRYPT_CFG, written by
    rpf9_roles.py) becomes `movups xmm0,[rcx]; movups [rdx],xmm0; ret`.
With the cipher patched, every archive table must be re-encoded for it (rpf9_fixchains: the game decrypts
a table as three CBC chains); `toc-all` does that in place, keeping member data untouched, and journals
the original table bytes so `restore` can put them back. Under larp, do not use `exe`: an exe changed on
disk has a different hash and larp then places none of its hooks; larp applies the same two patches in
memory instead (patches/larp/0001-rpf9-identity.patch, enabled by an `rpf9-identity` file in the game
folder).

usage:
  rpf9_patch.py exe     GAME/game_scarlett_master.exe     # patch the exe (writes .orig backup)
  rpf9_patch.py check   GAME/game_scarlett_master.exe     # report patch state
  rpf9_patch.py toc-all ARCHIVE.rpf                       # convert every table, nested too (.tocbak journal)
  rpf9_patch.py restore ARCHIVE.rpf                       # put the journaled original tables back
"""
import os
import re
import shutil
import sys

import pefile

import rpf9_build
from rpf9_fixchains import convert_file

# The verify wrapper's whole body; '??' are call displacements. One match in Xbox 1.0.2.1.
VERIFY_SIGNATURE = ('56 48 83 EC 20 83 39 02 48 89 CE 72 01 CC 48 89 F1 E8 ?? ?? ?? ?? 48 85 C0 74 0D 48 89 F1 '
                    '48 89 C2 E8 ?? ?? ?? ?? EB 18 48 89 F1 E8 ?? ?? ?? ?? 48 85 C0 74 13 48 89 F1 48 89 C2 E8 '
                    '?? ?? ?? ?? 84 C0 74 04 B0 01 EB 02 31 C0 48 83 C4 20 5E C3')
VERIFY_PATCH = bytes.fromhex('b801000000c3')        # mov eax, 1; ret
CIPHER_PATCH = bytes.fromhex('0f10010f1102c3')      # movups xmm0, [rcx]; movups [rdx], xmm0; ret


def signature_regex(signature):
    return re.compile(b''.join(b'.' if t == '??' else re.escape(bytes([int(t, 16)])) for t in signature.split()),
                      re.DOTALL)


def find_verify(data):
    """File offset of the verify wrapper; its original bytes are the signature, or the patch if applied."""
    hits = [m.start() for m in signature_regex(VERIFY_SIGNATURE).finditer(data)]
    if len(hits) == 1:
        return hits[0]
    if not hits:
        raise SystemExit('verify wrapper signature not found (already patched, or another build); '
                         'restore the .orig exe or check the signature')
    raise SystemExit('verify wrapper signature matches %d places' % len(hits))


def find_cipher(path):
    """File offset of toc_block (a virtual address in RPF9_CRYPT_CFG)."""
    pe = pefile.PE(path, fast_load=True)
    rva = rpf9_build.config_value('toc_block') - pe.OPTIONAL_HEADER.ImageBase
    return pe.get_offset_from_rva(rva)


def patch_sites(path, data):
    """[(name, file offset, patch bytes)]; the verify site is found in the original (unpatched) exe."""
    original = open(path + '.orig', 'rb').read() if os.path.exists(path + '.orig') else data
    return [('verify', find_verify(original), VERIFY_PATCH), ('cipher', find_cipher(path), CIPHER_PATCH)]


def patch_exe(path):
    data = bytearray(open(path, 'rb').read())
    sites = patch_sites(path, data)
    if not os.path.exists(path + '.orig'):
        shutil.copy2(path, path + '.orig')
    for name, offset, patch in sites:
        state = 'already' if data[offset:offset + len(patch)] == patch else 'patched'
        data[offset:offset + len(patch)] = patch
        print('%s at file offset %#x: %s' % (name, offset, state))
    open(path, 'wb').write(data)


def check_exe(path):
    data = open(path, 'rb').read()
    for name, offset, patch in patch_sites(path, data):
        state = 'PATCHED' if data[offset:offset + len(patch)] == patch else 'original'
        print('%s at file offset %#x: %s' % (name, offset, state))


def restore_toc(path):
    """Write the journaled original table bytes back in place (no full read: works on levels.rpf)."""
    import struct
    journal = path + '.tocbak'
    if not os.path.exists(journal):
        raise SystemExit('no journal %s' % journal)
    with open(journal, 'rb') as j, open(path, 'r+b') as f:
        (count,) = struct.unpack('<Q', j.read(8))
        for _ in range(count):
            offset, length = struct.unpack('<QI', j.read(12))
            f.seek(offset)
            f.write(j.read(length))
    print('%s: restored from journal (%d runs)' % (path, count))


def convert_toc(path):
    with open(path, 'rb') as f:
        if f.read(4) != b'9FPR':
            raise SystemExit('%s is not an RPF9 archive' % path)
    journal = path + '.tocbak'
    if os.path.exists(journal):
        raise SystemExit('%s already exists (archive already converted?); restore first to reconvert' % journal)
    n = convert_file(path, journal)
    print('%s: converted %d tables (incl. nested) to the three-chain identity form; originals in .tocbak'
          % (path, n))


def main(argv):
    if len(argv) != 3:
        raise SystemExit(__doc__)
    command, path = argv[1], argv[2]
    if command == 'exe':
        patch_exe(path)
    elif command == 'check':
        check_exe(path)
    elif command == 'toc-all':
        convert_toc(path)
    elif command == 'restore':
        restore_toc(path)
    else:
        raise SystemExit(__doc__)


if __name__ == '__main__':
    main(sys.argv)
