"""Decide which exe block functions are the TOC and the file ciphers by decrypting real data.

cryptfind lists every function with the cipher's code shape, and several variants exist, so roles
are settled functionally and written to the crypt config (rpf9_build.CRYPT_CFG):
  toc  ARCHIVE            -> toc_block, header_key: the one (function, package) whose CBC decryption
                             of the 0x100-byte archive header is structured.
  file ARCHIVE INDEX_TSV  -> file_block: the one remaining candidate that decrypts encrypted members
                             to their exact decoded size with structured content.
Run `toc` first (decrypting tables needs it), then build an index with rpf9_nested.py, then `file`.
usage: rpf9_roles.py toc ARCHIVE | rpf9_roles.py file ARCHIVE INDEX_TSV
"""
import argparse
import os
import zlib

from unicorn import UcError

import rpf9_build
from rpf9_decrypt import HEADER_OFFSET, HEADER_SIZE, Rpf9Cipher
from rpf9_extract import MemberReader, load_records, read_rows
from rpf9_filecrypt import CounterCipher

PROBE_BYTES = 256
STRUCTURED_MIN_ZEROS = 10  # zero bytes in the first 256; random output averages 1, a real header has ~22
FILE_SAMPLES = 16          # encrypted members decrypted per candidate


def structured(data):
    return data[:PROBE_BYTES].count(0) >= STRUCTURED_MIN_ZEROS


def find_toc_role(archive):
    with open(archive, 'rb') as stream:
        stream.seek(HEADER_OFFSET - 16)
        iv, encrypted = stream.read(16), stream.read(HEADER_SIZE)
    metadata = rpf9_build.package_metadata()
    hits = []
    for function in rpf9_build.block_functions():
        cipher = Rpf9Cipher(function)
        for package in range(len(metadata)):
            cipher.load_package(package)
            try:
                plain = cipher.decrypt_cbc(encrypted, iv)
            except UcError:
                continue
            if structured(plain):
                hits.append((function, package, plain[:PROBE_BYTES].count(0)))
    for function, package, zeros in hits:
        print(f'structured header: function {function:#x} package {package} '
              f'(metadata {metadata[package]:#018x}), {zeros} zero bytes of {PROBE_BYTES}')
    if len(hits) != 1:
        raise SystemExit(f'expected exactly one structured (function, package), found {len(hits)}')
    function, package, _ = hits[0]
    rpf9_build.update_config({'toc_block': function, 'header_key': metadata[package]})
    print(f'wrote toc_block {function:#x} and header_key {metadata[package]:#018x} to {rpf9_build.CRYPT_CFG}')


def score_file_candidate(function, archive, rows, records):
    reader = MemberReader(archive, records)
    reader.cipher = CounterCipher(function)
    good = 0
    for row in rows:
        try:
            data, _ = reader.read(row)
        except (ValueError, UcError, zlib.error):
            continue
        good += structured(data)
    return good


def find_file_role(archive_path, index_tsv):
    records = load_records(os.path.dirname(os.path.abspath(index_tsv)))
    rows = [row for row in read_rows(index_tsv) if int(row['abs_offset'], 16) in records][:FILE_SAMPLES]
    if not rows:
        raise SystemExit('index has no encrypted members')
    toc_block = rpf9_build.config_value('toc_block')
    scores = {}
    with open(archive_path, 'rb') as archive:
        for function in rpf9_build.block_functions():
            if function != toc_block:
                scores[function] = score_file_candidate(function, archive, rows, records)
                print(f'file candidate {function:#x}: {scores[function]}/{len(rows)} members decrypt to structured data')
    winners = [function for function, score in scores.items() if score > 0]
    if len(winners) != 1:
        raise SystemExit(f'expected exactly one file cipher candidate to decrypt members, found {len(winners)}')
    rpf9_build.update_config({'file_block': winners[0]})
    print(f'wrote file_block {winners[0]:#x} to {rpf9_build.CRYPT_CFG}')


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('role', choices=('toc', 'file'))
    parser.add_argument('archive')
    parser.add_argument('index_tsv', nargs='?')
    args = parser.parse_args()
    if args.role == 'toc':
        find_toc_role(args.archive)
        return
    if not args.index_tsv:
        parser.error('file needs INDEX_TSV')
    find_file_role(args.archive, args.index_tsv)


if __name__ == '__main__':
    main()
