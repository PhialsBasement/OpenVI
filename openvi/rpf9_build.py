"""Build-specific crypto inputs, all found by pattern or by decrypting real data, never hardcoded.

- cryptfind (C, tools/cryptfind.c) writes CRYPT_CFG: block_function candidates, murmur_folded,
  murmur_raw, strlen.
- rpf9_roles.py adds toc_block, header_key and file_block after decrypting real archive data.
- find_keybank (C) writes KEYBANK/pkg_NN.bin and KEYBANK/manifest.tsv. Packages are identified by
  their metadata (key_id << 32 | flags); the NN index is only the order they were found in.
Paths come from RPF9_EXE, RPF9_CRYPT_CFG and RPF9_KEYBANK (see README).
"""
import os
from pathlib import Path

class MissingSetting(RuntimeError):
    pass


class Setting:
    """A path from an environment variable, checked when first used."""

    def __init__(self, variable, what):
        self.variable, self.what = variable, what

    def __fspath__(self):
        return str(self.path)

    @property
    def path(self):
        value = os.environ.get(self.variable)
        if not value:
            raise MissingSetting(f'set {self.variable} to {self.what} (see README)')
        return Path(value)

    def __truediv__(self, other):
        return self.path / other

    def __str__(self):
        return os.environ.get(self.variable, f'<{self.variable} unset>')

    def read_text(self):
        return self.path.read_text()

    def write_text(self, text):
        return self.path.write_text(text)


EXE = Setting('RPF9_EXE', 'the game executable (game_scarlett_master.exe)')
CRYPT_CFG = Setting('RPF9_CRYPT_CFG', 'the crypt config written by cryptfind and rpf9_roles.py')
KEYBANK = Setting('RPF9_KEYBANK', 'the key package folder written by find_keybank')
PACKAGE_SIZE = 0x10F4
FILE_KEY_FLAGS = 0x02000000  # low 32 bits of a per-file key package's metadata


def read_config():
    """key -> list of integer values."""
    values = {}
    for line in CRYPT_CFG.read_text().splitlines():
        parts = line.split()
        if line.startswith('#') or len(parts) != 2:
            continue
        values.setdefault(parts[0], []).append(int(parts[1], 0))
    return values


def config_value(key):
    values = read_config().get(key, [])
    if len(values) != 1:
        raise KeyError(f'{CRYPT_CFG}: expected exactly one "{key}" (run cryptfind, then rpf9_roles.py)')
    return values[0]


def block_functions():
    return read_config().get('block_function', [])


def update_config(updates):
    """Replace or add single-valued keys, keeping every other line."""
    lines = []
    for line in CRYPT_CFG.read_text().splitlines():
        key = line.split()[0] if line.split() else ''
        if key not in updates:
            lines.append(line)
    lines += [f'{key} {value:#x}' for key, value in updates.items()]
    CRYPT_CFG.write_text('\n'.join(lines) + '\n')


def package_metadata():
    """metadata for each package index, from the find_keybank manifest."""
    rows = (KEYBANK / 'manifest.tsv').read_text().splitlines()[1:]
    return [int(row.split('\t')[4], 16) for row in rows]


def package_count():
    return len(package_metadata())


def package_bytes(index):
    data = (KEYBANK / f'pkg_{index:02d}.bin').read_bytes()
    if len(data) != PACKAGE_SIZE:
        raise ValueError(f'package {index} has size {len(data):#x}, expected {PACKAGE_SIZE:#x}')
    return data


def package_with_metadata(metadata):
    matches = [i for i, m in enumerate(package_metadata()) if m == metadata]
    if len(matches) != 1:
        raise KeyError(f'{len(matches)} key packages with metadata {metadata:#018x} in {KEYBANK}')
    return matches[0]


def header_package():
    return package_with_metadata(config_value('header_key'))


def file_key_package(key_id):
    return package_with_metadata(key_id << 32 | FILE_KEY_FLAGS)
