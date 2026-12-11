"""Build an add-on vehicle as a copy of a stock one under a new name, changing only its identity.

A vehicle's identity is its model name and the 64-bit murmur of it (the vehicleinfo's model string, the
records keyed by murmur(model) and the model's fragment
member). Its 32-bit joaat values (handling, layout, owner keys), texture dictionary and every other
member stay the donor's, so the new vehicle uses the donor's data and the donor is untouched.

Writes, under OUT:
  data/vehicles/NEW_metadata.rpf             NEW/vehicleinfo and the vehicle index
  levels/americas/vehicles/vehicles_NEW.rpf  NEW's model fragments, the donor's renamed: NEW, NEW_mid, NEW_hi
The game finds the _mid and _hi detail levels by the model's name (nothing refers to them; without them
the vehicle shows only its lowest detail); the damage parts are referenced from vehicleinfo by their own
names, so the donor's are used.
The Vehicles store (sub_145814A20) reads one index, by its stock name, and requests only its bundle
list (member 0xbda5f9f5); its vehicleinfo records then create the model infos (sub_1432E4A80). Our index
is the stock one with NEW/vehicleinfo added to that list. NEW/vehicleinfo keeps all the donor's records:
when the model streams in, the game processes the vehicle's own member again (sub_140E49260) and the
spawn looks up its per-model records (type 0xfc1c7000, registry qword_14A922F28) from it. A pack mounted before the core
pack's vehicle archives registers it first, and the first registration of a name wins (sub_14258E220),
so the game reads ours.
Members go into one global store by name (sub_14258E220), and registering a name that is already
loaded is fatal, so the archives hold only what is new; everything they refer to (the donor's other
model parts, textures, handling) is found in the stock archives. Both are clones of the stock
archives (rpf9_clone) holding only these rows.

usage: build_vehicle_clone.py DONOR NEW OUT     (e.g. ambulance myvan out)
"""
import os
import sys

import rpf9_fs
from rpf9_clone import clone_archive
from rpf9_namehash import name_hash

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), 'psolib'))
from pres_decode import ParsedResource  # noqa: E402
from pso_write import append_strings_to_array  # noqa: E402
from pso_decode import Pso  # noqa: E402

VEHICLE_METADATA = 'packs/packs/base/data/vehicles/vehicle_metadata'
MODEL_ARCHIVE = 'levels/levels/americas/vehicles/vehicles_%s'
MAIN_RECORD = '0xe59aa857'
RECORD_LIST = 0xB411FA7E                      # root list of a vehicle_metadata member's records
MODEL_LEVELS = ('', '_mid', '_hi')            # a model's fragments: base and its detail levels
INDEX_NAME = bytes.fromhex('7f481e2c41cfdbfb')   # the vehicle index member; its joaat 0x86623016 is the store's index key
BUNDLE_LIST = 0xBDA5F9F5                      # index member the store requests at init
MODEL_FIELD, TXD_FIELD = '0xb939623', '0xc07308ca'


def stock_archive(browser, path):
    """(pristine file, base offset, node) of a stock archive."""
    node = browser.resolve(path)
    pristine = open(node.archive.stream.name, 'rb')
    pristine.seek(node.entry.offset)
    if pristine.read(4) != b'9FPR':
        raise ValueError('%s: no archive at %#x' % (path, node.entry.offset))
    return pristine, node.entry.offset, node


def member(browser, path, name):
    """A member's decoded bytes and system size; name is its label (str) or its 64-bit name (bytes)."""
    node = browser.resolve('%s/%s' % (path, name if isinstance(name, str) else '#' + name.hex()))
    return node.archive.read(node.entry), node.entry.system_size


def swap_murmur(data, old, new):
    old_hash, new_hash = name_hash(old), name_hash(new)
    return data.replace(old_hash, new_hash), data.count(old_hash)


def new_vehicleinfo(data, system_size, donor, new):
    """The donor's vehicleinfo with only the model string and murmur(model) changed; checked by decoding."""
    model = donor.encode() + b'\0'
    at = data.find(model)
    if at < 0 or len(new) > len(donor):
        raise ValueError('model string not found, or new name longer than the donor')
    data = data[:at] + new.encode() + b'\0' * (len(model) - len(new)) + data[at + len(model):]
    data, swapped = swap_murmur(data, donor, new)
    records = ParsedResource(data, {}, system_size).root()[hex(RECORD_LIST)]
    mains = [r for r in records if r.get('_type') == MAIN_RECORD]
    if len(mains) != 1:
        raise ValueError('expected one main record, found %d' % len(mains))
    main = mains[0]
    if main.get(MODEL_FIELD) != new or main.get(TXD_FIELD) not in (donor, ''):
        raise ValueError('vehicleinfo edit went wrong: model %r txd %r' % (main.get(MODEL_FIELD), main.get(TXD_FIELD)))
    print('  vehicleinfo: model %r, txd %r kept, %d murmur(%s) swapped, %d records'
          % (new, main.get(TXD_FIELD), swapped, donor, len(records)))
    return data


def new_index(browser, new):
    """The stock vehicle index with NEW's members added to the bundle list; checked by decoding."""
    index, _ = member(browser, VEHICLE_METADATA, INDEX_NAME)
    added = [new + '/vehicleinfo']
    data = append_strings_to_array(index, BUNDLE_LIST, added)
    bundles = Pso(data).root()[hex(BUNDLE_LIST)]
    if bundles[-len(added):] != added:
        raise ValueError('index edit went wrong: %r' % bundles)
    print('  index: bundle list %r' % bundles)
    return data


def build_metadata(browser, donor, new):
    pristine, base, _ = stock_archive(browser, VEHICLE_METADATA)
    info, info_system = member(browser, VEHICLE_METADATA, name_hash(donor + '/vehicleinfo'))
    edits = {
        name_hash(donor + '/vehicleinfo'): {'rename': new + '/vehicleinfo',
                                            'content': new_vehicleinfo(info, info_system, donor, new)},
        INDEX_NAME: {'content': new_index(browser, new)},
    }
    return clone_archive(pristine, base, edits, keep=set(edits))


def build_model_archive(browser, donor, new):
    path = MODEL_ARCHIVE % donor
    pristine, base, _ = stock_archive(browser, path)
    edits = {name_hash(donor + suffix): {'rename': new + suffix} for suffix in MODEL_LEVELS}
    return clone_archive(pristine, base, edits, keep=set(edits))


def main(donor, new, out):
    browser = rpf9_fs.Browser()
    targets = {
        'data/vehicles/%s_metadata.rpf' % new: build_metadata,
        'levels/americas/vehicles/vehicles_%s.rpf' % new: build_model_archive,
    }
    for rel, build in targets.items():
        print('building', rel)
        data = build(browser, donor, new)
        path = os.path.join(out, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        open(path, 'wb').write(data)
        print('  %d bytes' % len(data))


if __name__ == '__main__':
    if len(sys.argv) != 4:
        raise SystemExit(__doc__)
    main(*sys.argv[1:4])
