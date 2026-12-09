"""Checks rpf9_ptfx on the river kit particle asset (data: ent_kit_river) of Xbox 1.0.2.1.

Run: RPF9_CRYPT_CFG=... RPF9_KEYBANK=... python3 test_rpf9_ptfx.py
"""
import os
import sys

import rpf9_ptfx
from rpf9_fs import TOC_DIR

ASSET = 'ent_kit_river'
# Rule counts and the first particle rule's name, read by hand.
EFFECT_RULES, EMITTER_RULES, PARTICLE_RULES = 4, 8, 8
FIRST_PARTICLE_RULE = 'ent_amb_kit_river_converge_splash_foam'


def asset(browser):
    archive = browser.archive('data')
    for table in sorted(os.listdir(os.path.join(TOC_DIR, 'data'))):
        if not table.endswith('.toc.bin'):
            continue
        for entry in archive.table(int(table.split('.')[0], 16)):
            if entry.resource_version == 72 and browser.names.label(entry) == ASSET:
                return rpf9_ptfx.read_ptfx(archive.read(entry), entry.system_size)[0]
    raise LookupError(ASSET)


def check_rule_counts_and_names(browser):
    found = asset(browser)
    return ((len(found['effect_rules']), len(found['emitter_rules']), len(found['particle_rules'])) ==
            (EFFECT_RULES, EMITTER_RULES, PARTICLE_RULES) and found['particle_rules'][0]['name'] == FIRST_PARTICLE_RULE)


def check_every_property_names_its_own_class(browser):
    """Each keyframe property id resolves to '<class>:m_...KFP' of the rule or behaviour holding it."""
    names = rpf9_ptfx.load_property_names()
    found = asset(browser)
    pairs = [('ptxEffectRule', p) for r in found['effect_rules'] for p in r['properties']]
    pairs += [('ptxEmitterRule', p) for r in found['emitter_rules'] for p in r['properties']]
    pairs += [(b['type'], p) for r in found['particle_rules'] for b in r['behaviours'] for p in b['properties']]
    named = [(cls, names[p['id']]) for cls, p in pairs if p['id'] in names]
    return named and all(name.startswith(cls + ':') for cls, name in named)


BOOL_TYPE = 0   # parser member type of one-byte flags


def check_reflected_members_decode_every_behaviour(browser):
    """Every behaviour of the asset yields all its reflected members, and its one-byte flags hold 0 or 1."""
    schema = rpf9_ptfx.load_behaviour_members()
    found = asset(browser)
    behaviours = [b for r in found['particle_rules'] for b in r['behaviours']]
    for behaviour in behaviours:
        size, fields = schema[behaviour['type']]
        scalar_labels = {label for offset, kind, label in fields
                         if kind in rpf9_ptfx.MEMBER_FORMATS}
        if not scalar_labels <= set(behaviour['members']):
            return False
        flags = [behaviour['members'][label] for offset, kind, label in fields if kind == BOOL_TYPE]
        if any(flag not in (0, 1) for flag in flags):
            return False
    return bool(behaviours)


CHECKS = [check_rule_counts_and_names, check_every_property_names_its_own_class,
          check_reflected_members_decode_every_behaviour]


def main():
    from rpf9_fs import Browser
    browser = Browser()
    failed = 0
    for check in CHECKS:
        ok = bool(check(browser))
        failed += not ok
        print(f"{'PASS' if ok else 'FAIL'}  {check.__name__}")
    print(f'{len(CHECKS) - failed}/{len(CHECKS)} passed')
    sys.exit(1 if failed else 0)


if __name__ == '__main__':
    main()
