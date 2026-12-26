"""Checks rpf9_animscene.py on stock files.

Run: python3 test_rpf9_animscene.py FOLDER_OR_FILE...      (.zas and .zascd, from `vicerpf extract -r -p '*.zas'`)
"""
import multiprocessing
import os
import sys

import rpf9_animscene as animscene

CUTSCENE_EVENT = 'fwAnimSceneCameraCutEventData'
TIME_ROUNDING = 0.0002                 # seconds: psolib rounds to 4 decimals


def files_in(arguments):
    for argument in arguments:
        if os.path.isfile(argument):
            yield argument
        for folder, _, names in os.walk(argument):
            yield from (os.path.join(folder, n) for n in names if n.endswith(('.zas', '.zascd')))


def problems_of(path):
    """(scenes read, cutscenes among them, what is wrong with the file)"""
    try:
        with open(path, 'rb') as source:
            scenes = animscene.read(source.read(), NAMES)
    except (ValueError, KeyError, IndexError) as error:
        return 0, 0, '%s: %r' % (path, error)
    cutscenes = 0
    for scene in scenes.values():
        if len(scene.origin) != 16 or not isinstance(scene.entities, dict):
            return len(scenes), 0, path + ': no origin or roles'
        if any(section['_type'] == 'fwAnimSceneSectionData' and 'events' not in section for section in scene.sections.values()):
            return len(scenes), 0, path + ': a section without events'
        cuts = [e for e in scene.events() if e.kind == CUTSCENE_EVENT]
        cutscenes += bool(cuts)
        unknown = [e.entity for e in cuts if e.entity not in scene.entities]
        if unknown:
            return len(scenes), 0, '%s: a cut to %s, which is no role' % (path, unknown[0])
    return len(scenes), cutscenes, None


def check_every_file_reads(paths):
    """Every scene has an origin, roles and sections, and every camera cut is to a role of the scene"""
    with multiprocessing.Pool() as pool:
        results = pool.map(problems_of, paths, 16)
    bad = [problem for _, _, problem in results if problem]
    print('      %d files, %d scenes, %d of them with camera cuts; %d problems %s' % (len(paths), sum(r[0] for r in results), sum(r[1] for r in results), len(bad), bad[:3]))
    return paths and not bad


NAMES = animscene.load_names()

if __name__ == '__main__':
    passed = bool(check_every_file_reads(sorted(files_in(sys.argv[1:]))))
    print('PASS' if passed else 'FAIL', check_every_file_reads.__name__)
    sys.exit(not passed)
