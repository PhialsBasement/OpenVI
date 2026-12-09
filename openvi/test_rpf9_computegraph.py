"""Checks rpf9_computegraph on two compute graphs of Xbox 1.0.2.1 (`packs`) and their paired constants.

Run: RPF9_CRYPT_CFG=... RPF9_KEYBANK=... python3 test_rpf9_computegraph.py
"""
import collections
import os
import struct
import sys

import rpf9_computegraph
from rpf9_fs import TOC_DIR

GRAPH_VERSION, CONSTANTS_VERSION = 95, 114
# A 110-instruction network graph and a 3-instruction graph holding an expression program; the counts
# were read off the full census of all 518 graphs.
NETWORK, NETWORK_INSTRUCTIONS, NETWORK_MATMULS = '#823f6f2f8ce14f4f', 110, 40
EXPRESSION_GRAPH = '#21c599f56490efc3'
EXPRESSION_GRAPH_OPS = ['expression', 'quantize_u8', 'top_k_u8']


def member(browser, label, version):
    archive = browser.archive('packs')
    for table in sorted(os.listdir(os.path.join(TOC_DIR, 'packs'))):
        if not table.endswith('.toc.bin'):
            continue
        for entry in archive.table(int(table.split('.')[0], 16)):
            if entry.resource_version == version and browser.names.label(entry) == label:
                return archive.read(entry), entry.system_size
    raise LookupError(label)


def check_network_program_ends_exactly(browser):
    graph = rpf9_computegraph.read_graph(*member(browser, NETWORK, GRAPH_VERSION))
    names = collections.Counter(i['name'] for i in graph['instructions'])
    return len(graph['instructions']) == NETWORK_INSTRUCTIONS and names['matmul'] == NETWORK_MATMULS


def check_weights_come_from_the_paired_constants(browser):
    """Graph and constants share the 64-bit id, and every constants operand lies inside the constants."""
    graph = rpf9_computegraph.read_graph(*member(browser, NETWORK, GRAPH_VERSION))
    constants_id, constants = rpf9_computegraph.read_constants(*member(browser, NETWORK, CONSTANTS_VERSION))
    offsets = [i['in1']['offset'] for i in graph['instructions'] if i['name'] == 'matmul']
    weights_are_constants = all(i['in1']['base'] == 'constants' for i in graph['instructions'] if i['name'] == 'matmul')
    return constants_id == graph['root']['id'] and weights_are_constants and max(offsets) < len(constants)


def check_expression_arguments_resolve(browser):
    """Every expression argument is an input slot or a result the program itself writes."""
    graph = rpf9_computegraph.read_graph(*member(browser, EXPRESSION_GRAPH, GRAPH_VERSION))
    _, constants = rpf9_computegraph.read_constants(*member(browser, EXPRESSION_GRAPH, CONSTANTS_VERSION))
    if [i['name'] for i in graph['instructions']] != EXPRESSION_GRAPH_OPS:
        return False
    start = graph['instructions'][0]['program']['offset']
    words = list(struct.unpack_from('<%dH' % ((len(constants) - start) // 2), constants, start))
    program = rpf9_computegraph.read_expression(words)
    input_slots = ((program['a_count'] + 3) & ~3) + program['b_count']
    steps = [step for lane in program['lanes'] for step in lane]
    results = {s['first_result'] + 4 * i for s in steps if s['op'] != 'output' for i in range(len(s['arguments']))}
    arguments = [a for s in steps for args in s.get('arguments', []) for a in args]
    arguments += [source for s in steps for _, source in s.get('copies', [])]
    return arguments and all(a < input_slots or a in results for a in arguments)


CHECKS = [check_network_program_ends_exactly, check_weights_come_from_the_paired_constants,
          check_expression_arguments_resolve]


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
