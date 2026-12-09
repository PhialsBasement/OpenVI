"""Script programs (resource version 89) through the toolset's C tools: scrasm_dis and scrdec.

The tools are built on first use into a cache directory and rebuilt when a source file is newer.
A script runs from a temporary directory as 0x<file offset>.bin, the name scrdec expects.
"""
import glob
import os
import subprocess
import tempfile

TOOLS = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'tools')
VM_CONFIG = os.environ.get('RPF9_VM_CFG', '')     # written by tools/vmfind.c (see README)
CACHE = os.path.join(os.path.expanduser('~'), '.cache', 'rpf9_explorer')
PROGRAMS = {
    'scrasm_dis': ['scrasm_dis.c', 'scrasm_blocks.c', 'scrasm_ops.c'],
    'scrdec': sorted(os.path.basename(p) for p in glob.glob(os.path.join(TOOLS, 'scrdec*.c'))),
}
DECOMPILER_TABLES = (('-n', 'script_names.tsv'), ('-c', 'natives_catalog.tsv'),
                     ('-e', 'engine_methods.tsv'), ('-t', 'engine_types.tsv'))
TOOL_TIMEOUT_S = 300


class ToolError(RuntimeError):
    pass


def built(program):
    """Path of a built tool, compiling it when missing or older than its sources and headers."""
    os.makedirs(CACHE, exist_ok=True)
    target = os.path.join(CACHE, program)
    sources = [os.path.join(TOOLS, s) for s in PROGRAMS[program]]
    inputs = sources + glob.glob(os.path.join(TOOLS, '*.h'))
    if os.path.exists(target) and os.path.getmtime(target) >= max(map(os.path.getmtime, inputs)):
        return target
    result = subprocess.run(['gcc', '-O2', '-o', target, *sources, '-lm'], cwd=TOOLS,
                            capture_output=True, text=True)
    if result.returncode != 0:
        raise ToolError(f'building {program} failed:\n{result.stderr[-4000:]}')
    return target


def run(arguments):
    result = subprocess.run(arguments, capture_output=True, text=True, timeout=TOOL_TIMEOUT_S)
    if result.returncode != 0:
        raise ToolError(f'{os.path.basename(arguments[0])} failed ({result.returncode}):\n'
                        f'{(result.stderr or result.stdout)[-4000:]}')
    return result.stdout


def vm_config():
    if not VM_CONFIG:
        raise ToolError('set RPF9_VM_CFG to the VM config written by tools/vmfind.c (see README)')
    return VM_CONFIG


def disassemble(data, offset):
    """scrasm_dis text of one script program."""
    with tempfile.TemporaryDirectory() as work:
        script = os.path.join(work, f'{offset:#x}.bin')
        out = os.path.join(work, 'script.sasm')
        with open(script, 'wb') as f:
            f.write(data)
        run([built('scrasm_dis'), vm_config(), script, out])
        return open(out, encoding='utf-8', errors='replace').read()


def decompile(data, offset):
    """scrdec C-like source of one script program (decompiled on its own, without the other scripts)."""
    with tempfile.TemporaryDirectory() as work:
        scripts, out = os.path.join(work, 'in'), os.path.join(work, 'out')
        os.makedirs(scripts)
        os.makedirs(out)
        with open(os.path.join(scripts, f'{offset:#x}.bin'), 'wb') as f:
            f.write(data)
        tables = [a for flag, name in DECOMPILER_TABLES if os.path.exists(os.path.join(TOOLS, name))
                  for a in (flag, os.path.join(TOOLS, name))]
        run([built('scrdec'), *tables, vm_config(), scripts, out])
        files = sorted(p for p in glob.glob(os.path.join(out, '**', '*'), recursive=True)
                       if os.path.isfile(p) and not p.endswith('.md'))
        if not files:
            raise ToolError('scrdec wrote no source')
        return '\n\n'.join(f'// ==== {os.path.relpath(p, out)}\n' + open(p, encoding='utf-8', errors='replace').read()
                           for p in files)
