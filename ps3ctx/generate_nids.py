# SPDX-License-Identifier: GPL-2.0-only
"""Regenerate nids.json from a clean, pinned RPCS3 source checkout."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess

REVISION = 'ee50b804ac62483b452daa1e6df80ffed1e72c99'
SUFFIX = bytes.fromhex('6759659904250490566427499489741a')


def nid(name):
    return int.from_bytes(hashlib.sha1(name.encode() + SUFFIX).digest()[:4], 'little')


def generate(root):
    # Read the commit's blobs, independent of working-tree modifications.
    def git(*args):
        return subprocess.check_output(['git', '-C', root, *args]).decode('utf-8')

    cell = 'rpcs3/Emu/Cell/'
    files = git('ls-tree', '-r', '--name-only', REVISION, cell + 'Modules').splitlines()
    rows = set()
    for path in files:
        if not path.endswith('.cpp'):
            continue
        src = git('show', f'{REVISION}:{path}')
        src = re.sub(r'/\*.*?\*/|//[^\n]*', '', src, flags=re.S)
        modules = dict(re.findall(r'DECLARE\(ppu_module_manager::(\w+)\)\s*\(\s*"([^"]+)"', src))
        for mod, name in re.findall(r'\bREG_FUNC\(\s*(\w+)\s*,\s*(\w+)\s*\)', src):
            rows.add((modules.get(mod, mod), name, nid(name)))
        for mod, symbol, func in re.findall(
            r'\bREG_FNID\(\s*(\w+)\s*,\s*("[^"]+"|0x[\da-fA-F]+)\s*,\s*(\w+)\s*\)', src
        ):
            name = symbol.strip('"') if symbol.startswith('"') else func
            rows.add((modules.get(mod, mod), name, nid(name) if symbol.startswith('"') else int(symbol, 16)))
    lv2 = git('show', f'{REVISION}:{cell}lv2/lv2.cpp')
    for name in re.findall(r'^\s*(?:BIND_SYSC|NULL_FUNC)\((\w+)\),', lv2, re.M):
        rows.add(('lv2', name, nid(name)))
    table = git('show', f'{REVISION}:{cell}PPUFunction.cpp')
    for modules, block in re.findall(r'if \(([^)]+)\) switch \(fnid\)\s*\{([^}]+)', table):
        for mod in re.findall(r'"(\w+)"', modules):
            for value, name in re.findall(r'case (0x[0-9a-f]+): return "([^"]+)";', block):
                rows.add((mod, name, int(value, 16)))
    return {
        'rpcs3_commit': REVISION,
        'functions': [{'module': mod, 'name': name, 'nid': f'0x{value:08x}'} for mod, name, value in sorted(rows)],
    }


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('rpcs3')
    args = parser.parse_args()
    data = generate(args.rpcs3)
    out = Path(__file__).with_name('nids.json')
    out.write_text(json.dumps(data, indent=2) + '\n', encoding='utf-8')
