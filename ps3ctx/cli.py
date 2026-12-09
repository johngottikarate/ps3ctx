# SPDX-License-Identifier: GPL-2.0-only
"""Query a cached PS3 executable. Addresses use hexadecimal notation."""

import argparse
from contextlib import closing
from io import TextIOWrapper
from itertools import islice
import json
from pathlib import Path
import sqlite3
import struct
import sys

from . import legacy
from .elf import Image, spu_image
from .index import build, connect

COMMANDS = ('index', 'at', 'fn', 'xrefs', 'imports', 'strings', 'spu')


def record(source, **fields):
    return dict(source=source, **fields)


def read_image(meta):
    image = Image(Path(meta['path']).read_bytes())
    if image.sha1() != meta['sha1']:
        raise ValueError('Source image changed since indexing')
    return image


def function(db, addr):
    row = db.execute('SELECT * FROM functions WHERE va<=? ORDER BY va DESC LIMIT 1', (addr,)).fetchone()
    return row if row and addr < row['end'] else None


def references(db, condition, params):
    sql = f"""SELECT r.*, display_string(s.value) AS value, i.name, i.library FROM refs r
              LEFT JOIN strings s ON s.va=r.base AND kind!='call'
              LEFT JOIN imports i ON i.stub=r.target AND kind='call'
              WHERE {condition} ORDER BY pc"""
    for row in db.execute(sql, params):
        kind = row['kind']
        source = {
            'pair': 'heuristic',
            'toc': 'toc',
            'toc+disp': 'toc',
            'pair+disp': 'heuristic',
            'call': 'elf',
            'data': 'elf',
        }[kind]
        fields = dict(kind=kind, pc=hex(row['pc']), target=hex(row['target']))
        if row['function'] is not None:
            fields['function'] = hex(row['function'])
        if row['name']:
            fields['import'] = row['name']
            fields['library'] = row['library']
            if ':0x' not in row['name']:
                fields['name_source'] = '[nid]'
        if row['value']:
            fields['string'] = row['value']
        yield record(source, **fields)


def window(im, addr):
    if addr % 4:
        raise ValueError('Instruction address must be aligned')
    r = im.locate(addr, 4, executable=True)
    if r:
        for pc in range(max(addr - 24, r.va), min(addr + 28, r.va + r.size - 3), 4):
            try:
                line = next(im.disassemble(pc, pc + 4)).split(': ', 1)[1]
            except ValueError:
                line = '<undecoded>'
            yield pc, line


def query(db, args):
    meta = dict(db.execute('SELECT * FROM meta'))
    cmd = args.command
    if cmd == 'index':
        yield record('elf', sha1=meta['sha1'])
        yield record(
            'heuristic' if meta['toc_method'] == 'guess_toc' else 'elf',
            toc=meta['toc'],
            method=meta['toc_method'],
            **({'other_tocs': meta['other_tocs']} if meta.get('other_tocs') else {}),
        )
        for table in ('functions', 'imports', 'strings', 'refs'):
            (count,) = db.execute(f'SELECT count(*) FROM {table}').fetchone()
            yield record('heuristic' if table in ('functions', 'refs') else 'elf', **{table: count})
    elif cmd == 'strings':
        for va, value in db.execute(
            'SELECT va,display_string(value) FROM strings WHERE instr(lower(value), lower(?)) ORDER BY va', (args.text,)
        ):
            yield record('elf', va=hex(va), string=value)
    elif cmd == 'imports':
        sql = """SELECT library,name,nid,stub,(SELECT count(*) FROM refs
                 WHERE target=stub AND kind='call') FROM imports"""
        params = ()
        if args.library:
            sql += ' WHERE library=?'
            params = (args.library,)
        for lib, name, nid, stub, count in db.execute(sql + ' ORDER BY library,name,stub', params):
            yield record(
                'elf',
                library=lib,
                function=name,
                name_source='[elf]' if ':0x' in name else '[nid]',
                nid=f'0x{nid:08x}',
                stub=hex(stub),
                calls=count,
            )
    elif cmd == 'xrefs':
        try:
            target = int(args.target, 16)
        except ValueError:
            yield from references(db, 's.value=? OR i.name=?', (args.target, args.target))
        else:
            yield from references(db, 'r.target=? OR r.base=?', (target, target))
    elif cmd == 'spu':
        if args.mode == 'list':
            for offset, entry in db.execute('SELECT offset,entry FROM spus ORDER BY offset'):
                yield record('elf', offset=hex(offset), entry=hex(entry))
        else:
            if not db.execute('SELECT 1 FROM spus WHERE offset=?', (args.offset,)).fetchone():
                raise ValueError('Unknown indexed SPU image')
            image = spu_image(read_image(meta).data, args.offset)
            if not image.locate(args.va, 4, executable=True):
                raise ValueError('Unmapped SPU instruction')
            for pc, line in window(image, args.va):
                yield record('elf', marker='>' if pc == args.va else '', va=hex(pc), instruction=line)
    else:
        va = args.va
        segment = db.execute('SELECT * FROM segments WHERE va<=? AND end>?', (va, va)).fetchone()
        if not segment:
            raise ValueError('Unmapped address')
        yield record('elf', address=hex(va), segment=segment['name'], permissions=segment['flags'])
        fn = function(db, va)
        if fn:
            yield record(
                'heuristic',
                function=hex(fn['va']),
                end=hex(fn['end']),
                size=hex(fn['end'] - fn['va']),
                start_source=fn['source'],
                bounds='approx',
            )
            # A "function" that starts at an import stub is the stub itself, not game code.
            stub = db.execute('SELECT library,name FROM imports WHERE stub=?', (fn['va'],)).fetchone()
            if stub:
                # Unresolved names already read "library:0xNID".
                resolved = ':0x' not in stub['name']
                yield record(
                    'elf',
                    import_stub=f"{stub['library']}.{stub['name']}" if resolved else stub['name'],
                    name_source='[nid]' if resolved else '',
                )
        for name, origin in db.execute('SELECT name,source FROM notes WHERE va IN (?,?)', (va, fn['va'] if fn else va)):
            yield record('heuristic', note=name, attribution=origin)
        if cmd == 'at' and 'X' in segment['flags']:
            for pc, line in window(read_image(meta), va):
                refs = list(references(db, 'r.pc=?', (pc,)))
                labels = []
                for ref in refs:
                    label = ref.get('import') or ref.get('string') or ref['target']
                    tag = ref.get('name_source') or (f"[{ref['source']}]" if ref['source'] != 'elf' else '')
                    labels.append(f'{label} {tag}'.rstrip())
                fields = {'annotation': ' '.join(labels)} if labels else {}
                yield record('elf', marker='>' if va == pc else '', va=hex(pc), instruction=line, **fields)
        if fn:
            if cmd == 'fn':
                yield from references(db, "r.pc>=? AND r.pc<? AND kind!='data'", (fn['va'], fn['end']))
            callers = references(db, "r.target=? AND kind='call'", (fn['va'],))
            for row in islice(callers, 10) if cmd == 'at' else callers:
                yield dict(row, relation='caller')


def configure_display(db, allow_secrets):
    # Short tokens in adjacent string-pointer fields can be service credentials.
    hidden = set()
    if not allow_secrets:
        sql = """SELECT DISTINCT s.value FROM strings s JOIN refs r ON r.base=s.va
                 WHERE length(s.value)=6 AND r.kind='data' AND EXISTS (
                 SELECT 1 FROM refs n WHERE n.pc IN (r.pc-4,r.pc+4) AND n.kind='data')"""
        hidden = {v for (v,) in db.execute(sql) if not any(c.isspace() for c in v) and len(set(v)) >= 4}
    db.create_function('display_string', 1, lambda v: '<redacted: key-like>' if v in hidden else v)


def compact(row):
    tag = '' if row['source'] == 'elf' else f" [{row['source']}]"
    if 'instruction' in row:
        text = ' '.join(row['instruction'].split())
        note = row.get('annotation')
        return f"{row['marker']:1} {row['va']}  {text}" + (f"  ; {note}" if note else '')
    if 'segment' in row:
        return f"{row['address']}  {row['segment']} {row['permissions']}"
    if 'import_stub' in row:
        return f"import stub for {row['import_stub']} {row['name_source']}".rstrip()
    if 'bounds' in row:
        return f"fn {row['function']}..{row['end']}  size {row['size']}  {row['start_source']}, {row['bounds']}{tag}"
    if 'kind' in row:
        label = row.get('import') or row.get('string', '')
        owner = ' in ' + row['function'] if 'function' in row else ''
        role = row.get('relation', row['kind'])
        return f"{row['pc']}  {role} -> {row['target']}{owner} {label} {row.get('name_source', '')}".rstrip() + tag
    return '  '.join(f'{k}={v}' for k, v in row.items() if k != 'source') + tag


def main():
    if sys.platform == 'win32' and isinstance(sys.stdout, TextIOWrapper):
        sys.stdout.reconfigure(encoding='utf-8')
    argv = sys.argv[1:]
    from . import log_cli, net_cli, snap_cli

    if argv and argv[0] == 'online':
        from . import online

        return online.main(argv[1:])

    if argv and argv[0] == 'mcp':
        from . import mcp_server

        return mcp_server.main(argv[1:])

    if len(argv) > 1 and argv[0] == 'net' and argv[1] in net_cli.COMMANDS:
        return net_cli.main(argv[1:])
    if argv and argv[0] in snap_cli.COMMANDS:
        return snap_cli.main(argv)
    if argv and argv[0] in log_cli.COMMANDS:
        return log_cli.main(argv)
    if argv and argv[0] not in COMMANDS and not argv[0].startswith('-'):
        return legacy.main()
    flags = argparse.ArgumentParser(add_help=False)
    flags.add_argument('--json', action='store_true', default=argparse.SUPPRESS)
    flags.add_argument('--show-secrets', action='store_true', default=argparse.SUPPRESS)
    flags.add_argument('--full', action='store_true', default=argparse.SUPPRESS)
    flags.add_argument('--sha1', default=argparse.SUPPRESS, help='select a previously indexed image')
    parser = argparse.ArgumentParser(description=__doc__, parents=[flags])
    commands = parser.add_subparsers(dest='command', required=True)
    address = lambda value: int(value, 16)
    for name in COMMANDS:
        sub = commands.add_parser(name, parents=[flags])
        if name == 'index':
            sub.add_argument('file', type=Path)
        elif name in ('at', 'fn'):
            sub.add_argument('va', type=address)
        elif name == 'strings':
            sub.add_argument('text')
        elif name == 'xrefs':
            sub.add_argument('target')
        elif name == 'imports':
            sub.add_argument('library', nargs='?')
        elif name == 'spu':
            modes = sub.add_subparsers(dest='mode', required=True)
            modes.add_parser('list', parents=[flags])
            at = modes.add_parser('at', parents=[flags])
            at.add_argument('offset', type=address)
            at.add_argument('va', type=address)
    for name in log_cli.COMMANDS:
        commands.add_parser(name, help='inspect indexed RPCS3 logs')
    for name in snap_cli.COMMANDS:
        commands.add_parser(name, help='inspect RPCS3 freeze snapshots')
    args = parser.parse_args()
    try:
        digest = build(args.file) if args.command == 'index' else getattr(args, 'sha1', None)
        with closing(connect(digest)) as db:
            configure_display(db, getattr(args, 'show_secrets', False))
            rows = query(db, args)
            full = getattr(args, 'full', False)
            rows = list(rows if full else islice(rows, 41))
            truncated = not full and len(rows) > 40
            if getattr(args, 'json', False):
                print(json.dumps({'results': rows[:40] if truncated else rows, 'truncated': truncated}))
            else:
                for row in rows[:39] if truncated else rows:
                    print(compact(row))
                if truncated:
                    print('More results available with --full')
    except (OSError, ValueError, struct.error, sqlite3.Error) as exc:
        parser.exit(1, f'error: {exc}\n')
