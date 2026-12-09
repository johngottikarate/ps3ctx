# SPDX-License-Identifier: GPL-2.0-only
"""Build and query a derived SQLite index of a big-endian PPU executable."""

from bisect import bisect_right
from collections import Counter
import json
import os
from pathlib import Path
import re
import sqlite3
import struct
import tempfile

from .elf import Image, Region, embedded_spus
from .propagation import displacements
from .spu import CHANNELS, DISPATCH

SCHEMA = """
CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE segments(va INTEGER, end INTEGER, name TEXT, flags TEXT);
CREATE TABLE functions(va INTEGER PRIMARY KEY, end INTEGER, source TEXT);
CREATE TABLE imports(stub INTEGER, library TEXT, nid INTEGER, name TEXT);
CREATE TABLE strings(va INTEGER PRIMARY KEY, value TEXT);
CREATE TABLE refs(pc INTEGER, target INTEGER, kind TEXT, base INTEGER);
CREATE TABLE spus(offset INTEGER PRIMARY KEY, entry INTEGER);
CREATE TABLE spu_functions(image INTEGER, va INTEGER, end INTEGER);
CREATE TABLE channels(image INTEGER, pc INTEGER, function INTEGER, op TEXT, channel TEXT);
CREATE TABLE notes(va INTEGER PRIMARY KEY, name TEXT, text TEXT, source TEXT, confidence REAL);
"""
VERSION = '4'


def section_regions(im):
    """An RX PT_LOAD can include both .text and .rodata."""
    (table,) = im.unpack('Q', 40)
    stride, count = im.unpack('HH', 58)
    if not table or not count:
        return im.regions
    if stride < 64 or table + count * stride > len(im.data):
        raise ValueError('Invalid ELF64 section table')
    regions = []
    for i in range(count):
        _, kind, flags, va, offset, size = im.unpack('IIQQQQ', table + i * stride)
        if not flags & 2 or kind == 8 or not size:
            continue
        if im.offset(va, size) != offset:
            raise ValueError(f'Section and load mappings disagree at {va:#x}')
        perms = 'R' + ('W' if flags & 1 else '-') + ('X' if flags & 4 else '-')
        regions.append(Region(f'section {i}', va, offset, size, perms))
    return regions or im.regions


def words(im, region):
    skip = -region.va % 4
    size = max(0, region.size - skip) // 4 * 4
    data = memoryview(im.data)[region.offset + skip : region.offset + skip + size]
    return zip(range(region.va + skip, region.va + skip + size, 4), (v for (v,) in struct.iter_unpack('>I', data)))


def read_at(im, va, fmt):
    return im.unpack(fmt, im.offset(va, struct.calcsize('>' + fmt)))


def import_rows(im):
    symbols = json.loads(Path(__file__).with_name('nids.json').read_text(encoding='utf-8'))
    names = {(r['module'], int(r['nid'], 16)): r['name'] for r in symbols['functions']}
    for kind, _, _, va, _, size, _, _ in im.headers:
        if kind != 0x60000002 or not size:
            continue
        _, magic, _, _, _, _, pos, end = read_at(im, va, '8I')
        if magic != 0x1B434CEC or end < pos:
            raise ValueError('Invalid process PRX parameter')
        while pos < end:
            stride, _, _, _, count = read_at(im, pos, 'BBHHH')
            stride = stride or 44
            if stride < 28 or pos + stride > end:
                raise ValueError(f'Invalid PRX import size at {pos:#x}')
            name, ids, addrs = read_at(im, pos + 16, 'III')
            off = im.offset(name)
            region = im.locate(name, 1)
            stop = im.data.find(b'\0', off, region.offset + region.size)
            if stop < 0:
                raise ValueError('Unterminated import library name')
            lib = im.data[off:stop].decode('ascii')
            for i in range(count):
                (fnid,) = read_at(im, ids + 4 * i, 'I')
                (stub,) = read_at(im, addrs + 4 * i, 'I')
                yield stub, lib, fnid, names.get((lib, fnid), f'{lib}:0x{fnid:08x}')
            pos += stride


def displacement(value, bits):
    sign = 1 << (bits - 1)
    return (value ^ sign) - sign


def branch(pc, w, bits):
    delta = displacement(w & ((1 << bits) - 4), bits)
    return ((0 if w & 2 else pc) + delta) & 0xFFFFFFFF


def index_spus(db, im):
    for offset, spu in embedded_spus(im.data):
        db.execute('INSERT INTO spus VALUES (?,?)', (offset, spu.entry))
        starts = {spu.entry}
        channels = []
        for r in spu.regions:
            if 'X' not in r.flags:
                continue
            starts.add(r.va)
            for pc, w in words(spu, r):
                ins = DISPATCH[w >> 21]
                if not ins:
                    continue
                op = ins[0]
                if op in ('brasl', 'brsl'):
                    target = (((w >> 7 & 65535) * 4) + (pc if op == 'brsl' else 0)) & 0x3FFFC
                    starts.add(target)
                elif op in ('rdch', 'wrch'):
                    ch = w >> 7 & 127
                    channels.append((pc, op, CHANNELS.get(ch, f'ch{ch}')))
        for r in spu.regions:
            if 'X' not in r.flags:
                continue
            local = sorted(s for s in starts if r.va <= s < r.va + r.size)
            for a, b in zip(local, local[1:] + [r.va + r.size]):
                db.execute('INSERT INTO spu_functions VALUES (?,?,?)', (offset, a, b))
            for pc, op, ch in channels:
                if r.va <= pc < r.va + r.size:
                    db.execute(
                        'INSERT INTO channels VALUES (?,?,?,?,?)',
                        (offset, pc, local[bisect_right(local, pc) - 1], op, ch),
                    )


def populate(db, im):
    if (im.format, im.cpu, im.bits, im.order) != ('ELF', 'PPC64', 64, '>'):
        raise ValueError('Index requires a big-endian PPC64 ELF')
    regions = section_regions(im)
    code = [r for r in regions if 'X' in r.flags]
    data = [r for r in regions if 'X' not in r.flags]

    def executable(va):
        return va % 4 == 0 and any(r.va <= va < r.va + r.size for r in code)

    db.executemany(
        'INSERT INTO segments VALUES (?,?,?,?)', [(r.va, r.va + r.size, r.name, r.flags) for r in im.regions]
    )
    db.executemany('INSERT INTO imports VALUES (?,?,?,?)', import_rows(im))
    strings = {}
    descriptors = []
    for r in data:
        for m in re.finditer(rb'[ -~]{4,}\x00', memoryview(im.data)[r.offset : r.offset + r.size]):
            strings[r.va + m.start()] = m[0][:-1].decode('ascii')
        prev = None
        for pc, w in words(im, r):
            if prev and w and executable(prev):
                descriptors.append((prev, w))
            prev = w
    db.executemany('INSERT INTO strings VALUES (?,?)', strings.items())
    addresses = sorted(strings)

    def string_base(va):
        i = bisect_right(addresses, va) - 1
        if i >= 0 and va < addresses[i] + len(strings[addresses[i]]):
            return addresses[i]
        return None

    toc = None
    method = 'unavailable'
    if im.locate(im.entry, 8):
        entry, value = read_at(im, im.entry, 'II')
        if executable(entry) and value:
            toc, method = value, 'entry descriptor'
    if toc is None and descriptors:
        # Same descriptor vote as tools/find_string_refs.guess_toc.
        toc = Counter(value for _, value in descriptors).most_common(1)[0][0]
        method = 'guess_toc'
    starts = {ent: 'opd' for ent, value in descriptors if value == toc}
    # Walk the entry's contiguous descriptor table at its established eight-byte
    # stride. A single executable can have several TOCs in the same table.
    function_tocs = {}
    for r in data:
        if not r.va <= im.entry < r.va + r.size or method != 'entry descriptor':
            continue
        for step, first in ((8, im.entry), (-8, im.entry - 8)):
            cursor = first
            while r.va <= cursor <= r.va + r.size - 8:
                target, base = im.unpack('II', r.offset + cursor - r.va)
                if not executable(target) or not im.locate(base, 1):
                    break
                function_tocs[target] = base
                starts[target] = 'opd'
                cursor += step
    refs = []
    for r in data:
        for pc, w in words(im, r):
            base = string_base(w)
            if base is not None:
                refs.append((pc, w, 'data', base))
    forward = {}
    exits = set()
    for r in code:
        prev = None
        current_toc = toc
        last_lr = last_stack = -100
        last_boundary = r.va
        for pc, w in words(im, r):
            op = w >> 26
            if op in (16, 18):
                target = branch(pc, w, 26 if op == 18 else 16)
                if op == 18 and w & 1:
                    refs.append((pc, target, 'call', target))
                    if executable(target) and starts.get(target) != 'opd':
                        starts[target] = 'bl'
                elif not w & 1:
                    if op == 18:
                        exits.add(pc)
                    if pc < target < r.va + r.size:
                        forward[pc] = target
            elif w == 0x4E800020:
                exits.add(pc)
            if w == 0x7C0802A6:
                last_lr = pc
            if w & 0xFFFF8003 == 0xF8218001:
                last_stack = pc
            if min(last_lr, last_stack) >= last_boundary and abs(last_lr - last_stack) <= 16:
                starts.setdefault(min(last_lr, last_stack), 'prologue')
                last_lr = last_stack = -100
            if pc in exits:
                last_boundary = pc + 4
            addr = None
            kind = 'pair'
            reg = w >> 16 & 31
            if pc in function_tocs:
                current_toc = function_tocs[pc]
            if op in (32, 58) and reg == 2 and current_toc is not None and (op != 58 or w & 3 == 0):
                slot = (current_toc + displacement(w & 65535, 16)) & 0xFFFFFFFF
                width = 4 if op == 32 else 8
                if im.locate(slot, width):
                    (addr,) = read_at(im, slot, 'I' if width == 4 else 'Q')
                kind = 'toc'
            elif prev is not None and prev >> 26 == 15 and not (prev >> 16 & 31):
                src = w >> 21 & 31 if op == 24 else reg
                if src == (prev >> 21 & 31) and (src or op == 24):
                    high = (prev & 65535) << 16
                    if op == 24:
                        addr = high | (w & 65535)
                    elif op in (14, 32, 58):
                        addr = (high + displacement(w & (65532 if op == 58 else 65535), 16)) & 0xFFFFFFFF
                        if op in (32, 58) and string_base(addr) is None:
                            width = 4 if op == 32 else 8
                            if im.locate(addr, width):
                                (addr,) = read_at(im, addr, 'I' if width == 4 else 'Q')
            if addr is not None:
                base = string_base(addr)
                if base is not None:
                    refs.append((pc, addr, kind, base))
            prev = w

    db.executemany('INSERT INTO refs VALUES (?,?,?,?)', refs)
    for r in code:
        local = sorted(s for s in starts if r.va <= s < r.va + r.size)
        for va, limit in zip(local, local[1:] + [r.va + r.size]):
            end = limit
            furthest = va
            for pc in range(va, limit, 4):
                dest = forward.get(pc, pc)
                if dest < limit:
                    furthest = max(furthest, dest)
                if pc in exits and pc >= furthest:
                    end = pc + 4
                    break
            db.execute('INSERT INTO functions VALUES (?,?,?)', (va, end, starts[va]))
    add_displacements(db, im, toc, function_tocs)
    index_spus(db, im)
    for col in ('pc', 'base', 'target'):
        db.execute(f'CREATE INDEX refs_{col} ON refs({col})')
    db.execute('CREATE INDEX imports_stub ON imports(stub)')
    others = sorted(set(function_tocs.values()) - {toc})
    return {
        'toc': hex(toc) if toc is not None else 'unknown',
        'toc_method': method,
        # Executables can use several TOCs; each function's own descriptor decides which.
        'other_tocs': ','.join(hex(t) for t in others),
    }


def add_displacements(db, im, toc, function_tocs):
    db.execute('ALTER TABLE refs ADD COLUMN function INTEGER')
    pointer_fields = dict(db.execute("SELECT pc,base FROM refs WHERE kind='data'"))
    strings = dict(db.execute('SELECT va,length(value) FROM strings'))
    addresses = sorted(strings)

    def rows():
        for start, end in db.execute('SELECT va,end FROM functions'):
            for pc, field, kind, fn in displacements(im, start, end, function_tocs.get(start, toc)):
                base = pointer_fields.get(field)
                if base is None:
                    i = bisect_right(addresses, field) - 1
                    if i >= 0 and field < addresses[i] + strings[addresses[i]]:
                        base = addresses[i]
                yield pc, field, kind, base, fn

    db.executemany('INSERT INTO refs VALUES (?,?,?,?,?)', rows())


def cache_dir():
    root = os.environ.get('LOCALAPPDATA')
    return (Path(root) if root else Path.home() / '.cache') / 'ps3ctx'


def build(path):
    path = path.resolve()
    im = Image(path.read_bytes())
    digest = im.sha1()
    root = cache_dir()
    root.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(root / (digest + '.sqlite'), timeout=150)
    try:
        db.execute('BEGIN IMMEDIATE')
        version = db.execute('PRAGMA user_version').fetchone()[0]
        if version in (1, 2, 3):
            # Rebuild derived rows transactionally and retain user annotations.
            for table in (
                'meta',
                'segments',
                'functions',
                'imports',
                'strings',
                'refs',
                'spus',
                'spu_functions',
                'channels',
            ):
                db.execute('DROP TABLE ' + table)
        if version in (0, 1, 2, 3):
            for stmt in SCHEMA.split(';'):
                if stmt.strip() and not (version and 'CREATE TABLE notes' in stmt):
                    db.execute(stmt)
            meta = populate(db, im)
            meta['sha1'] = digest
            db.executemany('INSERT INTO meta VALUES (?,?)', meta.items())
            db.execute('PRAGMA user_version = ' + VERSION)
        elif str(db.execute('PRAGMA user_version').fetchone()[0]) != VERSION:
            raise ValueError('Unsupported cache schema')
        db.execute("INSERT OR REPLACE INTO meta VALUES ('path', ?)", (str(path),))
        db.commit()
    finally:
        db.close()
    with tempfile.NamedTemporaryFile(mode='w', dir=root, delete=False) as f:
        f.write(digest)
    os.replace(f.name, root / 'current')
    return digest


def connect(digest=None):
    root = cache_dir()
    if not digest and not (root / 'current').exists():
        raise ValueError(
            'No EBOOT is indexed (the case has no decrypted EBOOT, or index was not run on one), so addresses cannot be '
            'named from the image. A fatal error\'s own context, with its call stack, registers and the instructions '
            'RPCS3 printed, is in the log: timeline types ["context"].'
        )
    digest = digest or (root / 'current').read_text().strip()
    if not re.fullmatch('[0-9a-f]{40}', digest):
        raise ValueError('Invalid cache SHA-1')
    db = sqlite3.connect((root / (digest + '.sqlite')).as_uri() + '?mode=ro', uri=True)
    if str(db.execute('PRAGMA user_version').fetchone()[0]) != VERSION:
        db.close()
        raise ValueError("Re-run index on the source file to upgrade this cache")
    db.row_factory = sqlite3.Row
    return db
