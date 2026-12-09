# SPDX-License-Identifier: GPL-2.0-only
"""Parse saved cdb stacks and capture read-only stacks for RPCS3."""

from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess
from uuid import UUID

from .elf import Image
from .index import cache_dir

COMMAND = '.time; ~*k 60; qd'
HEADER = re.compile(r'^\s*[.#]?\s*\d+\s+Id:\s*([\da-f]+)\.([\da-f]+)\s+Suspend:.*?(?:"([^"]*)")?\s*$', re.I)
SYMBOL = re.compile(r'(?:^|\s)([\w.-]+)!([^+\r\n]+?)(?=\+0x[\da-f]+|\s+\[|$)', re.I)
SOURCE = re.compile(r'\[([^\r\n]+?) @ (\d+)\]\s*$')
PPU = re.compile(r'PPU\[(0x[\da-fA-F]+)\]\s*(.*)')


def source_path(value):
    parts = value.replace('\\', '/').split('/')
    for i, part in enumerate(parts):
        if part.casefold() in ('emu', 'util', 'utilities', 'loader', 'input'):
            return '/'.join(parts[i:])
    return parts[-1]


def parse_dump(text):
    threads = []
    pid = None
    session = None
    thread = None
    for line in text.splitlines():
        if line.startswith(('Debug session time:', 'Session time:', 'Debug session time ')):
            match = re.search(r'([A-Z][a-z]{2}\s+\d+\s+\d\d:\d\d:\d\d)(?:\.\d+)?\s+(\d{4})', line)
            if match:
                session = datetime.strptime(' '.join(match.groups()), '%b %d %H:%M:%S %Y')
        if m := HEADER.match(line):
            pid = int(m[1], 16)
            name = m[3] or f'host {m[2]}'
            ppu = PPU.fullmatch(name)
            thread = dict(
                host_id=hex(int(m[2], 16)),
                name=ppu[2] if ppu else name,
                ppu_id=hex(int(ppu[1], 16)) if ppu else None,
                frames=[],
            )
            threads.append(thread)
        elif thread is not None and (m := SYMBOL.search(line)):
            frame = dict(module=m[1], function=m[2].strip())
            if src := SOURCE.search(line):
                frame.update(file=source_path(src[1]), line=int(src[2]))
            thread['frames'].append(frame)
    if not threads:
        raise ValueError('No cdb thread headers found in the dump')
    return pid, session, threads


def codeview(data):
    im = Image(data)
    if im.format != 'PE':
        raise ValueError('Expected a PE executable')
    (pe,) = im.unpack('I', 0x3C)
    opt = pe + 24
    (optional_size,) = im.unpack('H', pe + 20)
    directory = (112 if im.bits == 64 else 96) + 6 * 8
    if optional_size < directory + 8:
        raise ValueError('Executable has no debug directory')
    rva, size = im.unpack('II', opt + directory)
    (entry,) = im.unpack('I', opt + 16)
    base = im.entry - entry
    if rva and size >= 28:
        off = im.offset(base + rva, size)
        for pos in range(off, off + size - 27, 28):
            kind, length, _, raw = im.unpack('4I', pos + 12)
            if kind == 2 and length >= 24 and raw + length <= len(data) and data[raw : raw + 4] == b'RSDS':
                return UUID(bytes_le=data[raw + 4 : raw + 20]), im.unpack('I', raw + 20)[0]
    raise ValueError('Executable has no RSDS record')


def pdb_identity(path):
    with path.open('rb') as f:
        if f.read(32) != b'Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0':
            raise ValueError('Expected an MSF 7.0 PDB')
        block, _, total, dir_size, _, map_block = struct.unpack('<6I', f.read(24))
        if not 512 <= block <= 65536 or block & (block - 1) or total * block > path.stat().st_size:
            raise ValueError('Invalid PDB block layout')

        def read_block(n):
            if n >= total:
                raise ValueError('PDB block outside the file')
            f.seek(n * block)
            return f.read(block)

        count = (dir_size + block - 1) // block
        index = list(struct.iter_unpack('<I', read_block(map_block)[: count * 4]))
        if len(index) != count:
            raise ValueError('Unsupported PDB directory layout')
        directory = b''.join(read_block(n) for (n,) in index)[:dir_size]
        (streams,) = struct.unpack_from('<I', directory)
        if streams < 2:
            raise ValueError('PDB has no info stream')
        sizes = struct.unpack_from(f'<{streams}I', directory, 4)
        if sizes[1] < 28 or sizes[1] == 0xFFFFFFFF:
            raise ValueError('PDB has no complete info stream')
        stream0_blocks = 0 if sizes[0] == 0xFFFFFFFF else (sizes[0] + block - 1) // block
        (start,) = struct.unpack_from('<I', directory, 4 + 4 * (streams + stream0_blocks))
        info = read_block(start)
        return UUID(bytes_le=info[12:28]), struct.unpack_from('<I', info, 8)[0]


def argv(cdb, pid, symbols, mismatch=False):
    command = '.symopt+0x40; ' + COMMAND if mismatch else COMMAND
    return [str(cdb), '-pv', '-p', str(pid), '-y', str(symbols), '-lines', '-c', command]


def process_list():
    command = """Get-CimInstance Win32_Process -Filter "Name='rpcs3.exe'" |
Select-Object ProcessId, ExecutablePath | ConvertTo-Json -Compress"""
    out = subprocess.check_output(
        ['powershell.exe', '-NoProfile', '-NonInteractive', '-Command', command], text=True, timeout=15
    )
    rows = json.loads(out) if out.strip() else []
    return rows if isinstance(rows, list) else [rows]


def find_process(selection):
    rows = process_list()
    if selection == 'auto':
        if len(rows) != 1:
            raise ValueError('Auto attach requires exactly one rpcs3.exe process')
        row = rows[0]
    else:
        pid = int(selection)
        row = next((r for r in rows if r['ProcessId'] == pid), None)
        if not row:
            raise ValueError('PID does not identify rpcs3.exe')
    path = Path(row.get('ExecutablePath') or '.')
    if path.name.casefold() != 'rpcs3.exe':
        raise ValueError('Cannot verify that the process executable is rpcs3.exe')
    return row['ProcessId'], path


def display_symbols(path):
    for var in ('LOCALAPPDATA', 'USERPROFILE'):
        root = os.environ.get(var)
        if root:
            try:
                relative = path.resolve().relative_to(Path(root).resolve())
            except ValueError:
                continue
            return f'%{var}%/{relative.as_posix()}'
    return path.name


def capture(selection, allow_mismatch):
    pid, path = find_process(selection)
    settings = cache_dir() / 'snapshot-config.json'
    config = json.loads(settings.read_text(encoding='utf-8-sig')) if settings.exists() else {}
    if 'pdb_dir' not in config:
        raise ValueError('Set pdb_dir in the local snapshot-config.json before capture')
    symbols = Path(os.path.expandvars(config['pdb_dir']))
    data = path.read_bytes()
    mismatch = codeview(data) != pdb_identity(symbols / 'rpcs3.pdb')
    if mismatch and not allow_mismatch:
        raise ValueError('RPCS3 executable and PDB GUID/age differ')
    cdb = Path(os.environ['LOCALAPPDATA']) / 'Microsoft/WindowsApps/cdbX64.exe'
    if find_process(str(pid)) != (pid, path):
        raise ValueError('RPCS3 process changed before capture')
    result = subprocess.run(argv(cdb, pid, symbols, mismatch), capture_output=True, timeout=90)
    if result.returncode:
        raise ValueError(f'cdb exited with status {result.returncode}')
    return result.stdout, hashlib.sha1(data).hexdigest(), mismatch, display_symbols(symbols)
