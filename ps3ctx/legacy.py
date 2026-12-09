# SPDX-License-Identifier: GPL-2.0-only
"""Inspect a decrypted or unpacked ELF or PE executable. Requires capstone 5.x."""

import argparse
from pathlib import Path
import re
import struct
import capstone as cs
from .elf import Image, embedded_spus, spu_image


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('file', type=Path)
    parser.add_argument(
        'range', nargs='*', type=lambda s: int(s, 16), metavar='HEX', help='start and exclusive end virtual addresses'
    )
    parser.add_argument(
        '--strings', action='store_true', help='list NUL-terminated printable ASCII strings (4+ characters)'
    )
    parser.add_argument('--find', metavar='TEXT', help='show strings containing TEXT (case insensitive)')
    parser.add_argument(
        '--refs-to',
        type=lambda s: int(s, 16),
        metavar='HEX',
        help='find candidate adjacent PowerPC instruction pairs forming this address',
    )
    parser.add_argument('--spu-list', action='store_true', help='list embedded SPU ELF load segments')
    parser.add_argument(
        '--spu',
        nargs=3,
        type=lambda s: int(s, 16),
        metavar=('OFFSET', 'START', 'END'),
        help='decode an embedded SPU by file offset and local-store range (hex, end exclusive)',
    )
    args = parser.parse_args()
    modes = (
        bool(args.range),
        args.strings or args.find is not None,
        args.refs_to is not None,
        args.spu_list,
        bool(args.spu),
    )
    if len(args.range) not in (0, 2) or sum(modes) > 1:
        parser.error('Choose one inspection mode or supply just the file for a map')
    try:
        data = args.file.read_bytes()
        if args.spu_list:
            for offset, image in embedded_spus(data):
                print(f'SPU ELF at {offset:#x}, entry {image.entry:#x}')
                for va, memory, file_offset, size, perms in image.load_segments:
                    print(f'  LS {va:#x}..{va + memory:#x}  {perms}  ELF offset {file_offset:#x}  file size {size:#x}')
            return
        if args.spu:
            offset, start, end = args.spu
            for line in spu_image(data, offset).disassemble(start, end):
                print(line)
            return
        img = Image(data)
        if args.range:
            for line in img.disassemble(*args.range):
                print(line)
        elif args.refs_to is not None:
            for line in img.references(args.refs_to):
                print(line)
        elif args.strings or args.find is not None:
            needle = (args.find or '').casefold()
            pattern = re.compile(rb'[ -~]{4,}\x00')
            for r in img.regions:
                for m in pattern.finditer(img.data, r.offset, r.offset + r.size):
                    s = m.group()[:-1].decode('ascii')
                    if needle in s.casefold():
                        print(f'{r.va + m.start() - r.offset:#010x}  {s}')
        else:
            endian = 'big' if img.order == '>' else 'little'
            print(f'{img.format} {img.bits}-bit {endian}-endian, {img.cpu}, header entry {img.entry:#x}')
            print('File-backed regions (exclusive end; addresses are link-time virtual addresses)')
            for r in img.regions:
                print(f'{r.va:#010x}..{r.va + r.size:#010x}  {r.flags}  file {r.offset:#x}  {r.name}')
    except (OSError, ValueError, struct.error, cs.CsError) as exc:
        parser.exit(1, f'error: {exc}\n')


if __name__ == '__main__':
    main()
