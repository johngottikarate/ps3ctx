# SPDX-License-Identifier: GPL-2.0-only
"""Inspect a decrypted or unpacked ELF or PE executable. Requires capstone 5.x."""

import hashlib
from dataclasses import dataclass
import re
import struct

from .ppc import Decoder


@dataclass(frozen=True)
class Region:
    name: str
    va: int
    offset: int
    size: int
    flags: str


class Image(Decoder):
    def __init__(self, data):
        self.data = data
        self.regions = []
        self.load_segments = []
        if data.startswith(b'\x7fELF'):
            self.read_elf()
        elif data.startswith(b'MZ'):
            self.read_pe()
        else:
            raise ValueError('Expected a decrypted ELF or an unpacked PE executable.')

    def sha1(self):
        return hashlib.sha1(self.data).hexdigest()

    def offset(self, va, size=1):
        region = self.locate(va, size)
        if region is None:
            raise ValueError(f'Unmapped file-backed range at {va:#x} ({size} bytes)')
        return region.offset + va - region.va

    def mapped(self, va):
        """True if va is inside a load segment's memory, including zero-filled .bss past the file bytes."""
        return any(start <= va < start + memory for start, memory, *_ in self.load_segments) or bool(self.locate(va, 1))

    def unpack(self, fmt, offset):
        return struct.unpack_from(self.order + fmt, self.data, offset)

    def region(self, name, va, offset, size, flags):
        if size:
            if offset + size > len(self.data) or va + size > 1 << self.bits:
                raise ValueError(f'{name} exceeds the file or address space')
            self.regions.append(Region(name, va, offset, size, flags))

    def read_elf(self):
        ident = self.data[:16]
        if len(ident) < 16 or ident[4] not in (1, 2) or ident[5] not in (1, 2) or ident[6] != 1:
            raise ValueError('Invalid ELF identification')
        self.bits = 32 if ident[4] == 1 else 64
        self.order = '<' if ident[5] == 1 else '>'
        word = 'I' if self.bits == 32 else 'Q'
        kind, machine, version, self.entry, table, _, _, _, stride, count = self.unpack('HHI' + word * 3 + 'IHHH', 16)
        if kind not in (2, 3) or version != 1:
            raise ValueError('Expected an ELF executable or shared object')
        self.format = 'ELF'
        self.cpu = {3: 'x86', 62: 'x86-64', 20: 'PPC', 21: 'PPC64', 183: 'AArch64', 23: 'SPU'}.get(
            machine, f'ELF machine {machine}'
        )
        layout = 'IIIIIIII' if self.bits == 32 else 'IIQQQQQQ'
        if stride < struct.calcsize(self.order + layout) or table + stride * count > len(self.data):
            raise ValueError('Invalid ELF program header table')
        self.headers = []
        for i in range(count):
            fields = self.unpack(layout, table + i * stride)
            self.headers.append(fields)
            if fields[0] != 1:
                continue
            if self.bits == 32:
                _, offset, va, _, size, memory, flags, _ = fields
            else:
                _, flags, offset, va, _, size, memory, _ = fields
            if size > memory:
                raise ValueError('ELF file size exceeds segment memory size')
            perms = ''.join(c if flags & bit else '-' for c, bit in zip('RWX', (4, 2, 1)))
            if self.cpu == 'SPU' and (self.bits != 32 or self.order != '>' or va + memory > 0x40000):
                raise ValueError('Invalid SPU ELF layout or load segment outside local store')
            self.load_segments.append((va, memory, offset, size, perms))
            self.region(f'LOAD[{i}]', va, offset, size, perms)

    def read_pe(self):
        self.order = '<'
        (header,) = self.unpack('I', 0x3C)
        if self.data[header : header + 4] != b'PE\0\0':
            raise ValueError('Missing PE signature')
        machine, count, _, _, _, optsize, _ = self.unpack('HHIIIHH', header + 4)
        opt = header + 24
        (magic,) = self.unpack('H', opt)
        if magic not in (0x10B, 0x20B) or optsize < (96 if magic == 0x10B else 112):
            raise ValueError('Invalid PE optional header')
        self.bits = 32 if magic == 0x10B else 64
        (base,) = self.unpack('I', opt + 28) if self.bits == 32 else self.unpack('Q', opt + 24)
        self.entry = base + self.unpack('I', opt + 16)[0]
        self.format = 'PE'
        self.cpu = {0x14C: 'x86', 0x8664: 'x86-64', 0xAA64: 'AArch64'}.get(machine, f'PE machine {machine:#x}')
        for i in range(count):
            section = opt + optsize + 40 * i
            name, virtual, rva, raw, offset = self.unpack('8sIIII', section)
            (flags,) = self.unpack('I', section + 36)
            perms = ''.join(c if flags & bit else '-' for c, bit in zip('RWX', (1 << 30, 1 << 31, 1 << 29)))
            self.region(
                name.rstrip(b'\0').decode('ascii', 'replace'), base + rva, offset, min(raw, virtual or raw), perms
            )

    def locate(self, va, size, executable=False):
        matches = [r for r in self.regions if r.va < va + size and va < r.va + r.size]
        if len(matches) == 1:
            r = matches[0]
            if r.va <= va and va + size <= r.va + r.size and (not executable or 'X' in r.flags):
                return r
        return None

    def string(self, va):
        r = self.locate(va, 1)
        if r is None:
            return ''
        start = r.offset + va - r.va
        end = self.data.find(b'\0', start, min(start + 257, r.offset + r.size))
        if end > start and self.locate(va, end - start + 1) and re.fullmatch(rb'[ -~]+', self.data[start:end]):
            return ' ' + repr(self.data[start:end].decode('ascii'))
        return ''


def spu_image(data, offset):
    if (
        offset < 0
        or data[offset : offset + 7] != b'\x7fELF\x01\x02\x01'
        or data[offset + 18 : offset + 20] != b'\x00\x17'
    ):
        raise ValueError(f'No ELF32 big-endian SPU image at file offset {offset:#x}')
    image = Image(data[offset:])
    if not image.regions:
        raise ValueError('SPU ELF has no file-backed load segments')
    return image


def embedded_spus(data):
    offset = data.find(b'\x7fELF')
    while offset >= 0:
        try:
            image = spu_image(data, offset)
        except (ValueError, struct.error):
            pass  # An ELF signature can also occur in literals and unrelated images.
        else:
            yield offset, image
        offset = data.find(b'\x7fELF', offset + 4)
