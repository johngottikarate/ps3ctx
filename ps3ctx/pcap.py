# SPDX-License-Identifier: GPL-2.0-only
"""Streaming readers for classic pcap and pcapng transport records."""

from collections import namedtuple
from fractions import Fraction
import ipaddress
import struct

Record = namedtuple('Record', 'tick section interface link frame')
# ident is the IPv4 identification field. pktmon copies of one packet share it;
# separate sends of an identical payload do not.
Packet = namedtuple('Packet', 'tick protocol source destination sport dport payload ident')
CLASSIC = {
    b'\xa1\xb2\xc3\xd4': ('>', 1000),
    b'\xd4\xc3\xb2\xa1': ('<', 1000),
    b'\xa1\xb2\x3c\x4d': ('>', 1),
    b'\x4d\x3c\xb2\xa1': ('<', 1),
}
SECTION = b'\x0a\x0d\x0d\x0a'
BOM = {b'\x1a\x2b\x3c\x4d': '>', b'\x4d\x3c\x2b\x1a': '<'}
MAX_BLOCK = 16 * 1024 * 1024


def read_exact(file, size):
    data = file.read(size)
    if len(data) != size:
        raise ValueError('Truncated capture record')
    return data


def options(data, order):
    pos = 0
    while pos + 4 <= len(data):
        code, size = struct.unpack_from(order + 'HH', data, pos)
        pos += 4
        if code == 0:
            return
        if pos + size > len(data):
            raise ValueError('Truncated pcapng interface option')
        yield code, data[pos : pos + size]
        pos += (size + 3) & ~3


class Reader:
    def __init__(self, file):
        self.file = file
        self.magic = read_exact(file, 4)
        if self.magic not in CLASSIC and self.magic != SECTION:
            raise ValueError('Expected a pcap or pcapng capture')
        self.format = 'pcapng' if self.magic == SECTION else 'pcap'
        self.interfaces = 0

    def __iter__(self):
        if self.format == 'pcapng':
            return self.ng()
        return self.classic()

    def classic(self):
        order, factor = CLASSIC[self.magic]
        _, _, _, _, _, link = struct.unpack(order + 'HH4I', read_exact(self.file, 20))
        self.interfaces = 1
        while header := self.file.read(16):
            if len(header) != 16:
                raise ValueError('Truncated pcap record header')
            sec, frac, size, _ = struct.unpack(order + '4I', header)
            if size > MAX_BLOCK:
                raise ValueError('Oversized capture packet')
            yield Record(sec * 10**9 + frac * factor, 0, 0, link & 0xFFFF, read_exact(self.file, size))

    def ng(self):
        block = self.magic
        section = -1
        interfaces = []
        while block:
            if len(block) != 4:
                raise ValueError('Truncated pcapng block type')
            length = read_exact(self.file, 4)
            if block == SECTION:
                bom = read_exact(self.file, 4)
                order = BOM.get(bom)
                if order is None:
                    raise ValueError('Invalid pcapng byte-order marker')
                section += 1
                interfaces = []
                consumed = 4
            else:
                consumed = 0
            (size,) = struct.unpack(order + 'I', length)
            if size < (28 if consumed else 12) or size > MAX_BLOCK or size & 3:
                raise ValueError('Invalid pcapng block size')
            data = read_exact(self.file, size - 12 - consumed)
            if read_exact(self.file, 4) != length:
                raise ValueError('Mismatched pcapng block size')
            (kind,) = struct.unpack(order + 'I', block)
            if kind == 1:
                (link,) = struct.unpack_from(order + 'H', data)
                resolution = Fraction(1000)
                seconds = 0
                for code, value in options(data[8:], order):
                    if code == 9 and len(value) == 1:
                        units = 2 ** (value[0] & 127) if value[0] & 128 else 10 ** value[0]
                        resolution = Fraction(10**9, units)
                    elif code == 14 and len(value) == 8:
                        (seconds,) = struct.unpack(order + 'q', value)
                interfaces.append((link, resolution.numerator, resolution.denominator, seconds))
                self.interfaces += 1
            elif kind == 6:
                interface, hi, lo, captured, _ = struct.unpack_from(order + '5I', data)
                if interface >= len(interfaces) or captured > len(data) - 20:
                    raise ValueError('Invalid pcapng packet metadata')
                link, numerator, denominator, seconds = interfaces[interface]
                tick = ((hi << 32 | lo) * numerator) // denominator + seconds * 10**9
                yield Record(tick, section, interface, link, data[20 : 20 + captured])
            block = self.file.read(4)


def transport(record):
    frame = record.frame
    if not frame:
        return None
    pos = 0
    # pktmon can label raw IPv4 buffers as Ethernet.
    if record.link == 1 and not (
        frame[0] >> 4 == 4
        and len(frame) >= 20
        and frame[0] & 15 >= 5
        and 20 <= int.from_bytes(frame[2:4], 'big') <= len(frame)
    ):
        if len(frame) < 14:
            return None
        ether = int.from_bytes(frame[12:14], 'big')
        pos = 14
        while ether in (0x8100, 0x88A8) and pos + 4 <= len(frame):
            ether = int.from_bytes(frame[pos + 2 : pos + 4], 'big')
            pos += 4
        if ether != 0x0800:
            return None
    elif record.link not in (1, 101, 228):
        return None
    if pos + 20 > len(frame) or frame[pos] >> 4 != 4:
        return None
    ihl = (frame[pos] & 15) * 4
    total = int.from_bytes(frame[pos + 2 : pos + 4], 'big')
    ident = int.from_bytes(frame[pos + 4 : pos + 6], 'big')
    frag = int.from_bytes(frame[pos + 6 : pos + 8], 'big')
    protocol = frame[pos + 9]
    if ihl < 20 or frag & 0x3FFF or protocol not in (6, 17):
        return None
    end = min(len(frame), pos + total)
    src, dst = frame[pos + 12 : pos + 16], frame[pos + 16 : pos + 20]
    pos += ihl
    if pos + 8 > end:
        return None
    sport, dport = struct.unpack_from('>HH', frame, pos)
    if protocol == 17:
        (length,) = struct.unpack_from('>H', frame, pos + 4)
        if length < 8 or pos + length > end:
            return None
        start, end = pos + 8, pos + length
    else:
        if pos + 20 > end:
            return None
        start = pos + (frame[pos + 12] >> 4) * 4
        if not pos + 20 <= start <= end:
            return None
    return Packet(record.tick, protocol, src, dst, sport, dport, frame[start:end], ident)


def address(packed):
    return str(ipaddress.IPv4Address(packed))
