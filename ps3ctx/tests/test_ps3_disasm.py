# SPDX-License-Identifier: GPL-2.0-only
"""Run with python -m unittest discover -s ps3ctx/tests -p test_ps3_disasm.py."""

import io
import struct
import sys
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from ps3ctx.legacy import Image, embedded_spus, main, spu_image
from ps3ctx.spu import decode_spu


def elf(bits=64, order='>', machine=21, code=None):
    code = code or struct.pack('>4I', 0x3C600002, 0x38630008, 0x60000000, 0x4E800020)
    image = bytearray(0x220)
    image[:7] = b'\x7fELF' + bytes((2 if bits == 64 else 1, 2 if order == '>' else 1, 1))
    word = 'Q' if bits == 64 else 'I'
    stride = 56 if bits == 64 else 32
    struct.pack_into(
        order + 'HHI' + word * 3 + 'IHHHHHH',
        image,
        16,
        2,
        machine,
        1,
        0x10000,
        64,
        0,
        0,
        64 if bits == 64 else 52,
        stride,
        2,
        0,
        0,
        0,
    )
    for i, (off, va, n, flags) in enumerate(((256, 0x10000, len(code), 5), (512, 0x20000, 32, 4))):
        if bits == 64:
            struct.pack_into(order + 'II6Q', image, 64 + i * stride, 1, flags, off, va, va, n, n, 1)
        else:
            struct.pack_into(order + '8I', image, 64 + i * stride, 1, off, va, va, n, n, flags, 1)
    image[256 : 256 + len(code)] = code
    image[520:526] = b'Blitz\0'
    return image


class ReaderTests(unittest.TestCase):
    def test_spu_instruction_vectors(self):
        cases = {
            0x00001300: 'stop 0x1300',
            0x0F604183: 'shli r3,r3,1',
            0x0F60C183: 'shli r3,r3,3',
            0x127F8C0A: 'hbrr 0x1028,0xc60',
            0x3F830603: 'rotqbyi r3,r12,12',
            0x3F830183: 'rotqbyi r3,r3,12',
            (8 << 28) | (7 << 21) | (4 << 14) | (2 << 7) | 1: 'selb r7,r2,r4,r1',
            (0x21 << 25) | (0x34567 << 7) | 2: 'ila r2,214375',
            (0x1C << 24) | (1023 << 14) | (2 << 7) | 1: 'ai r1,r2,-1',
            0x02000000: '.word 0x02000000',
        }
        for word, expected in cases.items():
            with self.subTest(word=hex(word)):
                self.assertEqual(decode_spu(word, 0x1000), expected)

    def test_spu_local_addresses(self):
        self.assertEqual(decode_spu((0x67 << 23) | (2 << 7) | 7, 0x3FFFC), 'lqr r7,0x4  # LS 0x0')
        self.assertEqual(decode_spu((0x47 << 23) | (0xFFFF << 7) | 2, 0x10), 'stqr r2,0xc  # LS 0x0')
        self.assertEqual(decode_spu((0x60 << 23) | (0x1234 << 7), 0x100), 'bra 0x48d0')

    def test_spu_channels(self):
        names = 'MFC_LSA MFC_EAH MFC_EAL MFC_Size MFC_TagID MFC_Cmd MFC_WrTagMask MFC_WrTagUpdate'.split()
        for ch, name in enumerate(names, 16):
            self.assertEqual(decode_spu((0x10D << 21) | (ch << 7) | 3, 0), f'wrch {name},r3')
        self.assertEqual(decode_spu((0xD << 21) | (24 << 7) | 4, 0), 'rdch r4,MFC_RdTagStat')

    def test_embedded_spu_cli(self):
        blob = elf(32, '>', 23, bytes.fromhex('00001300'))
        data = bytes(elf()) + bytes(blob) * 2 + b'\x7fELF'
        offsets = [offset for offset, _ in embedded_spus(data)]
        self.assertEqual(offsets, [len(elf()), len(elf()) + len(blob)])
        with self.assertRaises(ValueError):
            spu_image(data, 0)
        with self.assertRaises(ValueError):
            list(spu_image(data, offsets[0]).disassemble(0x10000, 0x10008))
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / 'container'
            path.write_bytes(data)
            for args, expected in (
                (['--spu-list'], 'ELF offset 0x100'),
                (['--spu', hex(offsets[0]), '10000', '10004'], '00010000: stop 0x1300'),
            ):
                output = io.StringIO()
                with patch.object(sys, 'argv', ['tool', str(path), *args]), redirect_stdout(output):
                    main()
                self.assertIn(expected, output.getvalue())

    def test_ranges(self):
        img = Image(elf())
        self.assertEqual(len(list(img.disassemble(0x10000, 0x10010))), 4)
        for bounds in ((0, 4), (0x10000, 0x20000), (0x20000, 0x20004), (0x10004, 0x10000), (0x10001, 0x10004)):
            with self.subTest(bounds=bounds), self.assertRaises(ValueError):
                list(img.disassemble(*bounds))

    def test_annotations(self):
        img = Image(elf())
        self.assertIn('Blitz', list(img.disassemble(0x10000, 0x10010))[1])
        for middle in (0x38600000, 0x48000004):
            img = Image(elf(code=struct.pack('>3I', 0x3C600002, middle, 0x38630008)))
            self.assertNotIn('->', list(img.disassemble(0x10000, 0x1000C))[-1])

    def test_load_width(self):
        for load, width in ((0x80830000, 4), (0xE8830000, 8)):
            data = elf(code=struct.pack('>2I', 0x3C600002, load))
            data[512 : 512 + width] = (0x20008).to_bytes(width, 'big')
            self.assertIn('Blitz', list(Image(data).disassemble(0x10000, 0x10008))[1])

    def test_other_decoders(self):
        for bits, order, machine, code, mnemonic in (
            (32, '<', 3, b'\xc3', 'ret'),
            (64, '<', 62, b'\xc3', 'ret'),
            (64, '<', 183, bytes.fromhex('c0035fd6'), 'ret'),
            (32, '>', 20, bytes.fromhex('4e800020'), 'blr'),
        ):
            image = Image(elf(bits, order, machine, code))
            self.assertIn(mnemonic, list(image.disassemble(0x10000, 0x10000 + len(code)))[0])

    def test_rejected_inputs(self):
        for data in (b'SCE\0', elf()[:300], elf(machine=23)):
            with self.assertRaises(ValueError):
                list(Image(data).disassemble(0x10000, 0x10004))

    def test_discovery_cli(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / 'sample.elf'
            path.write_bytes(elf())
            for args, expected in (
                ([], 'PPC64'),
                (['--find', 'blitz'], '0x00020008'),
                (['--refs-to', '20008'], '0x00010004'),
                (['10000', '10008'], 'addi'),
            ):
                output = io.StringIO()
                with patch.object(sys, 'argv', ['tool', str(path), *args]), redirect_stdout(output):
                    main()
                self.assertIn(expected, output.getvalue())


if __name__ == '__main__':
    unittest.main()
