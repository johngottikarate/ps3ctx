# SPDX-License-Identifier: GPL-2.0-only
"""End-to-end index tests with generated, file-backed PPU and SPU images."""

from contextlib import redirect_stdout
import io
import json
import os
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch

from ps3ctx.cli import main
from ps3ctx.generate_nids import nid
from ps3ctx.index import connect
from ps3ctx.tests.test_ps3_disasm import elf


def fixture():
    text, data = 0x10000, 0x20000
    image = bytearray(0x600)
    image[:7] = b'\x7fELF\x02\x02\x01'
    struct.pack_into('>HHIQQQIHHHHHH', image, 16, 2, 21, 1, data, 64, 0, 0, 64, 56, 3, 0, 0, 0)
    for i, (kind, flags, off, va, size) in enumerate(
        ((1, 5, 0x100, text, 0x48), (1, 6, 0x200, data, 0x400), (0x60000002, 4, 0x220, data + 0x20, 40))
    ):
        struct.pack_into('>II6Q', image, 64 + i * 56, kind, flags, off, va, va, size, size, 4)
    struct.pack_into('>7I', image, 0x100, 0x48000041, 0x48000041, 0x80620000, 0x3C800002, 0x60840180, 0x4E800020, 0)
    struct.pack_into('>2I', image, 0x140, 0x4E800020, 0x4E800020)
    struct.pack_into('>II', image, 0x200, text, data + 0x100)
    struct.pack_into('>8I', image, 0x220, 40, 0x1B434CEC, 1, 0, 0, 0, data + 0x60, data + 0x8C)
    struct.pack_into('>BBHHH', image, 0x260, 44, 0, 1, 0, 2)
    struct.pack_into('>III', image, 0x270, data + 0xA0, data + 0xC0, data + 0xD0)
    image[0x2A0:0x2AA] = b'cellAudio\0'
    struct.pack_into('>II', image, 0x2C0, nid('cellAudioPortOpen'), 0x12345678)
    struct.pack_into('>II', image, 0x2D0, text + 0x40, text + 0x44)
    struct.pack_into('>I', image, 0x300, data + 0x181)
    image[0x380:0x387] = b'planet\0'
    return image + elf(32, '>', 23, struct.pack('>II', (0xD << 21) | (24 << 7), 0x1300))


def cli(*args):
    buf = io.StringIO()
    with patch.object(sys, 'argv', ['ps3ctx', *args, '--json']), redirect_stdout(buf):
        main()
    return json.loads(buf.getvalue())['results']


class IndexTests(unittest.TestCase):
    def test_nids(self):
        # Function constants in RPCS3 ee50b804, PPUFunction.cpp.
        for name, value in [('strcpy', 0x04A183FC), ('memcpy', 0x831D70A5), ('fclose', 0xE1BD3587)]:
            self.assertEqual(nid(name), value)

    def test_structure_fields(self):
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, LOCALAPPDATA=tmp):
            data = fixture()
            # The second contiguous descriptor supplies a different TOC.
            struct.pack_into('>II', data, 0x208, 0x10008, 0x20108)
            struct.pack_into('>I', data, 0x308, 0x20140)
            struct.pack_into('>II', data, 0x350, 0x20180, 0x20190)
            data[0x390:0x396] = b'other\0'
            struct.pack_into(
                '>10I',
                data,
                0x108,
                0x81220000,  # lwz r9,0(r2)
                0x80690010,  # lwz r3,16(r9)
                0x7D3E4B78,  # mr r30,r9
                0x4800002D,  # bl to 0x10040
                0x80690010,  # volatile base lost
                0x3BDE000C,  # addi r30,r30,12
                0x63DE0004,  # ori r30,r30,4
                0x807E0004,  # lwz r3,4(r30)
                0x3BC00000,  # li r30,0
                0x807E0010,
            )  # overwritten base lost
            path = Path(tmp) / 'generated'
            path.write_bytes(data)
            cli('index', str(path))
            rows = cli('xrefs', '20180')
            refs = [(r['pc'], r['function']) for r in rows if r['kind'] == 'toc+disp']
            self.assertEqual(refs, [('0x1000c', '0x10008'), ('0x10024', '0x10008')])
            self.assertEqual(cli('strings', 'planet')[0]['string'], '<redacted: key-like>')
            self.assertEqual(cli('strings', 'planet', '--show-secrets')[0]['string'], 'planet')
            self.assertTrue(all(r['string'] == '<redacted: key-like>' for r in rows))

    def test_toc_read_survives_mflr_and_second_toc_is_reported(self):
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, LOCALAPPDATA=tmp):
            data = fixture()
            # Function 0x10008 has its own descriptor with a second TOC (0x20108).
            struct.pack_into('>II', data, 0x208, 0x10008, 0x20108)
            struct.pack_into('>I', data, 0x308, 0x20140)
            struct.pack_into('>II', data, 0x350, 0x20180, 0x20190)
            data[0x390:0x396] = b'other\0'
            struct.pack_into(
                '>7I',
                data,
                0x108,
                0x81220000,  # lwz r9,0(r2)
                0x7C0802A6,  # mflr r0
                0x7C032000,  # cmpw r3,r4
                0x7D800026,  # mfcr r12
                0x80690010,  # lwz r3,16(r9): still the TOC pointer
                0x7D2802A6,  # mflr r9
                0x80690010,  # base overwritten: no ref
            )
            path = Path(tmp) / 'generated'
            path.write_bytes(data)
            header = cli('index', str(path))
            self.assertIn(
                {'toc': '0x20100', 'method': 'entry descriptor', 'other_tocs': '0x20108'},
                [{k: r[k] for k in ('toc', 'method', 'other_tocs') if k in r} for r in header],
            )
            rows = cli('xrefs', '20180')
            refs = [(r['pc'], r['function']) for r in rows if r['kind'] == 'toc+disp']
            self.assertEqual(refs, [('0x10018', '0x10008')])

    def test_toc_pointer_into_bss(self):
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, LOCALAPPDATA=tmp):
            data = fixture()
            struct.pack_into('>Q', data, 64 + 56 + 40, 0x1000)  # data segment memory size: .bss up to 0x21000
            struct.pack_into('>I', data, 0x304, 0x20800)  # TOC slot 0x20104 points into .bss
            struct.pack_into(
                '>3I',
                data,
                0x108,
                0x81220004,  # lwz r9,4(r2)
                0x7C0802A6,  # mflr r0
                0x80690000,  # lwz r3,0(r9)
            )
            path = Path(tmp) / 'generated'
            path.write_bytes(data)
            cli('index', str(path))
            refs = [(r['pc'], r['kind']) for r in cli('xrefs', '20800')]
            self.assertEqual(refs, [('0x10010', 'toc+disp')])

    def test_pair_store_and_branch_boundary(self):
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, LOCALAPPDATA=tmp):
            data = fixture()
            struct.pack_into(
                '>6I',
                data,
                0x100,
                0x3D200002,  # lis r9,2
                0x39290100,  # addi r9,r9,256
                0x90690050,  # stw r3,80(r9)
                0x41820008,  # beq to join
                0x39290100,  # path-specific address
                0x90690050,
            )
            path = Path(tmp) / 'generated'
            path.write_bytes(data)
            cli('index', str(path))
            rows = cli('xrefs', '20150')
            self.assertEqual([(r['pc'], r['kind']) for r in rows], [('0x10008', 'pair+disp')])
            self.assertEqual(cli('xrefs', '20250'), [])

    def test_commands(self):
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, LOCALAPPDATA=tmp):
            path = Path(tmp) / 'generated'
            path.write_bytes(fixture())
            summary = cli('index', str(path))
            self.assertEqual(summary[1]['method'], 'entry descriptor')
            self.assertEqual(cli('index', str(path)), summary)
            rows = cli('imports', 'cellAudio')
            self.assertEqual({r['function'] for r in rows}, {'cellAudioPortOpen', 'cellAudio:0x12345678'})
            self.assertEqual([r['calls'] for r in rows], [1, 1])
            at = cli('at', '10000')
            line = next(r for r in at if r.get('marker') == '>')
            self.assertIn('cellAudioPortOpen', line['annotation'])
            stubs = {r['function']: r['stub'] for r in rows}
            self.assertIn(
                {'source': 'elf', 'import_stub': 'cellAudio.cellAudioPortOpen', 'name_source': '[nid]'},
                cli('at', stubs['cellAudioPortOpen'][2:]),
            )
            self.assertIn(
                {'source': 'elf', 'import_stub': 'cellAudio:0x12345678', 'name_source': ''},
                cli('at', stubs['cellAudio:0x12345678'][2:]),
            )
            self.assertFalse(any('import_stub' in r for r in at))
            fn = cli('fn', '10008')
            self.assertEqual(fn[1]['start_source'], 'opd')
            self.assertEqual(fn[1]['end'], '0x10018')
            self.assertEqual(sum(r.get('kind') == 'call' for r in fn), 2)
            self.assertEqual(cli('strings', 'LAN')[0]['va'], '0x20180')
            self.assertEqual({r['kind'] for r in cli('xrefs', 'planet')}, {'data', 'toc', 'pair'})
            self.assertEqual(cli('xrefs', '20181')[0]['kind'], 'toc')
            self.assertEqual(cli('xrefs', 'cellAudioPortOpen')[0]['pc'], '0x10000')
            self.assertEqual(cli('spu', 'list')[0]['offset'], '0x600')
            self.assertIn('MFC_RdTagStat', cli('spu', 'at', '600', '10000')[0]['instruction'])
            db = connect()
            try:
                self.assertEqual(db.execute('SELECT channel FROM channels').fetchone()[0], 'MFC_RdTagStat')
                self.assertEqual(db.execute('SELECT count(*) FROM spu_functions').fetchone()[0], 1)
            finally:
                db.close()
            other = fixture()
            struct.pack_into('>Q', other, 24, 0)
            path.write_bytes(other)
            self.assertEqual(cli('index', str(path))[1]['method'], 'guess_toc')
