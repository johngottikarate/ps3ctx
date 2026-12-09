from contextlib import redirect_stdout
import gzip
import io
import json
import os
from pathlib import Path
import struct
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
import urllib.parse
import zlib

from ps3ctx import ird
from ps3ctx.index import cache_dir
from ps3ctx.log_cli import main


def query(*args):
    with redirect_stdout(io.StringIO()) as out:
        main([*args, '--json'])
    return json.loads(out.getvalue())


def record(name, extent, size, folder=False):
    """One ISO 9660 directory record."""
    body = struct.pack('<I', extent) + struct.pack('>I', extent) + struct.pack('<I', size) + struct.pack('>I', size)
    body += bytes(7) + bytes([2 if folder else 0, 0, 0]) + struct.pack('<H', 1) + struct.pack('>H', 1)
    body += bytes([len(name)]) + name
    data = bytes([0, 0]) + body  # length and extended attribute length come first
    if len(data) % 2:
        data += b'\0'
    return bytes([len(data)]) + data[1:]


def image(joliet, extra=()):
    """A tiny disc header: PS3_GAME/USRDIR/w.000 and w.001 (and extra (name, size) files there), with Joliet (long)
    names or primary ones (;1)."""
    S = ird.SECTOR

    def name(text, folder=False):
        return text.encode('utf-16-be') if joliet else (text if folder else text + ';1').encode('ascii')

    def directory(own, parent, children):
        data = record(b'\0', own, S, True) + record(b'\1', parent, S, True) + b''.join(children)
        return data.ljust(S, b'\0')

    root, game, usrdir = 18, 19, 20
    sectors = {
        root: directory(root, root, [record(name('PS3_GAME', True), game, S, True)]),
        game: directory(
            game, root, [record(name('PARAM.SFO'), 30, 100), record(name('USRDIR', True), usrdir, S, True)]
        ),
        usrdir: directory(
            usrdir,
            game,
            [record(name('w.000'), 31, 10), record(name('w.001'), 32, 10)]
            + [record(name(n), 33 + i, size) for i, (n, size) in enumerate(extra)],
        ),
    }
    desc = bytearray(S)
    desc[0] = 2 if joliet else 1
    desc[1:6] = b'CD001'
    if joliet:
        desc[88:91] = b'%/E'
    desc[156:190] = record(b'\0', root, S, True)
    end = bytearray(S)
    end[0], end[1:6] = 255, b'CD001'
    data = bytearray(S * 21)
    data[16 * S : 17 * S] = desc
    data[17 * S : 18 * S] = end
    for sector, block in sectors.items():
        data[sector * S : (sector + 1) * S] = block
    return bytes(data)


def ird_file(header, serial='BLUS00001'):
    title = b'Some Game'
    data = b'3IRD' + bytes([9]) + serial.encode() + bytes([len(title)]) + title + b'4.00' + b'01.00' + b'01.00'
    packed = gzip.compress(header)
    data += struct.pack('<i', len(packed)) + packed + b'rest of the IRD'
    return data + struct.pack('<I', zlib.crc32(data))


class IrdTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name)
        env = patch.dict(os.environ, LOCALAPPDATA=temp.name, APPDATA=temp.name, PS3CTX_ONLINE='1')
        env.start()
        self.addCleanup(env.stop)
        cache_dir().mkdir()
        fs = '{PPU[0x1000027] Thread (Loader) [0x15f01ee4]} sys_fs: '
        disc = '/dev_bdvd/PS3_GAME/USRDIR/'
        log = self.path / 'game.txt'
        log.write_text(
            '\n'.join(
                [
                    '·! 0:00:00.400000 SYS: Title: Some Game',
                    '·! 0:00:00.400001 SYS: Serial: BLUS00001',
                    f"·E 0:00:01.000000 {fs}'sys_fs_stat' failed with 0x80010006 : CELL_ENOENT, “{disc}w.001” [1]",
                    f"·E 0:00:01.000100 {fs}'sys_fs_open' failed with 0x80010006 : CELL_ENOENT, “{disc}optional.cfg” [1]",
                    f"·E 0:00:01.000200 {fs}'sys_fs_open' failed with 0x8001002c : CELL_EBUSY, “{disc}w.000” [1]",
                ]
            ),
            encoding='utf-8',
        )
        query('log', 'index', str(log))
        self.urls = []

    def fake(self, irds):
        catalogue = {'BLUS00001': [{'title': 'Some Game', 'game-ver': v, 'link': f'site/{v}.ird'} for v in irds]}

        def urlopen(request, timeout):
            self.urls.append(request.full_url)
            if request.full_url == ird.LIST:
                return io.BytesIO(json.dumps(catalogue).encode())
            version = urllib.parse.unquote(request.full_url.rsplit('/', 1)[-1])[: -len('.ird')]
            return io.BytesIO(irds[version])

        return patch('ps3ctx.ird.urllib.request.urlopen', urlopen)

    def test_a_file_the_disc_has_but_the_dump_lacks(self):
        for joliet in (True, False):
            with self.subTest(joliet=joliet):
                for cached in cache_dir().glob('ird-*'):
                    cached.unlink()
                self.urls = []
                # Two IRDs of the same version: one is read. A gzipped IRD is read too.
                irds = {'01.00': gzip.compress(ird_file(image(joliet)))}
                with self.fake(irds):
                    out = query('disc')
                header = out['header']
                self.assertEqual(header['disc_files'], 3)
                self.assertEqual((header['failed_lookups'], header['missing_from_dump'], header['not_on_disc']), (2, 1, 1))
                self.assertEqual([r['path'] for r in out['results']], ['/dev_bdvd/PS3_GAME/USRDIR/w.001'])
                self.assertEqual(out['results'][0]['line'], 3)
                self.assertIn('The disc has 1 file(s) or folder(s) the game could not find in this dump', header['verdict'])
                self.assertEqual(self.urls, [ird.LIST, ird.FILES + 'site/01.00.ird'])
                with self.fake(irds):
                    query('disc')
                self.assertEqual(len(self.urls), 2)  # the list for a day, the IRD for good

    def test_nothing_missing_when_the_disc_lacks_it_too(self):
        header_only = image(True).replace('w.001'.encode('utf-16-be'), 'w.002'.encode('utf-16-be'))
        with self.fake({'01.00': ird_file(header_only)}):
            header = query('disc')['header']
        self.assertEqual(header['missing_from_dump'], 0)
        self.assertIn('also absent from the disc', header['verdict'])

    def test_sizes_case_on_an_iso_and_names_ending_in_a_dot(self):
        fs = '{PPU[0x1000000] Thread (main_thread) [0x15f02090]} sys_fs: '

        def opened(path, size):
            return (
                f"·W 0:00:02.000000 {fs}sys_fs_open(): fd=3, Regular file, '/dev_bdvd/PS3_GAME/{path}', Mode: 0x0, "
                f'Flags: 0x0, Pos/Size: 0/{size} (0x0/{size:#x}), Read/Written: 0/0 (0x0/0x0)'
            )

        miss = '/dev_bdvd/PS3_GAME/usrdir/w.001'
        log = self.path / 'iso.txt'
        log.write_text(
            '\n'.join(
                [
                    '·! 0:00:00.400000 SYS: Serial: BLUS00001',
                    '·! 0:00:00.400001 SYS: Booting application from command line: C:\\games\\Some Game.iso',
                    opened('USRDIR/w.000', 10),
                    opened('PARAM.SFO', 50),
                    opened('USRDIR/noext', 7),
                    f"·E 0:00:03.000000 {fs}'sys_fs_stat' failed with 0x80010006 : CELL_ENOENT, “{miss}” [1]",
                ]
            ),
            encoding='utf-8',
        )
        query('log', 'index', str(log))
        # The Joliet name keeps the dot of a name without an extension, as on Saints Row 2's disc.
        with self.fake({'01.00': ird_file(image(True, extra=[('noext.', 7)]))}):
            out = query('disc')
        header = out['header']
        self.assertEqual((header['opened'], header['size_same'], header['size_differs']), (3, 2, 1))
        differs = [r for r in out['results'] if r['type'] == 'size-differs']
        self.assertEqual(
            [(r['path'], r['size_in_dump'], r['size_on_disc'], r['line']) for r in differs],
            [('/dev_bdvd/PS3_GAME/PARAM.SFO', 50, [100], 4)],
        )
        self.assertIn('is 50 bytes here, 100 bytes on the disc [line 4]', header['verdict'])
        self.assertIn('was cut short, padded or replaced', header['verdict'])
        # From an ISO, RPCS3 matches names by their exact case: usrdir/w.001 against USRDIR/w.001 is no missing file.
        self.assertEqual((header['missing_from_dump'], header['case_only']), (0, 1))
        self.assertIn('(the disc has PS3_GAME/USRDIR/w.001) [line 6]', header['case_note'])

    def test_a_damaged_ird_and_no_ird_and_offline(self):
        broken = bytearray(ird_file(image(True)))
        broken[-1] ^= 1
        with self.fake({'01.00': bytes(broken)}):
            header = query('disc')['header']
        self.assertIn('could be read', header['verdict'])
        self.assertIn('checksum', header['irds_read'][0]['error'])
        for cached in cache_dir().glob('ird-*'):
            cached.unlink()
        with self.fake({}):
            header = query('disc')['header']
        self.assertIn('has no IRD for BLUS00001', header['verdict'])
        os.environ['PS3CTX_ONLINE'] = '0'
        self.urls = []
        with self.fake({}), redirect_stdout(io.StringIO()), patch('sys.stderr', io.StringIO()) as err:
            with self.assertRaises(SystemExit):
                main(['disc'])
        self.assertIn('skipped: needs --online', err.getvalue())
        self.assertEqual(self.urls, [])


if __name__ == '__main__':
    unittest.main()
