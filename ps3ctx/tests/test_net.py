# SPDX-License-Identifier: GPL-2.0-only
"""Synthetic transport captures. Addresses and payloads are fixture values."""

from contextlib import closing, redirect_stdout
from datetime import datetime
import io
import ipaddress
import json
import os
from pathlib import Path
import struct
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from ps3ctx import cli, net_events, pcap
from ps3ctx.log_cli import Mask

GUEST = '192.0.2.7'
HOST = '198.51.100.9'
EPOCH = net_events.local_tick(datetime(2026, 4, 1, 12))


def payload(size, seq, kind=1):
    header = struct.pack('>H4BI', size - 2, 0x65, 1, 1, kind, seq)
    return (header + bytes.fromhex('de ad be ef') * size)[:size]


def ipv4(data, reverse=False, ident=0):
    src, dst = (HOST, GUEST) if reverse else (GUEST, HOST)
    addr = ipaddress.IPv4Address(src).packed + ipaddress.IPv4Address(dst).packed
    ip = struct.pack('>BBHHHBBH', 0x45, 0, len(data) + 28, ident, 0, 64, 17, 0) + addr
    udp = struct.pack('>HHHH', 3659, 3659, len(data) + 8, 0)
    return ip + udp + data


def block(kind, body, order='<'):
    data = body + bytes(-len(body) % 4)
    size = len(data) + 12
    return struct.pack(order + 'II', kind, size) + data + struct.pack(order + 'I', size)


def pcapng(rows):
    section = block(0x0A0D0D0A, struct.pack('<IHHq', 0x1A2B3C4D, 1, 0, -1))
    interfaces = b''.join(
        block(1, struct.pack('<HHIHHB', link, 0, 65535, 9, 1, res)) for link, res in ((1, 6), (101, 9))
    )
    chunks = [section, interfaces]
    for t, data, reverse, *ident in rows:
        raw = ipv4(data, reverse, *ident)
        for iface, delay in ((0, 0), (1, 1_000_000), (0, 2_000_000)):
            stamp = (EPOCH + t + delay) // (1000 if iface == 0 else 1)
            frame = b'\0' * 12 + b'\x08\x00' + raw if iface == 0 else raw
            chunks.append(
                block(6, struct.pack('<5I', iface, stamp >> 32, stamp & 0xFFFFFFFF, len(frame), len(frame)) + frame)
            )
    return b''.join(chunks)


def classic(order, nano=False):
    frame = ipv4(payload(39, 1234))
    magic = 0xA1B23C4D if nano else 0xA1B2C3D4
    frac = 123_456_789 if nano else 123_456
    return (
        struct.pack(order + 'IHH4I', magic, 2, 4, 0, 0, 65535, 101)
        + struct.pack(order + '4I', EPOCH // 10**9, frac, len(frame), len(frame))
        + frame
    )


def call(*args):
    with patch('sys.argv', ['ps3ctx', *args, '--json']), redirect_stdout(io.StringIO()) as out:
        cli.main()
    return json.loads(out.getvalue())


class CaptureTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.temp = Path(tmp.name)
        env = patch.dict(os.environ, LOCALAPPDATA=tmp.name)
        env.start()
        self.addCleanup(env.stop)

    def fixture(self):
        rows = []
        for seq in range(141):
            t = seq * 100_000_000
            if 60 < seq < 65:
                continue
            rows.append((t, payload(39, min(seq, 130)), False))
        rows.append((14_100_000_000, payload(23, 0, 5), False))
        for seq in range(192):
            rows.append((seq * 100_000_000, payload(39, seq), True))
        rows.sort()
        path = self.temp / 'synthetic.pcapng'
        path.write_bytes(pcapng(rows))
        return path, len(rows)

    def test_capture_events_and_privacy(self):
        path, count = self.fixture()
        root = net_events.cache_dir()
        root.mkdir()
        (root / 'roles.json').write_text(json.dumps({HOST: 'host'}))
        index = call('net', 'index', str(path))
        self.assertEqual(
            (index['header']['interfaces'], index['header']['raw'], index['header']['unique']), (2, count * 3, count)
        )
        self.assertIn('<ip#1>:3659 → host:3659', [r['direction'] for r in index['results']])
        gaps = call('net', 'gaps', '--min', '.4')['results']
        self.assertEqual([(r['type'], r['seconds']) for r in gaps], [('net-gap', 0.5)])
        sequence = next(
            r for r in call('net', 'seq')['results'] if r['direction'].startswith('<ip#1>') and r['offset'] == 6
        )
        self.assertEqual((sequence['width'], sequence['highest'], sequence['elapsed']), (4, 130, 13))
        changes = call('net', 'changes')['results']
        self.assertTrue(any(r['type'] == 'net-new-kind' and r['length'] == 23 and r['kind'] == 5 for r in changes))
        self.assertTrue(any(r['type'] == 'net-last-steady' and r['elapsed'] == 14 for r in changes))
        self.assertTrue(any(r['type'] == 'net-stop' and r.get('reverse_seconds') == 5 for r in changes))
        summary = call('net', 'summary')
        encoded = json.dumps(summary)
        for private in (GUEST, HOST, 'de ad be ef', 'preview', 'source_path'):
            self.assertNotIn(private, encoded)
        preview = call('net', 'changes', '--show-payload', '14')['results']
        self.assertTrue(any('de ad be ef' in r.get('preview', '') for r in preview))
        self.assertTrue(all(len(bytes.fromhex(r['preview'])) <= 14 for r in preview if 'preview' in r))
        with closing(net_events.connect()) as db:
            self.assertEqual(db.execute('SELECT MAX(length(header)) FROM packets').fetchone()[0], 6)
            self.assertEqual(db.execute('SELECT MAX(length(digest)) FROM packets').fetchone()[0], 32)
            self.assertEqual(
                db.execute('SELECT MAX(value) FROM packet_sequences WHERE width=4 AND offset=6').fetchone()[0], 191
            )

    def test_repeated_sends_are_not_capture_copies(self):
        # The same payload sent twice 0.05 ms apart, each recorded three times by the capture.
        rows = [
            (0, payload(39, 7), False, 100),
            (50_000, payload(39, 7), False, 101),
            (1_000_000_000, payload(39, 8), False, 102),
        ]
        path = self.temp / 'repeats.pcapng'
        path.write_bytes(pcapng(rows))
        header = call('net', 'index', str(path))['header']
        self.assertEqual((header['raw'], header['unique'], header['copies']), (9, 3, '3x3'))

    def test_forward_slash_profile_paths_are_masked(self):
        mask = Mask(self.temp)
        for value in (
            "Image file `C:/Users/someone/work/a.png' missing",
            r'C:\Users\someone\a.txt',
            'Disc: /home/someone/games/X/',
            "Path: '/Users/someone/x.iso'",
        ):
            self.assertNotIn('someone', mask.text(value))
            self.assertIn('<redacted>', mask.text(value))

    def test_capture_log_join(self):
        path, _ = self.fixture()
        log = self.temp / 'synthetic.txt'
        log.write_text(
            'Current Time: 2026-04-01T12:00:00\n·E 0:00:14.050 SYS: Test error\n·! 0:00:20 SYS: Process quit\n',
            encoding='utf-8',
        )
        call('log', 'index', str(log))
        out = call('timeline', '--net', str(path), '--from', '14', '--to', '15')
        self.assertIn('±1 s', out['header']['clock_precision'])
        self.assertTrue(any(r['type'] == 'error' for r in out['results']))
        self.assertTrue(any(r['type'] == 'net-new-kind' and abs(r['gtime'] - 14.1) < 0.000001 for r in out['results']))
        anchored = call('timeline', '--net', str(path), '--anchor', '0=12:00:01', '--type', 'net-new-kind')
        self.assertNotIn('clock_precision', anchored['header'])
        self.assertAlmostEqual(anchored['results'][0]['gtime'], 13.1)

    def test_etl_conversion(self):
        path = self.temp / 'synthetic.etl'
        path.write_bytes(b'synthetic ETL placeholder')

        def converted(argv, **options):
            self.assertEqual(argv[:4], ['pktmon', 'etl2pcap', str(path), '--out'])
            Path(argv[4]).write_bytes(classic('<'))
            return net_events.subprocess.CompletedProcess(argv, 0)

        with patch.object(net_events.subprocess, 'run', side_effect=converted) as convert:
            result = call('net', 'index', str(path))
            self.assertEqual(result['header']['conversion'], 'pktmon etl2pcap')
            self.assertEqual(result['header']['unique'], 1)
            call('net', 'index', str(path))
            self.assertEqual(convert.call_count, 1)

    def test_classic_precision_and_interface_clocks(self):
        for order in ('<', '>'):
            for nano in (False, True):
                reader = pcap.Reader(io.BytesIO(classic(order, nano)))
                records = list(reader)
                self.assertEqual(reader.format, 'pcap')
                self.assertEqual(records[0].tick - EPOCH, 123_456_789 if nano else 123_456_000)
                decoded = pcap.transport(records[0])
                self.assertEqual(decoded.payload, payload(39, 1234))
        records = list(pcap.Reader(io.BytesIO(pcapng([(0, payload(39, 1), False)]))))
        self.assertEqual([r.tick - EPOCH for r in records], [0, 1_000_000, 2_000_000])
        self.assertEqual({pcap.transport(r).payload for r in records}, {payload(39, 1)})
