# SPDX-License-Identifier: GPL-2.0-only
from contextlib import redirect_stdout
import io
import json
import os
from pathlib import Path, PureWindowsPath
from queue import Queue
import socket
from tempfile import TemporaryDirectory
from threading import Thread
import unittest
from unittest.mock import Mock, patch

from ps3ctx import log_cli, snap, snap_cdb, snap_cli, snap_gdb
from ps3ctx.tests.test_logs import SAMPLE

DUMP = Path(__file__).with_name('snaps') / 'cdb.txt'


def invoke(command, *args):
    with redirect_stdout(io.StringIO()) as out:
        command([*args, '--json'])
    return json.loads(out.getvalue())


class SnapshotTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.temp = Path(tmp.name)
        env = patch.dict(os.environ, LOCALAPPDATA=tmp.name)
        env.start()
        self.addCleanup(env.stop)

    def test_cdb_classification_and_privacy(self):
        pid, _, threads = snap_cdb.parse_dump(DUMP.read_text())
        self.assertEqual(pid, 0x20)
        for thread in threads:
            snap.classify(thread)
        self.assertEqual(
            [t['state'] for t in threads],
            [
                'parked',
                'lock-wait',
                'lock-wait',
                'idle:sys_cond_wait',
                'interrupt-idle',
                'exited',
                'running',
                'host-wait',
            ],
        )
        self.assertEqual(threads[0]['hle'], 'cellAudioPortOpen')
        self.assertEqual(threads[1]['lock_user'], 'lock_audio')
        self.assertEqual(threads[2]['lock_user'], 'count_port_buffer_tags')
        self.assertEqual(threads[3]['syscall'], 'sys_cond_wait')
        self.assertEqual(threads[3]['chain'], ['sys_cond_wait', '[guest code]'])
        self.assertEqual(threads[3]['frames'][-1]['function'], '[guest code]')
        data = DUMP.read_text().replace(r'C:\src', str(PureWindowsPath('C:/', 'Users', 'FictionalProfile')))
        path = self.temp / 'synthetic.txt'
        path.write_text(data)
        report = invoke(snap_cli.main, 'stuck', '--stacks', str(path), '--log', str(SAMPLE), '--at', '23:59:20')
        encoded = json.dumps(report)
        self.assertIn('Emu/Cell/Modules/cellAudio.cpp', encoded)
        self.assertNotIn('FictionalProfile', encoded)
        self.assertEqual(len(report['matches']), 1)
        self.assertEqual(report['counts']['host_wait'], 1)
        self.assertFalse(any(t['state'] == 'host-wait' for t in report['threads']))
        timeline = invoke(log_cli.main, 'timeline', '--type', 'snapshot', '--around', 'snapshot', '1s')
        self.assertEqual(timeline['results'][0]['wall'], '2026-04-01T23:59:20.000')
        listing = invoke(snap_cli.main, 'snap', 'list')
        self.assertEqual(listing[0]['id'], report['id'])
        detail = invoke(snap_cli.main, 'snap', 'show', report['id'][:8], '--thread', '0x101')
        self.assertEqual(detail['threads'][0]['name'], 'toy_mixer')
        # The report says what its states mean and how to see a thread's frames.
        with redirect_stdout(io.StringIO()) as out:
            snap_cli.main(['stuck', '--stacks', str(path), '--log', str(SAMPLE), '--at', '23:59:20'])
        text = out.getvalue()
        self.assertIn('States: parked = stopped in ppu_thread::cpu_wait', text)
        self.assertIn(f"Snapshot {report['id'][:8]}: snapshots with that id and a thread", text)
        # Shown whole, a snapshot lists the stopped PPU threads before the host threads.
        shown = invoke(snap_cli.main, 'snap', 'show', report['id'][:8])['threads']
        ranks = [snap_cli.stop_rank(t) for t in shown]
        self.assertEqual(ranks, sorted(ranks))
        self.assertTrue(shown[0]['ppu_id'])
        self.assertFalse(shown[-1]['ppu_id'])

    def test_near_miss(self):
        modified = DUMP.read_text().replace('cellAudioPortOpen', 'sys_cond_wait').replace('allocate_port', 'toy_wait')
        path = self.temp / 'synthetic.txt'
        path.write_text(modified)
        report = invoke(snap_cli.main, 'stuck', '--stacks', str(path), '--at', '18:38')
        self.assertEqual(report['threads'][0]['state'], 'parked')
        self.assertEqual(report['matches'], [])

    def test_fixed_cdb_command_and_pid_selection(self):
        expected = ['cdbX64.exe', '-pv', '-p', '13', '-y', 'symbols', '-lines', '-c', '.time; ~*k 60; qd']
        self.assertEqual(snap_cdb.argv('cdbX64.exe', 13, 'symbols'), expected)
        self.assertEqual(snap_cdb.argv('cdbX64.exe', 13, 'symbols', True)[-1], '.symopt+0x40; ' + expected[-1])
        with patch.object(
            snap_cdb,
            'process_list',
            return_value=[
                {'ProcessId': 13, 'ExecutablePath': 'bin/rpcs3.exe'},
                {'ProcessId': 14, 'ExecutablePath': 'copy/rpcs3.exe'},
            ],
        ):
            with self.assertRaisesRegex(ValueError, 'exactly one'):
                snap_cdb.find_process('auto')
            self.assertEqual(snap_cdb.find_process('13'), (13, Path('bin/rpcs3.exe')))
            with self.assertRaises(ValueError):
                snap_cdb.find_process('15')

    def test_cdb_symbol_mismatch_requires_opt_in(self):
        exe = self.temp / 'rpcs3.exe'
        exe.write_bytes(b'fixture')
        snap.cache_dir().mkdir()
        (snap.cache_dir() / 'snapshot-config.json').write_text(json.dumps({'pdb_dir': str(self.temp)}))
        with (
            patch.object(snap_cdb, 'find_process', return_value=(13, exe)),
            patch.object(snap_cdb, 'codeview', return_value=('one', 1)),
            patch.object(snap_cdb, 'pdb_identity', return_value=('two', 1)),
            patch.object(snap_cdb.subprocess, 'run', return_value=Mock(returncode=0, stdout=b'dump')) as run,
        ):
            with self.assertRaisesRegex(ValueError, 'GUID/age differ'):
                snap_cdb.capture('13', False)
            run.assert_not_called()
            raw, _, mismatch, symbols = snap_cdb.capture('13', True)
            self.assertEqual(raw, b'dump')
            self.assertTrue(mismatch)
            self.assertEqual(symbols, '%LOCALAPPDATA%/.')
            self.assertEqual(run.call_args.args[0][1:8], ['-pv', '-p', '13', '-y', str(self.temp), '-lines', '-c'])
            self.assertTrue(run.call_args.args[0][-1].startswith('.symopt+0x40; '))

    def test_gdb_packet_guard(self):
        sock = Mock()
        client = snap_gdb.Client(sock, Mock())
        for packet in ('vCont', 'M10,1:00', 'P1=0', 'c', 's', '!', 'Hg1#00', 'D'):
            with self.assertRaisesRegex(ValueError, 'allow-list'):
                client.send(packet)
        sock.sendall.assert_not_called()

    def test_gdb_fake_server(self):
        responses = [('qSupported', 'PacketSize=1200'), ('qfThreadInfo', 'm0000000000000100,0000000000000101l')]
        for tid, offset in [(0x100, 0), (0x101, 1)]:
            responses.append((f'Hg{tid:x}', 'OK'))
            responses.extend(
                (f'p{n:x}', f'{value + offset:016x}')
                for n, value in [(1, 0x8000), (2, 0x9000), (64, 0x10000), (67, 0x10004)]
            )
        result = Queue()
        with socket.socket() as listener:
            listener.bind(('127.0.0.1', 0))
            listener.listen()
            listener.settimeout(4)

            def serve():
                try:
                    connection, _ = listener.accept()
                    with connection, connection.makefile('rb') as stream:
                        connection.settimeout(4)
                        for cmd, reply in responses:
                            payload = cmd.encode()
                            packet = b'$' + payload + b'#' + snap_gdb.checksum(payload)
                            self.assertEqual(stream.read(len(packet)), packet)
                            wire = reply.encode()
                            connection.sendall(b'+$' + wire + b'#' + snap_gdb.checksum(wire))
                            self.assertEqual(stream.read(1), b'+')
                        self.assertEqual(stream.read(1), b'')
                    result.put(None)
                except (OSError, AssertionError) as exc:
                    result.put(exc)

            worker = Thread(target=serve, daemon=True)
            worker.start()
            try:
                registers = snap_gdb.capture(f'127.0.0.1:{listener.getsockname()[1]}')
            finally:
                worker.join(timeout=5)
            error = result.get(timeout=1)
            if error:
                raise error
        self.assertEqual(registers['0x100'], dict(r1=0x8000, r2=0x9000, cia=0x10000, lr=0x10004))
        self.assertEqual(registers['0x101']['lr'], 0x10005)
