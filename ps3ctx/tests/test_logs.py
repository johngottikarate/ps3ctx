# SPDX-License-Identifier: GPL-2.0-only
from contextlib import redirect_stderr, redirect_stdout, closing
import io
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from ps3ctx import kernel
from ps3ctx.index import build, cache_dir
from ps3ctx.log_cli import main
from ps3ctx.log_events import stamp
from ps3ctx.logs import open_log, parse
from ps3ctx.tests.test_index import fixture

SAMPLE = Path(__file__).with_name('logs') / 'session.txt'


def query(*args):
    with redirect_stdout(io.StringIO()) as out:
        main([*args, '--json'])
    return json.loads(out.getvalue())


class LogTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name)
        env = patch.dict(os.environ, LOCALAPPDATA=temp.name)
        env.start()
        self.addCleanup(env.stop)
        cache_dir().mkdir()
        (cache_dir() / 'roles.json').write_text(json.dumps({'192.0.2.1': 'host'}))
        (cache_dir() / 'redact.txt').write_text('ToyPilot\n')

    def test_fields_and_events(self):
        h = query('log', 'index', str(SAMPLE))['header']
        self.assertEqual((h['start'], h['PPU Threads'], h['gpu']), ('2026-04-01T23:59:00', '2', 'Test GPU'))
        rows = query('timeline', '--full')['results']
        by = lambda kind: [r for r in rows if r['type'] == kind]
        self.assertEqual([r['fields']['resolved'] for r in by('dns')], [True, False])
        net = by('connect')
        self.assertEqual([r['fields']['outcome'] for r in net], ['EINPROGRESS then success', 'dns-hook', 'no answer'])
        self.assertEqual([r['fields']['peer'] for r in net], ['<host>', '<host>', '<ip#1>'])
        self.assertAlmostEqual(net[-1]['fields']['seconds'], 20)
        self.assertEqual(by('teardown')[0]['fields']['sockets'], [8, 9, 10])
        self.assertEqual([r['fields'].get('flag') for r in by('rate')], [None, '', 'zero'])
        self.assertTrue(by('rate')[-1]['fields']['reset'])
        self.assertEqual(len(by('gpu')), 2)
        self.assertEqual(len(by('exit')), 3)
        errors = by('error')
        self.assertTrue(any('<redacted>' in r['summary'] and r['fields']['count'] == 2 for r in errors))
        self.assertFalse(any('EINPROGRESS' in r['summary'] for r in errors))
        self.assertEqual(by('stat')[0]['fields']['count'], 207)
        self.assertNotIn('ToyPilot', json.dumps(rows))
        anchored = query('timeline', '--around', 'teardown', '±1', '--thread', 'worker', '--anchor', '0:23=00:00:01')
        self.assertTrue(all(r['wall'][11:19] == '00:00:01' for r in anchored['results']))
        self.assertEqual(anchored['header']['anchor'], 'override')
        with closing(open_log()) as db:
            self.assertEqual(
                tuple(db.execute("SELECT tid,library,addr FROM raw WHERE library IS NOT NULL LIMIT 1").fetchone()),
                ('0x1', 'libnet', 0x1008),
            )
            self.assertEqual(tuple(db.execute("SELECT tid FROM raw WHERE kind='SPU' LIMIT 1").fetchone()), ('8',))
        self.assertEqual(parse('· 0:00:01 SYS: fine', 1).level, '·')

    def test_perf_samples_and_ram_high(self):
        log = self.path / 'perf.txt'
        lines = ['Toy CPU | 8 Threads | 1.00 GiB RAM | TSC: 1GHz']
        for second, ram in [(0, 500), (5, 600), (12, 980), (20, 990), (25, 900), (30, 1000)]:
            lines.append(
                f'·! 0:00:{second:02}.000000 {{Performance Sensor}} PERF: CPU Usage: Total: 12.5%, '
                f'Cores: 1.0%, RAM Usage: {ram}MB (Peak: {ram}MB)'
            )
        log.write_text('\n'.join(lines), encoding='utf-8')
        header = query('log', 'index', str(log))['header']
        self.assertEqual((header['ram_total_mb'], header['ram_peak_mb']), (1024, 1000))
        self.assertEqual(query('rate')['results'], [])
        perf = query('perf')
        rows = perf['results']
        # The sensor's RAM is the whole PC's, and the perf header says so.
        self.assertEqual((perf['header']['ram_total_mb'], perf['header']['ram_peak_mb']), (1024, 1000))
        self.assertIn("the whole PC's memory in use (all programs", perf['header']['ram'])
        high = next(r for r in rows if r['type'] == 'ram-high')
        self.assertTrue(high['summary'].endswith('in use on the PC (all programs, not RPCS3 alone)'))
        # One sample per 10 s; ram-high at 95% of the PC's RAM, again only after it fell below 90%.
        self.assertEqual([r['gtime'] for r in rows if r['type'] == 'perf'], [0, 12, 25])
        self.assertEqual([r['gtime'] for r in rows if r['type'] == 'ram-high'], [12, 30])
        self.assertEqual(rows[0]['summary'], 'CPU 12.5% (busiest core 1%)  RAM 500 MB (49% of 1024 MB)')

    def test_perf_thins_long_sessions_but_keeps_ram_high_and_peak(self):
        log = self.path / 'long-perf.txt'
        lines = ['Toy CPU | 8 Threads | 1.00 GiB RAM | TSC: 1GHz']
        for minute in range(15):
            for second in range(0, 60, 10):
                ram = 1000 if (minute, second) == (9, 10) else 500
                lines.append(
                    f'·! 0:{minute:02}:{second:02}.000000 {{Performance Sensor}} PERF: CPU Usage: Total: 12.5%, '
                    f'Cores: 1.0%, RAM Usage: {ram}MB (Peak: {ram}MB)'
                )
        log.write_text('\n'.join(lines), encoding='utf-8')
        query('log', 'index', str(log))
        rows = query('perf')['results']
        self.assertLessEqual(len(rows), 33)
        self.assertIn(('ram-high', 550), [(r['type'], r['gtime']) for r in rows])
        self.assertIn(('perf', 550), [(r['type'], r['gtime']) for r in rows])
        self.assertEqual(len(query('perf', '--full')['results']), 91)

    def test_omitted_frame_counter(self):
        log = self.path / 'rates.txt'
        lines = []
        for time, count in [(10, 100), (20, 200), (30, 300), (40, None), (50, None), (60, 445), (70, 7)]:
            lines.append(f'·! 0:{time // 60:02d}:{time % 60:02d} {{PPU Syscall Usage Thread}} PPU: Usage')
            lines.append('  ⁂ toy_syscall [2]')
            if count is not None:
                lines.append(f'  ⁂ sys_rsx_context_attribute [{count}]')
        log.write_text('\n'.join(lines), encoding='utf-8')
        query('log', 'index', str(log))
        fields = [r['fields'] for r in query('rate')['results']]
        self.assertEqual([r.get('frames') for r in fields], [None, 100, 100, 0, 0, 145, 7])
        self.assertEqual([r.get('per_10s') for r in fields], [None, 100, 100, 0, 0, 145, 7])
        self.assertEqual([r['flag'] for r in fields[3:5]], ['zero', 'zero'])
        self.assertEqual([r.get('reset') for r in fields], [None, False, False, False, False, False, True])

    def test_missing_part_of_a_split_game_file(self):
        fs = '{PPU[0x1000027] Thread (Loader) [0x15f01ee4]} sys_fs: '
        disc = '/dev_bdvd/PS3_GAME/USRDIR/bind/world/'
        lines = [
            f"·W 0:00:00.500000 {fs}sys_fs_open(): fd=4, Regular file, '/dev_bdvd/PS3_GAME/USRDIR/bind/app.001', "
            'Mode: 0x0, Flags: 0x0, Pos/Size: 0/10 (0x0/0xa), Read/Written: 0/0 (0x0/0x0)',
            f"·W 0:00:01.000000 {fs}sys_fs_open(): fd=3, Regular file, '{disc}w.000', Mode: 0x0, Flags: 0x0, "
            'Pos/Size: 0/4152 (0x0/0x1038), Read/Written: 0/0 (0x0/0x0)',
            f"·W 0:00:01.000100 {fs}sys_fs_close(fd=3): Regular file, '{disc}w.000', Mode: 0x0, Flags: 0x0, "
            'Pos/Size: 4152/4152 (0x1038/0x1038), Read/Written: 4152/0 (0x1038/0x0)',
            # the cache copy is not the game's own file; an optional probe; part 1 of a file never read before
            f"·W 0:00:01.000200 {fs}'sys_fs_stat' failed with 0x80010006 : CELL_ENOENT, “/dev_hdd1/bind/world/w.001” [1]",
            f"·E 0:00:01.000300 {fs}'sys_fs_stat' failed with 0x80010006 : CELL_ENOENT, “{disc}w.001” [1]",
            f"·E 0:00:01.000400 {fs}'sys_fs_stat' failed with 0x80010006 : CELL_ENOENT, “{disc}w_a.cap” [1]",
            f"·E 0:00:01.000500 {fs}'sys_fs_stat' failed with 0x80010006 : CELL_ENOENT, “{disc}other.001” [1]",
            '·F 0:00:02.000000 {PPU[0x1000000] Thread (main_thread) [0x005e6800]} VM: Access violation reading location 0x284 (unmapped memory)',
        ]
        log = self.path / 'missing.txt'
        log.write_text('\n'.join(lines), encoding='utf-8')
        query('log', 'index', str(log))
        rows = query('timeline', '--type', 'missing')['results']
        self.assertEqual([r['fields']['path'] for r in rows], [f'{disc}w.001'])
        self.assertIn('the part after w.000, which Loader read 0.000 s before [line 2]', rows[0]['summary'])
        self.assertIn('The game read 1 later part(s) of other split files in this run (app.001)', rows[0]['summary'])
        header = query('log', 'summary')['header']
        self.assertIn(f'1.0 s before the first fatal error, game file not found: {disc}w.001', header['fatal'])
        self.assertTrue(header['missing_game_files'].startswith('1 split game file part(s) not found'))
        # Both name the check against the disc's own file list, and say whether it can run here.
        with patch.dict(os.environ, PS3CTX_ONLINE='disc'):
            row = query('timeline', '--type', 'missing')['results'][0]
            self.assertIn(
                "disc_files (CLI `disc`) checks it against the disc's own file list; that check is on here",
                row['summary'],
            )
            self.assertIn('; that check is on here', query('log', 'summary')['header']['fatal'])
        with patch.dict(os.environ, PS3CTX_ONLINE='0'):
            row = query('timeline', '--type', 'missing')['results'][0]
            self.assertIn('. To tell a file this dump lost from one the disc never had', row['summary'])
            self.assertIn('(PS3CTX_ONLINE=disc), which is off here', row['summary'])

    def test_offline_checks_for_causes_outside_rpcs3(self):
        """Lines RPCS3 writes for a damaged dump, missing licenses or firmware, broken caches or saves, a failing
        drive, a save state, a hooked tool or a problem install folder: each one note, the folder never shown."""
        ppu = '{PPU[0x1000000] Thread (main_thread) [0x00123456]} '
        cases = {
            'edat-hash': '·E 0:00:01.000000 {main_thread} LDR: EDAT: Block at offset 0x10 has invalid hash!',
            'self-decrypt': '·E 0:00:01.000000 SYS: SELF: Failed to decrypt SELF data',
            'npdrm-verify': '·E 0:00:01.000000 LDR: Failed to verify npd file',
            'dlc-license': "·E 0:00:01.000000 SYS: Failed to decrypt '/dev_hdd0/home/00000001/exdata/UP0001-X.edat'",
            'bad-format': '·F 0:00:01.000000 SYS: Invalid or unsupported file format: /dev_hdd0/x/EBOOT.BIN',
            'corrupt-iso': '·E 0:00:01.000000 SYS: Corrupt ISO file',
            'iso-key': '·E 0:00:01.000000 SYS: ISO: init: Failed to open, or missing, key file',
            'firmware': '·E 0:00:01.000000 SYS: PS3 firmware is not installed or the installed firmware is invalid.',
            'storage-crc': '·E 0:00:01.000000 SYS: Error (e=0x17): file::read',
            'savestate': '·! 0:00:01.000000 SYS: Booting savestate from gamelist per user request...',
            'save-remove': '·E 0:00:01.000000 SYS: Failed to remove save data directory: /dev_hdd0/home/00000001/savedata/X',
            'hdd0-write': "·E 0:00:01.000000 SYS: Failed to install trophy '/dev_hdd0/home/00000001/trophy/NPWR0' (No space)",
            'obs-hook': '·F 0:00:01.000000 ' + ppu + 'SYS: Access violation in graphics-hook64.dll',
            'bandicam-hook': '·F 0:00:01.000000 ' + ppu + 'SYS: Access violation in bdcamvk64.dll',
            'cache-null': '·F 0:00:01.000000 {rsx::thread} RSX: Verification failed: file is null',
            'cache-jit': '·F 0:00:01.000000 ' + ppu + 'PPU: Null function (JIT) called at 0x123456',
            'save-psf': '·F 0:00:01.000000 ' + ppu + 'SYS: Unexpected value (in file psf.cpp:120)',
        }
        for note, line in cases.items():
            with self.subTest(note):
                log = self.path / f'{note}.txt'
                log.write_text('·! 0:00:00.400000 SYS: Title: Some Game\n' + line, encoding='utf-8')
                query('log', 'index', str(log))
                rows = query('timeline', '--type', 'note')['results']
                self.assertEqual([r['fields']['id'] for r in rows], [note])
                self.assertIn(rows[0]['fields']['cause'], query('log', 'summary')['header']['checks'])
        # The cache named after the failing thread
        log = self.path / 'null.txt'
        log.write_text('·F 0:00:01.000000 {rsx::thread} RSX: Verification failed: file is null', encoding='utf-8')
        query('log', 'index', str(log))
        self.assertIn('the shader cache', query('timeline', '--type', 'note')['results'][0]['summary'])
        # A crash on the line right after a save-data call names the save; one later in the run does not.
        save = '·W 0:00:05.000000 ' + ppu + 'cellSaveData: cellSaveDataAutoLoad2(version=0, dirName=\u201cBLUS00001SAVE\u201d, errDialog=0)'
        for name, gap, found in [('next', [], True), ('later', ['·! 0:00:09.000000 SYS: something else'] * 3, False)]:
            with self.subTest(name):
                log = self.path / f'save-{name}.txt'
                crash = '·F 0:00:05.000100 ' + ppu + 'SYS: Segfault reading location 0x0'
                log.write_text('\n'.join([save, *gap, crash]), encoding='utf-8')
                query('log', 'index', str(log))
                rows = query('timeline', '--type', 'note')['results']
                self.assertEqual(any('directory BLUS00001SAVE' in r['summary'] for r in rows), found)
        # Where RPCS3 is installed: categories only, never the folder's path (it names the user).
        for folder, said in [
            ('C:/Program Files/RPCS3', 'Program Files'),
            ('D:', "drive's root folder"),
            ('C:/Users/someone/OneDrive/Emulators/RPCS3', 'file-sync folder (OneDrive)'),
            ('C:/Users/someone/AppData/Local/Temp/Rar$EXa1234.5/rpcs3', 'WinRAR archive'),
            ('C:/Games/RPCS3', None),
        ]:
            with self.subTest(folder):
                log = self.path / 'install.txt'
                log.write_text(
                    f'·! 0:00:00.165279 Compat: Finished reading database from file: {folder}//GuiConfigs/compat_database.dat',
                    encoding='utf-8',
                )
                query('log', 'index', str(log))
                header = query('log', 'summary')['header']
                notes = query('timeline', '--type', 'note')['results']
                shown = json.dumps([header, notes])
                self.assertNotIn('someone', shown)
                if said:
                    self.assertIn(said, header['install'])
                    self.assertEqual([r['fields']['id'] for r in notes], ['install'])
                else:
                    self.assertEqual(header['install'], 'no problem with where RPCS3 is installed')
                    self.assertEqual(notes, [])
        # An ordinary log has none of them.
        log = self.path / 'plain.txt'
        log.write_text('·! 0:00:00.400000 SYS: Title: Some Game\n·E 0:00:01.000000 SYS: Failed to open file', encoding='utf-8')
        query('log', 'index', str(log))
        self.assertEqual(query('timeline', '--type', 'note')['results'], [])
        self.assertNotIn('checks', query('log', 'summary')['header'])

    def test_frame_counter_in_load_bursts_is_unknown(self):
        # A game that calls sys_rsx_context_attribute only while loading: one or a few bursts among zeros.
        for name, counts, kept in [
            ('short', [0, 0, 0, 363, 363], False),
            ('bursts', [0] * 10 + [74, 548] + [548] * 20 + [864, 1244, 1457] + [1457] * 10, False),
            ('steady-then-frozen', [100 * i for i in range(1, 12)] + [1100] * 30, True),
        ]:
            with self.subTest(name):
                lines = []
                for i, count in enumerate([0] + counts):
                    time = 10 * (i + 1)
                    lines.append(f'·! 0:{time // 60:02d}:{time % 60:02d} {{PPU Syscall Usage Thread}} PPU: Usage')
                    lines.append(f'  ⁂ sys_rsx_context_attribute [{count}]')
                log = self.path / f'{name}.txt'
                log.write_text('\n'.join(lines), encoding='utf-8')
                query('log', 'index', str(log))
                header = query('log', 'summary')['header']['frames_per_interval']
                zeros = [r for r in query('rate', '--full')['results'] if r['fields'].get('flag') == 'zero']
                if kept:
                    self.assertFalse(header.startswith('unknown'), header)
                    self.assertEqual(len(zeros), 30)
                else:
                    self.assertTrue(header.startswith('unknown: sys_rsx_context_attribute'), header)
                    self.assertIn('in bursts', header)
                    self.assertEqual(zeros, [])

    def test_compiles_on_a_first_boot(self):
        # RPCS3's compiler workers log only while compiling: many compiles early, a few later, then silence.
        lines = ['Current Time: 2026-04-01T12:00:00']
        for n in range(25):
            lines.append(f'·! 0:00:{1 + n:02d}.000000 {{PPUW.1.2}} PPU: LLVM: Compiling module /cache/m{n}.obj')
        for n in range(30):
            lines.append(f'·S 0:00:{30 + n:02d}.000000 {{SPUW.3}} SPU: New SPU block compiled successfully (size=4)')
            lines.append(f'·S 0:00:{30 + n:02d}.500000 {{SPU Worker 2}} SPU: Precompiling fallthrough to 0x{n:x}')
        lines.append('·! 0:00:00.500000 {PPUW.1.2} PPU: LLVM: Loaded module #1 m.obj')
        for n in range(3):
            lines.append(f'·! 0:01:{n:02d}.000000 {{RSX.W1}} RSX: Program compiled successfully')
        for n in range(80):
            lines.append(f'·W 0:{n // 6:02d}:{n % 6 * 10:02d}.500000 {{PPU[0x1] Thread (game) [0x10]}} TEST: sample')
        lines.append('·S 0:12:00.000000 {SPUW.3} SPU: New SPU block compiled successfully (size=4)')
        for n in range(4):
            time = 10 * (n + 1)
            lines.append(f'·! 0:{time // 60:02d}:{time % 60:02d}.900000 {{PPU Syscall Usage Thread}} PPU: Usage')
            lines.append('  ⁂ sys_rsx_context_attribute [2]')
        lines.append('·! 0:13:20.000000 {Performance Sensor} PERF: sample')
        lines.sort(key=lambda line: line.split()[1] if line.startswith('·') else '')
        log = self.path / 'compiles.txt'
        log.write_text('\n'.join(lines), encoding='utf-8')
        query('log', 'index', str(log))
        header = query('log', 'summary')['header']
        self.assertTrue(
            header['compiles'].startswith(
                'PPU code modules: 25 compiled 0:01–0:26, 90% by 0:24, 0 in the last 10 minutes, '
                "1 loaded from RPCS3's cache; "
                'SPU code blocks: 31 compiled 0:30–12:01, 90% by 0:58, 1 in the last 10 minutes; '
                'shaders: 3 compiled 1:00–1:03, 0 in the last 10 minutes. Most PPU modules were compiled, not '
                'loaded from the cache: the first boot'
            ),
            header['compiles'],
        )
        self.assertIn('first boot, not a fault', header['compiles'])
        self.assertEqual(query('perf')['header']['compiles'], header['compiles'])
        # The frame counter is unknown, but the shaders show the game was drawing.
        self.assertIn('presents its frames another way', header['frames_per_interval'])
        self.assertIn('RSX compiled 3 shaders for it, the last at 1:02, so it drew at least until then', header['frames_per_interval'])
        # The compiler workers' silence is not a stall.
        self.assertEqual(
            {r['thread'] for r in query('quiet')['results']} & {'PPUW.1.2', 'SPUW.3', 'RSX.W1', 'SPU Worker 2'}, set()
        )
        # A later boot: every PPU module from the cache and nothing else compiled.
        log.write_text(
            '\n'.join([
                'Current Time: 2026-04-01T12:00:00',
                '·! 0:00:01.000000 {PPUW.1.2} PPU: LLVM: Loaded module #1 m.obj',
                '·! 0:00:01.100000 {PPUW.1.2} PPU: LLVM: Loaded module #2 n.obj',
                '·! 0:00:30.000000 {Performance Sensor} PERF: sample',
            ]),
            encoding='utf-8',
        )
        query('log', 'index', str(log))
        self.assertEqual(
            query('log', 'summary')['header']['compiles'],
            "PPU code modules: none compiled, 2 loaded from RPCS3's cache. Every PPU module came from the cache: not "
            'a first boot. Nothing was compiled, so slowness in this run did not come from compiling.',
        )

    def test_how_the_run_ended(self):
        request = '·! 0:00:20.000000 SYS: Requesting game to exit...'
        quit = '·W 0:00:21.000000 {PPU[0x1000000] Thread (main_thread) [0x10]} sys_process: _sys_process_exit(status=0, arg2=0x0)'
        late = '·E 0:00:26.000000 SYS: The game did not react to the exit request in time. Terminating manually...'
        stop = '·! 0:00:26.100000 SYS: Stopping emulator...'
        sleepy = '·E 0:00:26.200000 {Emulation Join Thread} RSX: Thread [rsx::thread] is too sleepy. Waiting for it 20000us already!'
        frozen = '·F 0:00:15.000000 {PPU[0x1000000] Thread (main_thread) [0x10]} SYS: Emulation has been frozen! You can'
        for name, lines, expected in [
            ('closed', [request, quit, stop, sleepy], 'the player stopped the game from RPCS3 at 0:20.000 [line 3], and the game took the exit request and quit by itself at 0:21.000 [line 4] (status 0)'),
            ('no-react', [request, late, stop], 'the player stopped the game from RPCS3 at 0:20.000 [line 3]; it did not quit in time, so RPCS3 ended it at 0:26.000 [line 4]'),
            ('frozen', [frozen, stop], 'RPCS3 stopped emulation itself at 0:15.000 [line 3]'),
            ('stopped', [stop], 'RPCS3 stopped emulation at 0:26.100 [line 3], with no exit request logged before it'),
            ('cut', [], 'the log ends at 0:30.000 with no stop or exit logged'),
        ]:
            with self.subTest(name):
                log = self.path / f'{name}.txt'
                body = ['Current Time: 2026-04-01T12:00:00', '·! 0:00:00.400000 SYS: Title: Some Game', *lines]
                body.append('·! 0:00:30.000000 {Performance Sensor} PERF: sample')
                log.write_text('\n'.join(body), encoding='utf-8')
                query('log', 'index', str(log))
                ended = query('log', 'summary')['header']['ended']
                self.assertTrue(ended.startswith(expected), ended)
                if name == 'closed':
                    gpu = query('timeline', '--type', 'gpu')['results'][0]['summary']
                    self.assertTrue(gpu.endswith('(while RPCS3 was stopping emulation; normal stops show such waits too, so it does not show the thread was stuck)'))

    def test_logs_from_other_players(self):
        """Shapes from logs attached to RPCS3 issues: several boots in one log, a firmware boot first, a laptop's two
        GPUs, a fatal error written on the lines after an empty one, older builds' start time, LDR channel and
        unquoted function, and a log in which no game was booted."""
        game = '·! 0:00:{} {{PPU[0x1000000] Thread (main_thread) [0x10]}} sys_process: _sys_process_exit(status=0, arg2=0x0)'
        lines = [
            'Current Time: 2022-06- 7T18:57:36',
            "·A 0:00:00.100000 {Vulkan Device Enumeration Thread} RSX: Found Vulkan-compatible GPU: 'NVIDIA GeForce RTX 3060 Laptop GPU' running on driver 610.91.0.0",
            "·A 0:00:00.100001 {Vulkan Device Enumeration Thread} RSX: Found Vulkan-compatible GPU: 'Intel(R) UHD Graphics' running on driver 0.405.944",
            "·! 0:00:00.200000 CFG: Setting the default renderer to Vulkan. Default GPU: 'NVIDIA GeForce RTX 3060 Laptop GPU'",
            '·! 0:00:01.000000 SYS: Path: C:/RPCS3/dev_flash/sys/external/',
            '·! 0:00:01.000001 SYS: Title: sys',
            '·! 0:00:02.000000 SYS: Stopping emulator...',
            '·! 0:00:03.000000 LDR: Path: C:/games/Some Game/PS3_GAME/USRDIR/EBOOT.BIN',
            '·! 0:00:03.000001 LDR: Title: Some Game',
            '·! 0:00:03.000002 LDR: Serial: BLUS00000',
            game.format('10.000000'),
            '·! 0:00:10.000001 SYS: Stopping emulator...',
            '·! 0:00:12.000000 SYS: Path: C:/games/Some Game/',
            '·! 0:00:12.000001 SYS: Path: C:/games/Some Game/PS3_GAME/USRDIR/EBOOT.BIN',
            "·F 0:00:20.000000 SYS: ",
            'Unhandled Win32 exception 0xC0000005.',
            'Segfault reading location 000000000000001c at 0000000000e39cc0.',
            "·! 0:00:20.100000 SYS: Emulation has been frozen! You can either close RPCS3 now or continue",
            '·! 0:00:30.000000 {Performance Sensor} PERF: sample',
        ]
        log = self.path / 'players.txt'
        log.write_text('\n'.join(lines), encoding='utf-8')
        query('log', 'index', str(log))
        header = query('log', 'summary')['header']
        self.assertEqual(header['start'], '2022-06-07T18:57:36')
        self.assertEqual(header['gpu'], 'NVIDIA GeForce RTX 3060 Laptop GPU')
        self.assertEqual(header['gpu_driver'], '610.91.0.0')
        self.assertEqual(header['gpu_others'], 'Intel(R) UHD Graphics (listed by RPCS3, not used)')
        self.assertEqual((header['title'], header['serial']), ('Some Game', 'BLUS00000'))
        self.assertTrue(header['boots'].startswith('3 boots in this log'), header['boots'])
        self.assertIn(
            "1) from 0:01.000 [line 5], RPCS3's own firmware folder (dev_flash), not the game: RPCS3 stopped emulation at "
            '0:02.000 [line 7]',
            header['boots'],
        )
        self.assertIn('2) from 0:03.000 [line 8], the game: the game quit by itself at 0:10.000 [line 11]', header['boots'])
        self.assertIn('3) from 0:12.000 [line 13], the game: RPCS3 stopped emulation itself', header['boots'])
        self.assertTrue(header['ended'].startswith('in boot 3 of 3 (boots=), the last of the game: RPCS3 stopped'))
        self.assertTrue(
            header['fatal'].startswith(
                '0:20.000 an RPCS3 thread (no game thread named): Unhandled Win32 exception 0xC0000005. Segfault reading '
                'location 000000000000001c at 0000000000e39cc0. [line 15]'
            ),
            header['fatal'],
        )
        self.assertIn('none counted', header['frames_per_interval'])

        from ps3ctx.issues import fatal_place

        self.assertEqual(
            fatal_place(r'Device lost (in file Emu\RSX\VK\VKQueryPool.cpp:45[:4], in function poke_query) [line 9]'),
            ('VKQueryPool.cpp:45', 'poke_query'),
        )

        empty = self.path / 'empty.txt'
        empty.write_text(
            'RPCS3 v0.0.5-6649-7303f04bc Alpha | HEAD\n·! 0:00:00.000000 Compatibility notice: { Finished reading }\n',
            encoding='utf-8',
        )
        query('log', 'index', str(empty))
        self.assertTrue(query('log', 'summary')['header']['ended'].startswith('no game was booted in this log'))

    def test_thread_states_and_frames_before_each_stop(self):
        """Portal 2 (RPCS3 issue 20048): thread states written with no fatal error, and two boots that each froze
        before the player stopped them, against a third that was still moving."""
        lines = ['Current Time: 2026-04-01T12:00:00']

        def boot(start, counts, stop, waits=()):
            lines.append(f'·! 0:{start // 60:02d}:{start % 60:02d}.000000 SYS: Path: C:/games/Some Game/PS3_GAME/USRDIR/EBOOT.BIN')
            total = 0
            for i, count in enumerate(counts):
                time = start + 10 * (i + 1)
                total += count
                lines.append(f'·! 0:{time // 60:02d}:{time % 60:02d}.000000 {{PPU Syscall Usage Thread}} PPU: Usage')
                lines.append(f'  ⁂ sys_rsx_context_attribute [{total + 1000}]')
            lines.append(f'·! 0:{stop // 60:02d}:{stop % 60:02d}.000000 SYS: Requesting game to exit...')
            lines.append(f'·E 0:{stop // 60:02d}:{stop % 60:02d}.900000 SYS: The game did not react to the exit request in time. Terminating manually...')
            lines.append(f'·! 0:{stop // 60:02d}:{stop % 60:02d}.950000 SYS: Stopping emulator...')
            for thread, where, call, secs in waits:
                lines.append(
                    f'·W 0:{stop // 60:02d}:{stop % 60:02d}.960000 {{PPU[0x1000001] Thread ({thread}) [{where}]}} PPU: '
                    f"'{call}' aborted ({secs}s)"
                )

        # The picture stopped, but only two threads blocked: not a group.
        boot(0, [0, 300, 300, 300, 300, 40], 58, [('IOJob0', 'tier0_ps3: 0x001fdde0', 'sys_semaphore_wait', '9.000000')] * 2)
        lines += [
            '·! 0:01:05.000000 {PPU[0x1000015] Thread (GlobPool0) [0x0003dfc4]} PPU: ',
            '',
            "PPU[0x1000000] main_thread's thread context:",
            'PPU[0x1000000]; State: 00[]',
            'CIA: 0x36bcc4',
            'CTR: 0x1fc5c0',
            'Call stack:',
            '=========',
            '0x0036bcc0 (0x0) called',
            '> from 0x0036d0d8 (sp=0xd00fd780)',
            '',
            '[001fc5b8]  3e b0 c6 f7: addis      r21,-0x3909(r16)',
            '[001fc5c0]  f8 21 ff c1: stdu       r1,-0x40(r1)',
            '[001fc5c4]  7c 6c 42 e6: mftb       r3',
            '[001fc5c8]  2c 03 00 00: cmpwi      cr0,r3,0',
            '[001fc5cc]  41 82 ff f8: beq        cr0,0x1fc5c4 ',
            '·! 0:01:05.100000 {PPU[0x1000015] Thread (GlobPool0) [0x0003dfc4]} sys_tty: back',
        ]
        # Threads that end mid-run also have a wait cut short: only those at a stop count.
        lines += [
            f"·W 0:02:00.000000 {{PPU[0x1000009] Thread (Bink {n}) [liblv2: 0x00134eac]}} PPU: '_sys_ppu_thread_exit' aborted (30.000000s)"
            for n in range(3)
        ]
        boot(
            70,
            [0, 300, 300, 300, 300, 0],
            128,
            [
                ('IOJob0', 'tier0_ps3: 0x001fdde0', 'sys_semaphore_wait', '15.500000'),
                ('fios mediathread 2', 'liblv2: 0x00135ae0', '_sys_lwcond_queue_wait', '15.500000'),
                ('main_thread', 'tier0_ps3: 0x001fcfb0', 'sys_timer_usleep', '0.000070'),
                ('GlobPool0', 'tier0_ps3: 0x001fdd58', 'sys_semaphore_wait', '15.400000'),
                # Idle since the boot: more of them than the threads that blocked at the freeze.
                *[(f'idle {n}', 'libsre: 0x0019948c', 'sys_event_queue_receive', '55.000000') for n in range(4)],
                # Busy: short waits, more of them than the blocked threads too.
                *[(f'busy {n}', 'steamclient_ps3: 0x0173e6a8', 'sys_timer_usleep', '0.000900') for n in range(3)],
            ],
        )
        boot(
            140,
            [0, 300, 300, 300, 300, 290],
            198,
            # Three blocked, but the picture was still moving: threads wait in a running game too.
            [('IOJob0', 'tier0_ps3: 0x001fdde0', 'sys_semaphore_wait', '9.000000')] * 3,
        )
        log = self.path / 'portal.txt'
        log.write_text('\n'.join(lines), encoding='utf-8')
        query('log', 'index', str(log))
        header = query('log', 'summary')['header']
        self.assertIn(
            '1) from 0:00.000 [line 2], the game: the player stopped the game from RPCS3 at 0:58.000', header['boots']
        )
        self.assertIn(
            'Frames per 10 s fell to 40 in the interval up to the stop (ending 1:00.000), from about 300 before: the '
            'picture had slowed or stopped before the stop; 2)',
            header['boots'],
        )
        self.assertIn('Frames per 10 s fell to 0 in the interval up to the stop (ending 2:10.000)', header['boots'])
        self.assertIn(
            'When RPCS3 stopped it, 3 threads had been waiting since 1:53.460–1:53.560, within a second of each other',
            header['boots'],
        )
        self.assertIn(
            ': IOJob0 (sys_semaphore_wait, 15.5 s), fios mediathread 2 (_sys_lwcond_queue_wait, 15.5 s), GlobPool0 '
            '(sys_semaphore_wait, 15.4 s). Threads that blocked together at one moment mark when the game stopped '
            'making progress; not waiting long then (running, or a short sleep in a loop): main_thread '
            '(sys_timer_usleep, at tier0_ps3: 0x1fcfb0), busy 0 (sys_timer_usleep, at steamclient_ps3: 0x173e6a8), '
            'busy 1 (sys_timer_usleep, at steamclient_ps3: 0x173e6a8), busy 2 (sys_timer_usleep, at steamclient_ps3: '
            '0x173e6a8); 3)',
            header['boots'],
        )
        self.assertNotIn('Bink', header['boots'])
        self.assertNotIn('idle 0', header['boots'])
        self.assertNotIn('had been waiting', header['ended'])
        self.assertTrue(
            header['ended'].endswith('Frames held at about 300 per 10 s up to the stop: the picture was moving'),
            header['ended'],
        )
        self.assertTrue(
            header['thread_states'].startswith(
                'RPCS3 wrote thread states with no fatal error 1 time: 1:05.000 [line 20] (main_thread).'
            ),
            header['thread_states'],
        )
        self.assertNotIn('fatal', header)
        context = query('timeline', '--type', 'context')['results'][0]['summary']
        self.assertEqual(
            context,
            "main_thread's state at 1:05.000, written with no fatal error (where the thread was then, not a crash "
            'state): 00[]; call stack 0x36bcc0 < 0x36d0d8; instructions RPCS3 printed from 0x1fc5c0 (its CTR): '
            '0x1fc5c0 stdu r1,-0x40(r1) | 0x1fc5c4 mftb r3 | 0x1fc5c8 cmpwi cr0,r3,0 | 0x1fc5cc beq cr0,0x1fc5c4',
        )

    def test_no_stop_waits_after_rpcs3_froze_emulation(self):
        """After RPCS3 froze emulation on an error, the threads waiting at the stop stopped there too: fatal= explains
        them, so the stop does not name them as the game's freeze."""
        for frozen in (False, True):
            lines = ['Current Time: 2026-04-01T12:00:00', '·! 0:00:00.000000 SYS: Path: C:/games/Some Game/PS3_GAME/USRDIR/EBOOT.BIN']
            for i, total in enumerate([0, 300, 600, 900, 1200, 1200, 1200]):
                lines.append(f'·! 0:00:{10 * (i + 1):02d}.000000 {{PPU Syscall Usage Thread}} PPU: Usage')
                lines.append(f'  ⁂ sys_rsx_context_attribute [{total + 1000}]')
            if frozen:
                lines.append('·W 0:00:45.000000 {PPU[0x1000027] Thread (worker) [0x00a50f20]} SYS: Emulation has been frozen! You can either use debugger tools to inspect current emulation state or terminate it.')
            lines += ['·! 0:01:08.000000 SYS: Stopping emulator...']
            lines += [
                f"·W 0:01:08.100000 {{PPU[0x100000{n}] Thread (worker {n}) [tier0_ps3: 0x001fdde0]}} PPU: 'sys_semaphore_wait' aborted (23.000000s)"
                for n in range(3)
            ]
            log = self.path / f'frozen-{frozen}.txt'
            log.write_text('\n'.join(lines), encoding='utf-8')
            query('log', 'index', str(log))
            ended = query('log', 'summary')['header']['ended']
            with self.subTest(frozen=frozen):
                if frozen:
                    self.assertNotIn('had been waiting', ended)
                else:
                    self.assertIn('When RPCS3 stopped it, 3 threads had been waiting since 0:45.100', ended)

    def test_rsx_going_silent_at_a_freeze(self):
        """Portal 2 (RPCS3 issue 20048): RSX logged a warning every frame and went silent when the game's threads
        blocked. The stop says so only when RSX had logged steadily and stopped well before the stop."""
        cases = {
            'together': (34.6, 44.6, 6, 'the game no longer sending frames and RSX no longer answering both fit, so neither is ruled out'),
            'before': (32.0, 42.0, 6, 'before the threads above blocked: the graphics side stopped first'),
            'sparse': (35.2, 45.2, 2, None),
            'recent': (54.0, 64.0, 6, None),
        }
        for name, (first, last, per_second, expected) in cases.items():
            timed = [(0.0, 'SYS: Path: C:/games/Some Game/PS3_GAME/USRDIR/EBOOT.BIN', ''), (0.4, 'SYS: Title: Some Game', '')]
            for i, total in enumerate([0, 300, 600, 900, 1200, 1200, 1200]):
                timed.append((10.0 * (i + 1), '{PPU Syscall Usage Thread} PPU: Usage', f'  ⁂ sys_rsx_context_attribute [{total + 1000}]'))
            steps = round((last - first) * per_second)
            for k in range(steps + 1):
                timed.append((first + k / per_second, '{RSX [0x0054080]} RSX: NV3089_IMAGE_IN: move-to-self. Will ignore.', ''))
            timed.append((68.0, 'SYS: Stopping emulator...', ''))
            for n in range(3):
                timed.append((68.1, f"{{PPU[0x100000{n}] Thread (worker {n}) [tier0_ps3: 0x001fdde0]}} PPU: 'sys_semaphore_wait' aborted (23.000000s)", ''))
            lines = ['Current Time: 2026-04-01T12:00:00']
            for time, text, extra in sorted(timed, key=lambda e: e[0]):
                lines.append(f'·! 0:{int(time) // 60:02d}:{time % 60:09.6f} {text}')
                if extra:
                    lines.append(extra)
            log = self.path / f'rsx-{name}.txt'
            log.write_text('\n'.join(lines), encoding='utf-8')
            query('log', 'index', str(log))
            header = query('log', 'summary')['header']
            with self.subTest(name):
                self.assertIn('3 threads had been waiting since 0:45.100', header['ended'])
                if expected:
                    self.assertIn(
                        f'RSX, the graphics thread, had logged steadily ({10 * per_second + 1} lines in the 10 s '
                        f'before) and logged nothing after {stamp(last)}',
                        header['ended'],
                    )
                    self.assertIn(expected, header['ended'])
                    self.assertIn('an issue for this game about an RSX or graphics hang', header['known_issues'])
                else:
                    self.assertNotIn('RSX, the graphics thread', header['ended'])
                    self.assertNotIn('RSX or graphics hang', header['known_issues'])

    def test_graphics_driver_lost_the_gpu(self):
        request = '·! 0:00:25.000000 SYS: Requesting game to exit...'
        quit = '·W 0:00:25.500000 {PPU[0x1000000] Thread (main_thread) [0x10]} sys_process: _sys_process_exit(status=0, arg2=0x0)'
        replaced = (
            '·E 0:00:10.000000 {RSX [0xa4381b8]} RSX: Vulkan device lost, the renderer will be replaced: Device lost '
            '(Driver crashed with unspecified error or stopped responding and recovered) (VK_ERROR_DEVICE_LOST)'
        )
        fatal = (
            '·F 0:00:10.000000 {RSX [0x0073cac]} SIG: Thread terminated due to fatal error: Assertion Failed! Vulkan API '
            'call failed with unrecoverable error: Device lost (Driver crashed with unspecified error or stopped '
            'responding and recovered) (VK_ERROR_DEVICE_LOST)'
        )
        for name, lines, after in [
            ('replaced', [replaced, request, quit], 'RPCS3 replaced its renderer and the game went on running. The frame counter after it'),
            ('fatal', [fatal], 'RPCS3 stopped emulation on it (fatal= gives it).'),
        ]:
            with self.subTest(name):
                log = self.path / f'lost-{name}.txt'
                body = ['Current Time: 2026-04-01T12:00:00', '·! 0:00:00.400000 SYS: Title: Some Game', *lines]
                body.append('·! 0:00:30.000000 {Performance Sensor} PERF: sample')
                log.write_text('\n'.join(body), encoding='utf-8')
                query('log', 'index', str(log))
                header = query('log', 'summary')['header']
                self.assertTrue(
                    header['gpu_lost'].startswith(
                        'the graphics driver lost the GPU (VK_ERROR_DEVICE_LOST) at 0:10.000 [line 3]: the driver crashed '
                        'or stopped responding and was reset. ' + after
                    ),
                    header['gpu_lost'],
                )
                self.assertNotIn('This log shows no fault', header['known_issues'])
                if name == 'replaced':
                    self.assertIn('The graphics driver lost the GPU in this run (gpu_lost=)', header['known_issues'])

    def test_boot_failure_and_an_unreadable_save(self):
        lines = [
            'Current Time: 2026-04-01T12:00:00',
            '·! 0:00:00.400000 SYS: Title: Some Game',
            "·E 0:00:02.000000 {PPU[0x100002d] Thread (auto_load_thread) [HLE:0x10]} PSF: Error loading PSF "
            "'C:/RPCS3/dev_hdd0/home/00000001/savedata/BLUS00000SAVE/PARAM.SFO': File is not of PSF format",
            "(in file D:\\a\\rpcs3\\rpcs3\\rpcs3\\Loader\\PSF.cpp:205[:3], in function 'psf::load')",
            "·E 0:00:03.000000 SYS: Booting 'C:/games/Some Game.iso' with cli argument failed: reason: Firmware is missing",
            '·! 0:00:30.000000 {Performance Sensor} PERF: sample',
        ]
        log = self.path / 'boot.txt'
        log.write_text('\n'.join(lines), encoding='utf-8')
        query('log', 'index', str(log))
        header = query('log', 'summary')['header']
        self.assertEqual(header['ended'], 'the game never started: RPCS3 could not boot it (Firmware is missing) at 0:03.000 [line 5]')
        self.assertTrue(
            header['checks'].startswith(
                'save data: the save BLUS00000SAVE could not be read (its PARAM.SFO: File is not of PSF format): that '
                'save is corrupted'
            ),
            header['checks'],
        )
        self.assertNotIn('C:/RPCS3', header['checks'])

    def test_last_game_files_opened_before_a_fatal_error(self):
        pre = '·W 0:00:{} {{PPU[0x1000000] Thread (main_thread) [0x10]}} sys_fs: '
        lines = [
            'Current Time: 2026-04-01T12:00:00',
            '·! 0:00:00.400000 SYS: Title: Some Game',
            pre.format('01.000000') + "sys_fs_open(): fd=3, Regular file, '/dev_bdvd/PS3_GAME/USRDIR/old.bin', Mode: 0x0, "
            'Flags: 0x0, Pos/Size: 0/1MB (0x0/0x100000), Read/Written: 0/0 (0x0/0x0)',
            pre.format('05.000000') + "sys_fs_open(): fd=4, Regular file, '/dev_bdvd/PS3_GAME/USRDIR/a.bin', Mode: 0x0, "
            'Flags: 0x0, Pos/Size: 0/0.5MB (0x0/0x80000), Read/Written: 0/0 (0x0/0x0)',
            pre.format('05.100000') + "sys_fs_close(fd=4): Regular file, '/dev_bdvd/PS3_GAME/USRDIR/a.bin', Mode: 0x0, "
            'Flags: 0x0, Pos/Size: 0.5MB/0.5MB (0x80000/0x80000), Read/Written: 0.5MB/0 (0x80000/0x0)',
            pre.format('06.000000') + "sys_fs_open(): fd=5, Regular file, '/dev_hdd0/game/ABCD12345/USRDIR/b.ast', Mode: "
            '0x0, Flags: 0x0, Pos/Size: 0/2MB (0x0/0x200000), Read/Written: 0/0 (0x0/0x0)',
            '·F 0:01:03.000000 {PPU[0x1000001] Thread (Sim) [0x55e110]} VM: Access violation reading location 0x20 '
            '(unmapped memory)',
            pre.format('03.100000').replace('0:00:', '0:01:') + "sys_fs_open(): fd=6, Regular file, '/dev_bdvd/PS3_GAME/USRDIR/late.bin', "
            'Mode: 0x0, Flags: 0x0, Pos/Size: 0/1MB (0x0/0x100000), Read/Written: 0/0 (0x0/0x0)',
            '·F 0:01:03.200000 {PPU[0x1000001] Thread (Sim) [0x55e110]} VM: Access violation reading location 0x24 '
            '(unmapped memory)',
        ]
        log = self.path / 'openfatal.txt'
        log.write_text('\n'.join(lines), encoding='utf-8')
        query('log', 'index', str(log))
        header = query('log', 'summary')['header']
        self.assertIn(
            'the last game files the game opened before the first fatal error, the latest first (what it was loading '
            'when it failed; the log does not say which one, if any, the failing code read): '
            '/dev_hdd0/game/ABCD12345/USRDIR/b.ast (opened 57.0 s before, still open, 2.0 MB) [line 6]; '
            '/dev_bdvd/PS3_GAME/USRDIR/a.bin (opened 58.0 s before, closed again) [line 4].',
            header['fatal'],
        )
        self.assertNotIn('old.bin', header['fatal'])  # opened more than OPEN_AT_FATAL before
        self.assertNotIn('late.bin', header['fatal'])  # opened after the first fatal error
        self.assertNotIn('open_at_fatal', header)

    def test_game_asks_to_go_online_with_the_network_off(self):
        ask = (
            '·W 0:00:{:02}.000000 {{PPU[0x1000000] Thread (main_thread) [HLE:0x10, LR:0x20]}} cellNetCtl: '
            'cellNetCtlNetStartDialogLoadAsync(param=*0xd0017f24)'
        )
        for asks, state, noted in ((3, 'Disconnected', True), (1, 'Disconnected', False), (3, 'Connected', False)):
            with self.subTest(asks=asks, state=state):
                lines = [
                    'Current Time: 2026-04-01T12:00:00',
                    'Net:',
                    f'  Internet enabled: {state}',
                    f'  PSN status: {state}',
                    '·! 0:00:00.400000 SYS: Title: Some Game',
                    *(ask.format(10 + n) for n in range(asks)),
                    '·! 0:00:30.000000 {Performance Sensor} PERF: sample',
                ]
                log = self.path / f'net{asks}{state}.txt'
                log.write_text('\n'.join(lines), encoding='utf-8')
                query('log', 'index', str(log))
                header = query('log', 'summary')['header']
                if noted:
                    self.assertTrue(
                        header['checks'].startswith(
                            "network: the game asked to connect to the network (PSN) 3 times, first at 0:10.000 [line 6], "
                            "but RPCS3's network is off (Internet enabled: Disconnected, PSN status: Disconnected)"
                        ),
                        header.get('checks'),
                    )
                    self.assertNotIn('This log shows no fault', header['known_issues'])
                elif state == 'Connected':
                    self.assertNotIn('checks', header)
                    self.assertNotIn('network', header)
                else:
                    self.assertNotIn('checks', header)
                    self.assertTrue(header['network'].startswith('the game asked once to connect'), header.get('network'))

    def test_bursty_thread_silent_through_end(self):
        log = self.path / 'quiet.txt'
        lines = []
        for thread, count in [('active', 20), ('sparse', 19), ('boot', 20)]:
            for n in range(count):
                sec = 2 if thread == 'boot' else n
                lines.append(f'·W 0:00:{sec:02d}.{n:06d} {{PPU[0x1] Thread ({thread})}} TEST: sample')
        lines.sort(key=lambda line: line.split()[1])
        lines.extend(
            [
                '·! 0:00:25 {Performance Sensor} PERF: sample',
                '·! 0:00:30 {PPU Syscall Usage Thread} PPU: Usage',
                '·! 0:00:36 SYS: end',
            ]
        )
        log.write_text('\n'.join(lines), encoding='utf-8')
        query('log', 'index', str(log))
        rows = query('quiet')['results']
        self.assertEqual([r['thread'] for r in rows], ['active'])
        self.assertTrue(rows[0]['fields']['through_end'])
        self.assertEqual(rows[0]['fields']['end'], 36)

    def test_loop_quiet_and_persistent_image_mapping(self):
        log = self.path / 'toy.txt'
        lines = ['Current Time: 2026-04-01T12:00:00', '·! 0:00:00 SYS: PPU-' + 'a' * 40]
        for n in range(60):
            t = f'0:00:{n:02}'
            head = ' {PPU[0x1] Thread (toy) [HLE:0x4000, LR:0x10004]}'
            lines += [
                '·W ' + t + '.000001' + head + ' audio: open_port()',
                '·W ' + t + '.000002' + head + ' audio: refresh()',
            ]
        lines.append('·! 0:01:11 {Performance Sensor} PERF: sample')
        log.write_text('\n'.join(lines), encoding='utf-8')
        image = self.path / 'toy.bin'
        image.write_bytes(fixture())
        sha = build(image)
        query('log', 'index', str(log), '--eboot', sha)
        loops = query('loops')['results']
        self.assertEqual(len(loops), 1)
        row = loops[0]
        self.assertEqual(row['after'], 'cellAudioPortOpen')
        self.assertEqual(row['function'], '0x10000')
        self.assertEqual(row['lr'], '0x10004')
        self.assertEqual(row['fields']['count'], 60)
        self.assertEqual({c['call']: c['count'] for c in row['fields']['calls']}, {'open_port': 60, 'refresh': 60})
        quiet = query('quiet')['results'][0]
        self.assertAlmostEqual(quiet['gtime'], 59.000002)
        self.assertEqual(quiet['fields']['last_message'], 'refresh()')
        # The summary names the last call and says quiet is not proof of a hang.
        self.assertEqual(quiet['fields']['last_call'], 'refresh')
        self.assertEqual(
            quiet['summary'],
            'thread went quiet through end of log after refresh (no more log lines; not proof it hung)',
        )
        with redirect_stdout(io.StringIO()) as out:
            main(['timeline', '--type', 'raw'])
        self.assertLessEqual(len(out.getvalue().splitlines()), 40)

    def test_spu_stop_and_log_signature(self):
        def write(name, ppu):
            stop = '{RawSPU[0x0000000] Thread () [0x0aba4]} SPU: stop_and_signal(code=0x1300)'
            lines = [
                'Current Time: 2026-04-01T12:00:00',
                '·! 0:00:00 SYS: PPU-' + ppu,
                '·W 0:00:05.000001 ' + stop,
                '·W 0:00:06.000001 ' + stop,
                '·W 0:00:07.000001 {SPU[0x2000100] Thread (worker) [0x00200]} SPU: stop_and_signal(code=0x110)',
                '·! 0:00:20 {Performance Sensor} PERF: sample',
            ]
            path = self.path / name
            path.write_text('\n'.join(lines), encoding='utf-8')
            query('log', 'index', str(path))

        # The PPU hash of the game the signature was written for.
        write('race.txt', 'be8c27615beccf058308e16989545a6357027934')
        stops = query('timeline', '--type', 'spu-stop')['results']
        self.assertEqual(
            [(r['thread'], r['addr'], r['fields']['code'], r['fields']['count']) for r in stops],
            [('RawSPU[0x0000000]', '0xaba4', '0x1300', 2), ('worker', '0x200', '0x110', 1)],
        )
        (match,) = query('timeline', '--type', 'match')['results']
        self.assertEqual((match['gtime'], match['fields']['id']), (5.000001, 'blitz-spu0-spu1-race'))
        self.assertIn('SPU0 wipe slots', match['fields']['workaround'])
        summary = [r['type'] for r in query('log', 'summary')['results']]
        self.assertIn('match', summary)
        self.assertIn('spu-stop', summary)
        # Another game with the same stop code and address is not matched.
        write('other.txt', 'b' * 40)
        self.assertEqual(len(query('timeline', '--type', 'spu-stop')['results']), 2)
        self.assertEqual(query('timeline', '--type', 'match')['results'], [])

    def test_log_signatures_use_patches_and_preceding_calls(self):
        ppu = 'be8c27615beccf058308e16989545a6357027934'
        stop = '·W 0:00:30.500000 {RawSPU[0x0000000] Thread () [0x0aba4]} SPU: stop_and_signal(code=0x1300)'
        patch = (
            "·S 0:00:01.000000 PAT: Applied patch (hash='PPU-"
            + ppu
            + "', description='SPU0 wipe slots at job end too', "
            "author='fixture', patch_version='2.0', file_version='1.2') (<- 8)"
        )
        np_init = '·W 0:00:30.000000 {PPU[0x1000000] Thread (main_thread) [HLE:0x0155, LR:0x4863fc]} sceNp: sceNpInit(poolsize=0x20000)'

        def matched(name, *lines):
            path = self.path / name
            body = ['Current Time: 2026-04-01T12:00:00', '·! 0:00:00 SYS: PPU-' + ppu, *lines]
            path.write_text('\n'.join(body + ['·! 0:00:50 {Performance Sensor} PERF: sample']), encoding='utf-8')
            index = query('log', 'index', str(path))
            return index['header'].get('patches'), [
                r['fields']['id'] for r in query('timeline', '--type', 'match')['results']
            ]

        self.assertEqual(matched('race.txt', stop), (None, ['blitz-spu0-spu1-race']))
        self.assertEqual(
            matched('patched.txt', patch, stop), (['SPU0 wipe slots at job end too'], ['blitz-spu0-stop-unexplained'])
        )
        # sceNpInit just before the stop explains it, with or without the patch.
        self.assertEqual(matched('signin.txt', patch, np_init, stop)[1], ['blitz-np-init-stall'])
        self.assertEqual(matched('signin-unpatched.txt', np_init, stop)[1], ['blitz-np-init-stall'])
        # More than 2 s earlier it does not.
        early = np_init.replace('0:00:30.000000', '0:00:20.000000')
        self.assertEqual(matched('early.txt', early, stop)[1], ['blitz-spu0-spu1-race'])

    def test_gpu_tdr_signature_needs_interpreter_drain_and_no_main_loop(self):
        ppu = 'be8c27615beccf058308e16989545a6357027934'
        interp, multi = 'Async Recompiler with Shader Interpreter', 'Async Recompiler (multi-threaded)'
        drain, steady = (0, 600, 1200, 1800, 1900), (0, 600, 1200, 1800, 2400)
        head = ' {PPU[0x1000000] Thread (main_thread) [HLE:0x4000, LR:0x421114]} cellAudio: cellAudioPortOpen()'
        audio_loop = [f'·W 0:00:4{n // 10}.{n % 10}00000' + head for n in range(10, 100)]

        def run(name, mode, counts, loop=()):
            lines = ['Current Time: 2026-04-01T12:00:00', f'  Shader Mode: {mode}', '·! 0:00:00 SYS: PPU-' + ppu]
            for second, count in zip((10, 20, 30, 40, 50), counts):
                lines += [
                    f'·! 0:00:{second} {{PPU Syscall Usage Thread}} PPU: Usage',
                    f'  ⁂ sys_rsx_context_attribute [{count}]',
                ]
                if second == 40:
                    lines += loop
            lines += [
                '·E 0:00:52.000000 {RSX [0x0000001]} RSX: Vulkan device lost, the renderer will be replaced (VK_ERROR_DEVICE_LOST)',
                '·! 0:01:30 {Performance Sensor} PERF: sample',
            ]
            path = self.path / name
            path.write_text('\n'.join(lines), encoding='utf-8')
            query('log', 'index', str(path))
            return [r['fields']['id'] for r in query('timeline', '--type', 'match')['results']]

        self.assertEqual(run('tdr.txt', interp, drain), ['blitz-gpu-tdr-shader-interpreter'])
        # Another shader mode, no frame drain, or a main_thread loop just before: not hang #2.
        self.assertEqual(run('multi.txt', multi, drain), [])
        self.assertEqual(run('steady.txt', interp, steady), [])
        self.assertEqual(run('after-loop.txt', interp, drain, audio_loop), [])
        self.assertEqual([r['thread'] for r in query('loops')['results']], ['main_thread'])

    def test_gpu_drain_without_device_loss_and_patch_notes(self):
        ppu = 'be8c27615beccf058308e16989545a6357027934'
        fix = f"·S 0:00:00.276 PAT: Applied patch (hash='PPU-{ppu}', description='SPU0 wipe slots at job end too', author='Jonny')"
        odd = f"·S 0:00:00.277 PAT: Applied patch (hash='PPU-{ppu}', description='Mystery patch', author='Someone')"
        watchdog = f"·S 0:00:00.278 PAT: Applied patch (hash='PPU-{ppu}', description='SPU idle watchdog off (both loops)', author='Jonny')"
        stop1300 = '·W 0:01:05.000000 {RawSPU[0x0000000] Thread () [0x0aba4]} SPU: stop_and_signal(code=0x1300)'
        lost = '·E 0:01:25.000000 {RSX [0x0000001]} RSX: Vulkan device lost, the renderer will be replaced (VK_ERROR_DEVICE_LOST)'
        frozen = (0, 600, 1200, 1800, 2400, 3000, 3100, 3100, 3100)  # 600 per 10 s, a drop to 100, then 0 to the end

        def run(name, counts=frozen, extra=(), patches=(fix, odd)):
            lines = ['Current Time: 2026-04-01T12:00:00', '  Shader Mode: Async Recompiler with Shader Interpreter']
            lines += [*patches, '·! 0:00:00.300 SYS: PPU-' + ppu]
            for second, count in zip(range(10, 100, 10), counts):
                lines += [
                    f'·! 0:{second // 60:02}:{second % 60:02} {{PPU Syscall Usage Thread}} PPU: Usage',
                    f'  ⁂ sys_rsx_context_attribute [{count}]',
                ]
                lines += [line for after, line in extra if after == second]  # keep the log in time order
            lines.append('·! 0:01:35 {Performance Sensor} PERF: sample')
            path = self.path / name
            path.write_text('\n'.join(lines), encoding='utf-8')
            query('log', 'index', str(path))
            return query('timeline', '--type', 'match')['results']

        rows = run('drain.txt')
        self.assertEqual([(r['fields']['id'], r['gtime']) for r in rows], [('blitz-gpu-drain-no-device-lost', 80)])
        self.assertIn('the log ending before RPCS3 logged the device loss', rows[0]['summary'])
        notes = [r['summary'] for r in query('timeline', '--type', 'patch')['results']]
        self.assertEqual(len(notes), 2)
        self.assertIn('fix for hang #1', notes[0])
        self.assertIn('keep it on', notes[0])
        self.assertEqual(notes[1], 'patch Mystery patch — no notes for this patch in patches.json')
        # Frames come back, a device loss is logged, #1's stop, or the watchdog patch that hides #1: no label.
        ids = lambda rows: [r['fields']['id'] for r in rows]  # noqa: E731
        self.assertEqual(ids(run('recovered.txt', (*frozen[:-1], 3700))), [])
        self.assertNotIn('blitz-gpu-drain-no-device-lost', ids(run('lost.txt', extra=((80, lost),))))
        self.assertNotIn('blitz-gpu-drain-no-device-lost', ids(run('race.txt', extra=((60, stop1300),))))
        self.assertEqual(ids(run('watchdog.txt', patches=(fix, watchdog))), [])

    def test_files_movies_saves_and_read_bursts_for_any_game(self):
        loader = '{PPU[0x1000002] Thread (Loader) [0x01652090]} sys_fs: '
        pak = "'/dev_bdvd/PS3_GAME/USRDIR/data.pak', Mode: 0x0, Flags: 0x0"
        movie = "'/dev_bdvd/PS3_GAME/USRDIR/movies/intro.usm', Mode: 0x0, Flags: 0x0"
        lines = [
            'Current Time: 2026-04-01T12:00:00',
            f'·W 0:00:01.000000 {loader}sys_fs_open(): fd=3, Regular file, {pak}, Pos/Size: 0/1.000MB (0x0/0x100000), '
            'Read/Written: 0/0 (0x0/0x0)',
            f'·W 0:00:02.500000 {loader}sys_fs_close(fd=3): Regular file, {pak}, Pos/Size: 512.000KB/1.000MB '
            '(0x80000/0x100000), Read/Written: 512.000KB/0 (0x80000/0x0)',
            f'·W 0:00:03.000000 {loader}sys_fs_open(): fd=4, Regular file, {movie}, Pos/Size: 0/2.000MB (0x0/0x200000), '
            'Read/Written: 0/0 (0x0/0x0)',
            '·W 0:00:05.000000 {PPU[0x1000000] Thread (main_thread) [HLE:0x0155042c, LR:0x00518d08]} cellSaveData: '
            'cellSaveDataAutoSave2(version=0, dirName=“GAME00001”, errDialog=2)',
        ]
        # sys_fs_read counts: +3, then +52 (a burst), then +30 over 20 s with a block missing (15 per 10 s: none).
        for second, reads in [(10, 5), (20, 8), (30, 60), (50, 90)]:
            lines += [f'·! 0:00:{second} {{PPU Syscall Usage Thread}} PPU: Usage', f'  ⁂ sys_fs_read [{reads}]']
        lines.append('·! 0:00:55 {Performance Sensor} PERF: sample')
        log = self.path / 'files.txt'
        log.write_text('\n'.join(lines), encoding='utf-8')
        query('log', 'index', str(log))
        rows = [(r['type'], r['gtime'], r['summary'].split('  LR ')[0]) for r in query('files')['results']]
        self.assertEqual(
            rows,
            [
                ('file', 1, '/dev_bdvd/PS3_GAME/USRDIR/data.pak (1.0 MB), read 512.0 KB, open 1.5 s'),
                ('movie', 3, '/dev_bdvd/PS3_GAME/USRDIR/movies/intro.usm (2.0 MB), still open at the end of the log'),
                ('save', 5, 'cellSaveDataAutoSave2 GAME00001'),
                ('reads', 30, '52 file reads in 10 s'),
            ],
        )

    def test_faults_traced_to_unmapped_memory_and_rpcs3_warnings_for_any_game(self):
        loader = '{PPU[0x1000002] Thread (Loader) [liblv2: 0x01316948]} '
        rsx = '{RSX [0x02c417c]} '
        lines = [
            'Current Time: 2026-04-01T12:00:00',
            f'·W 0:00:01.000000 {loader}sys_mmapper: sys_mmapper_allocate_shared_memory(ipc_key=0xffff000000000000, '
            'size=0x100000, flags=0x400, mem_id=*0xd0040724)',
            f'·W 0:00:01.000100 {loader}sys_mmapper: sys_mmapper_map_shared_memory(addr=0x30000000, mem_id=0x8001000, flags=0x40000)',
            f'·W 0:00:01.000200 {loader}sys_rsx: sys_rsx_context_iomap(context_id=0x55555555, io=0x100000, ea=0x30000000, '
            'size=0x100000, flags=0x0)',
            # A second block that stays mapped, found by search_and_map.
            f'·W 0:00:01.500000 {loader}sys_mmapper: sys_mmapper_allocate_shared_memory(ipc_key=0xffff000000000000, '
            'size=0x10000, flags=0x200, mem_id=*0xd00409ec)',
            f'·W 0:00:01.500100 {loader}sys_mmapper: sys_mmapper_search_and_map(start_addr=0x20000000, mem_id=0x8002000, '
            'flags=0x40000, alloc_addr=*0x1340010)',
            f'·! 0:00:01.500200 {loader}sys_mmapper: sys_mmapper_search_and_map(): Found 0x20010000 address',
            f'·W 0:00:02.000000 {loader}sys_rsx: sys_rsx_context_iounmap(context_id=0x55555555, io=0x100000, size=0x100000)',
            f'·W 0:00:02.000100 {loader}sys_mmapper: sys_mmapper_unmap_shared_memory(addr=0x30000000, mem_id=*0xd00403d0)',
            f'·W 0:00:02.000200 {loader}sys_mmapper: sys_mmapper_free_shared_memory(mem_id=0x8001000)',
            f'·W 0:00:03.000000 {rsx}RSX: ROP reads from h0 without writing to it. Final value will be gathered.',
            f'·W 0:00:04.000000 {rsx}RSX: [PERFORMANCE WARNING] Invalidated resource pool has exceeded the desired limit. '
            'A trim will now be attempted. Current=257, Limit=256',
            f'·E 0:00:04.500000 {rsx}VM: Access violation reading location 0x20010040 (unmapped memory)',
            f'·F 0:00:05.000000 {rsx}VM: Access violation reading location 0x30004000 (unmapped memory)',
            f'·W 0:00:05.030000 {rsx}SYS: Emulation has been frozen! You can either use debugger tools to inspect '
            'current emulation state or terminate it.',
            '·! 0:00:09 {Performance Sensor} PERF: sample',
        ]
        log = self.path / 'mem.txt'
        log.write_text('\n'.join(lines), encoding='utf-8')
        query('log', 'index', str(log))
        rows = [(r['type'], r['gtime'], r['summary']) for r in query('mem')['results']]
        self.assertEqual(
            rows,
            [
                (
                    'mem',
                    4.5,
                    '0x20010040 was in shared memory 0x20010000-0x2001ffff (64.0 KB) mapped at 0:01.500 (line 7) by Loader, still mapped',
                ),
                (
                    'mem',
                    5,
                    '0x30004000 was in shared memory 0x30000000-0x300fffff (1.0 MB) unmapped at 0:02.000 (line 9) by Loader, '
                    '3.0 s before (mapped 0:01.000, line 3); in RSX I/O map 0x30000000-0x300fffff unmapped at 0:02.000 (line 8) '
                    'by Loader, 3.0 s before (mapped 0:01.000, line 4)',
                ),
                (
                    'frozen',
                    5.03,
                    'RPCS3 stopped emulation itself, 0.030 s after a fatal error on RSX: '
                    'Access violation reading location 0x30004000 (unmapped memory)',
                ),
            ],
        )
        trace = query('mem', '--addr', '0x300ff000')['results']
        self.assertEqual(
            [(r['type'], r['gtime'], r['summary']) for r in trace if r['type'] in ('map', 'unmap')],
            [
                ('map', 1.0001, 'shared memory 0x30000000-0x300fffff (1024 KB, mem_id 0x8001000) mapped'),
                ('map', 1.0002, 'RSX I/O mapping of 0x30000000-0x300fffff (io 0x100000) mapped'),
                ('unmap', 2, 'RSX I/O mapping of 0x30000000-0x300fffff (io 0x100000) removed'),
                ('unmap', 2.0001, 'shared memory 0x30000000-0x300fffff (1024 KB, mem_id 0x8001000) removed'),
            ],
        )
        warns = [(r['gtime'], r['summary'][:40]) for r in query('timeline', '--type', 'warn')['results']]
        self.assertEqual(warns, [(4, '[PERFORMANCE WARNING] Invalidated resour')])
        # Text output cites the source log line (as grep -n counts it) of each event.
        with redirect_stdout(io.StringIO()) as out:
            main(['mem', '--addr', '0x300ff000'])
        text = out.getvalue().splitlines()
        self.assertTrue(text[1].endswith('[line 3]') and text[2].endswith('[line 4]'), text[1:3])
        self.assertTrue(any(t.startswith('0:05.000') and t.endswith('[line 14]') for t in text), text)
        self.assertEqual(lines[13].split(' {')[0], '·F 0:00:05.000000')

    def test_silent_hang_syscall_stops_unknown_frames_console_and_pinned_cores(self):
        main = '{PPU[0x1000000] Thread (main_thread) [0x00b34804]} '
        voice = '{PPU[0x100002a] Thread (multi_voice thread) [0x00b34804]} '
        lines = ['Current Time: 2026-04-01T12:00:00']
        totals = dict.fromkeys(('sys_gpio_set', '_sys_lwcond_signal', 'sys_mutex_lock', 'sys_event_queue_receive'), 0)
        steady = [f'sys_keep_{i}' for i in range(7)]  # more than the six the summary shows
        for block in range(1, 10):
            # The game runs until 0:55: sys_gpio_set and lwcond signals stop then and never return,
            # sys_event_queue_receive falls to a trickle and sys_mutex_lock keeps its pace.
            add = {'sys_mutex_lock': 5000, 'sys_event_queue_receive': 15000 if block <= 6 else 1000}
            add.update(dict.fromkeys(steady, 1000))
            if block <= 6:
                add.update(sys_gpio_set=300, _sys_lwcond_signal=5000)
            if block in (2, 5):
                add['sys_rsx_context_attribute'] = 2  # called now and then, not once per frame
            lines.append(
                f'·! 0:{block * 10 // 60:02}:{block * 10 % 60:02}.000000 {{PPU Syscall Usage Thread}} PPU: PPU Syscall Usage Stats:'
            )
            for name, n in add.items():
                totals[name] = totals.get(name, 0) + n
                lines.append(f'\t⁂ {name} [{totals[name]}]')
        lines += [
            f'·! 0:00:20.000000 {main}sys_tty: sys_tty_write(): “Avg. FPS below 1 (E=1152 ms) frame #4007.“ << endl',
            f'·! 0:00:21.000000 {main}sys_tty: sys_tty_write(): “Avg. FPS below 1 (E=1212 ms) frame #4010.“ << endl',
            f'·! 0:00:45.000000 {main}sys_tty: sys_tty_write(): “Avg. FPS below 1 (E=900 ms) frame #5000.“ << endl',
            '·! 0:01:05.000000 {Performance Sensor} PERF: CPU Usage: Total: 24.3%, Cores: 100.0%, 3.1%, 93.7%, 0.0%, '
            'RAM Usage: 18121MB (Peak: 20667MB)',
        ]
        lines += [
            f'·! 0:00:{30 + i * 0.3:09.6f} {voice}sys_tty: sys_tty_write(): “Problem creating headset device.“ << endl'
            for i in range(50)
        ]
        # Sort by time, keeping each usage list's count lines (no prefix) after their header.
        groups = []
        for s in lines[1:]:
            if s.startswith('·'):
                groups.append([s])
            else:
                groups[-1].append(s)
        lines = lines[:1] + [s for g in sorted(groups, key=lambda g: g[0][3:18]) for s in g]
        log = self.path / 'hang.txt'
        log.write_text('\n'.join(lines), encoding='utf-8')
        query('log', 'index', str(log))
        summary = query('log', 'summary')
        self.assertTrue(summary['header']['frames_per_interval'].startswith('unknown: sys_rsx_context_attribute'))
        rates = [r for r in query('rate')['results'] if r['type'] == 'rate' and r['summary'] != 'baseline']
        self.assertTrue(rates and all(r['summary'].startswith('frames unknown / 10.00s') for r in rates))
        self.assertFalse(any(r['fields']['flag'] == 'zero' for r in rates))
        usage = [r for r in query('quiet')['results'] if r['type'] == 'usage']
        self.assertEqual(len(usage), 1)
        self.assertEqual(usage[0]['gtime'], 60)
        self.assertEqual(
            usage[0]['summary'],
            'Between 0:50.000 and 1:00.000 these calls stopped and never came back (rate before): '
            '_sys_lwcond_signal (500/s), sys_gpio_set (30/s); fell: sys_event_queue_receive 1500/s to 100/s; '
            'kept their pace: sys_mutex_lock (500/s), ' + ', '.join(f'sys_keep_{i} (100/s)' for i in range(6, -1, -1)),
        )
        short = [r for r in query('log', 'summary')['results'] if r['type'] == 'usage'][0]['summary']
        self.assertTrue(short.endswith('sys_keep_2 (100/s) and 2 more (quiet or rate list all)'), short)
        self.assertNotIn('full_text', usage[0]['fields'])
        # One interval against the one before: what stopped and what kept its pace.
        at = {r['syscall']: r for r in query('calls', '--at', '1:10')['results']}
        self.assertEqual(
            (at['sys_gpio_set']['rate'], at['sys_gpio_set']['before'], at['sys_gpio_set']['status']), (0, 30, 'stopped')
        )
        self.assertEqual(at['_sys_lwcond_signal']['status'], 'stopped')
        self.assertEqual(
            (at['sys_mutex_lock']['rate'], at['sys_mutex_lock']['before'], at['sys_mutex_lock']['status']),
            (500, 500, 'same pace'),
        )
        window = {r['syscall']: r for r in query('calls', '--from', '0:20', '--to', '1:00')['results']}
        self.assertEqual((window['sys_gpio_set']['rate'], window['sys_gpio_set']['intervals']), (30, 4))
        self.assertEqual(window['sys_event_queue_receive']['last_rate'], 1500)
        tty = [(r['gtime'], r['summary'], r['fields']['count']) for r in query('timeline', '--type', 'tty')['results']]
        self.assertEqual(
            tty,
            [
                (20, 'Avg. FPS below 1 (E=1152 ms) frame #4007.', 2),
                (30, 'Problem creating headset device.', 50),
                (45, 'Avg. FPS below 1 (E=900 ms) frame #5000.', 1),
            ],
        )
        perf = query('perf')['results'][0]
        self.assertEqual(perf['fields']['pinned'], 2)
        self.assertIn('(2 of 4 cores at 90% or more: 100%, 93.7%)', perf['summary'])

    def test_loop_at_the_same_pace_through_the_stop_is_background_and_final_silence_marks_a_stop(self):
        main_t = '{PPU[0x1000000] Thread (main_thread) [0x00b34804]} '
        voice = '{PPU[0x100002a] Thread (multi_voice thread) [0x00b34804]} '
        late = '{PPU[0x100002b] Thread (late_thread) [0x00b34804]} '
        slow = '{PPU[0x100002c] Thread (slow_thread) [0x00b34804]} '
        lines, totals = [], {}

        def at(t):
            return f'{int(t // 3600)}:{int(t % 3600 // 60):02}:{t % 60:09.6f}'

        for block in range(1, 19):  # usage lists every 10 s to 3:00; the game's calls stop at 1:40-1:50
            add = {'sys_mutex_lock': 5000}
            if block <= 11:
                add.update(sys_gpio_set=300, _sys_lwcond_signal=5000)
            lines.append(f'·! {at(block * 10)} {{PPU Syscall Usage Thread}} PPU: PPU Syscall Usage Stats:')
            for name, n in add.items():
                totals[name] = totals.get(name, 0) + n
                lines.append(f'\t⁂ {name} [{totals[name]}]')
        call = 'sys_event_queue_create(equeue_id=*0xd0000000, attr=*0xd0000010, event_queue_key=0x0, size=0x7f)'
        lines += [f'·! {at(5 + i * 0.5)} {voice}sys_event: {call}' for i in range(350)]  # 0:05 to 3:00, 2/s
        lines += [f'·! {at(100 + i * 0.5)} {late}sys_event: {call}' for i in range(160)]  # 1:40 to 3:00
        # 2/s from 0:05, then 0.5/s from 1:45: it slowed when the game stopped, so it may be part of the stop.
        lines += [f'·! {at(5 + i * 0.5)} {slow}sys_event: {call}' for i in range(200)]
        lines += [f'·! {at(105 + i * 2)} {slow}sys_event: {call}' for i in range(38)]
        lines += [
            f'·! {at(t)} {main_t}sys_timer: sys_timer_usleep(sleep_time=100)' for t in (1, 20, 40, 60, 80, 100, 112)
        ]
        groups = []
        for s in lines:
            if s.startswith('·'):
                groups.append([s])
            else:
                groups[-1].append(s)
        lines = ['Current Time: 2026-04-01T12:00:00'] + [
            s
            for g in sorted(
                groups,
                key=lambda g: sum(float(x) * m for x, m in zip(g[0].split()[1].split(':'), (3600, 60, 1))),
            )
            for s in g
        ]
        log = self.path / 'background.txt'
        log.write_text('\n'.join(lines), encoding='utf-8')
        query('log', 'index', str(log))
        loops = {r['thread']: r for r in query('loops', '--full')['results']}
        voice_loop = loops['multi_voice thread']
        self.assertTrue(voice_loop['fields']['background'])
        self.assertEqual((voice_loop['fields']['pace_before'], voice_loop['fields']['pace_after']), (2, 2))
        self.assertIn(
            '(background: 2.0/s for 95 s before the calls stopped at 1:40.0–1:50.0 and 2.0/s after: '
            'it ran while the game worked, so it is not what stopped it)',
            voice_loop['summary'],
        )
        # Started at the stop: too late to call it background.
        self.assertNotIn('background', loops['late_thread']['fields'])
        self.assertNotIn('background', loops['slow_thread']['fields'])
        rows = {r['thread']: r for r in query('threads')['results']}
        self.assertEqual(rows['main_thread']['final_silence'], 'longest')  # 68 s after 20 s silences
        with redirect_stdout(io.StringIO()) as text:
            main(['threads'])
        self.assertIn(
            'then silent 68.0 s to the end (longer than any silence before it: where this thread stopped)',
            text.getvalue(),
        )

    def test_thread_activity_audio_settings_and_known_issues(self):
        main_t = '{PPU[0x1000000] Thread (main_thread) [0x00b34804]} '
        voice = '{PPU[0x100002a] Thread (multi_voice thread) [0x00b34804]} '
        lines = [
            'Current Time: 2026-04-01T12:00:00',
            'Video:',
            '  Renderer: Vulkan',
            'Audio:',
            '  Renderer: Cubeb',
            '  Audio Device: "Speakers (Pat Doe Headset)"',
            '  Microphone Type: "Standard"',
            '  Microphone Devices: "@@@Mic of Pat@@@Second mic@@@@@@"',
            'Input/Output:',
            '  Camera: "Null"',
            '·! 0:00:00.400000 SYS: Title: Some Game',
            '·! 0:00:00.400001 SYS: Serial: BLUS00001',
            f'·! 0:00:01.000000 {main_t}sys_timer: sys_timer_usleep(sleep_time=100)',
            f'·! 0:00:01.500000 {voice}sys_tty: sys_tty_write(): “Problem creating headset device.“ << endl',
            '·! 0:00:02.000000 {SPUW.1} SPU: worker started',
            '·! 0:00:03.000000 {SPUW.2} SPU: worker started',
            '·! 0:00:29.000000 {SPUW.1} SPU: worker idle',
            f'·! 0:00:30.000000 {main_t}sys_timer: sys_timer_usleep(sleep_time=100)',
            '·! 0:00:31.000000 {SPUW.2} SPU: worker idle',
            f'·! 0:00:50.000000 {voice}sys_tty: sys_tty_write(): “Problem creating headset device.“ << endl',
        ]
        log = self.path / 'threads.txt'
        log.write_text('\n'.join(lines), encoding='utf-8')
        query('log', 'index', str(log))
        header = query('log', 'summary')['header']
        self.assertEqual(
            {
                k: header[k]
                for k in ('Renderer', 'Audio Renderer', 'Audio Device', 'Microphone Type', 'Microphone Devices')
            },
            {
                'Renderer': 'Vulkan',
                'Audio Renderer': 'Cubeb',
                'Audio Device': 'set (name not shown)',
                'Microphone Type': 'Standard',
                'Microphone Devices': '2 set (names not shown)',
            },
        )
        self.assertNotIn('Pat', json.dumps(header))
        self.assertNotIn('Camera', header)
        self.assertIn('known RPCS3 bug for Some Game (BLUS00001)', header['known_issues'])
        self.assertIn('https://github.com/RPCS3/rpcs3/issues?q=is%3Aissue+%22Some+Game%22', header['known_issues'])
        self.assertIn('https://rpcs3.net/compatibility?g=BLUS00001', header['known_issues'])

        out = query('threads')
        self.assertEqual(out['header']['logging_at_end'], ['multi_voice thread'])
        rows = {r['thread']: r for r in out['results']}
        self.assertEqual([r['thread'] for r in out['results'][:3]], ['multi_voice thread', 'SPUW.*', 'main_thread'])
        pool = rows['SPUW.*']
        self.assertEqual(
            (pool['threads'], pool['lines'], pool['first'], pool['last'], pool['latest']), (2, 4, 2, 31, 'SPUW.2')
        )
        self.assertEqual((rows['main_thread']['first_line'], rows['main_thread']['last_line']), (13, 18))
        main_row = rows['main_thread']
        self.assertEqual((main_row['longest_gap'], main_row['gap_from'], main_row['gap_line']), (29, 1, 18))
        self.assertEqual(main_row['silent_to_end'], 20)
        self.assertEqual(main_row['final_silence'], 'usual')  # it was quiet longer (29 s) before
        self.assertIsNone(rows['multi_voice thread']['silent_to_end'])
        self.assertNotIn('final_silence', rows['multi_voice thread'])
        self.assertEqual(main_row['last_text'], 'sys_timer_usleep(sleep_time=100)')
        # A part of a thread name selects it, as the MCP tools say.
        raw = query('timeline', '--thread', 'multi_voice', '--type', 'raw')['results']
        self.assertEqual([r['line'] for r in raw], [14, 20])
        after = query('threads', '--from', '0:32')
        self.assertEqual([r['thread'] for r in after['results']], ['multi_voice thread'])
        self.assertEqual([r['thread'] for r in after['silent']][:2], ['SPUW.*', 'main_thread'])
        full = [r['thread'] for r in query('threads', '--full')['results']]
        self.assertIn('SPUW.1', full)
        self.assertIn('SPUW.2', full)
        with redirect_stdout(io.StringIO()) as text:
            main(['threads', '--from', '0:32'])
        self.assertIn('Silent in this window (logged before it): SPUW.* ×2 last at 0:31.000 [line 19]', text.getvalue())

    def test_log_search_first_usage_list_and_pads(self):
        main_t = '{PPU[0x1000000] Thread (main_thread) [0x00b34804]} '
        lines = [
            'Current Time: 2026-04-01T12:00:00',
            "·! 0:00:00.100000 {Gui Pad Thread} GUI: gui_pad_thread: Pad 0: device='Pat Doe Pad', handler=XInput, VID=0x54c, PID=0x268, class_type=0x0, class_profile=0x0",
            "·! 0:00:00.700000 {Pad Thread} Input: Pad 0: device='Pat Doe Pad', handler=DualShock 3, VID=0x54c, PID=0x268, class_type=0x0, class_profile=0x0",
            "·! 0:00:00.700001 {Pad Thread} Input: Pad 1: device='Null', handler=Null, VID=0x0, PID=0x0, class_type=0x0, class_profile=0x0",
            "·! 0:00:00.700002 {Pad Thread} Input: Pad 2: device='Null', handler=Null, VID=0x0, PID=0x0, class_type=0x0, class_profile=0x0",
            '·! 0:00:00.800000 ppu_loader: **** cellGame import: [cellGameDataCheck] (0xdb9819f3) -> 0xa9ff68',
            f'·W 0:00:05.000000 {main_t}cellGame: cellGameDataCheck(type=3)',
            f'·W 0:00:06.000000 {main_t}cellGame: cellGameDataCheck(type=3)',
            f'·E 0:00:07.000000 {main_t}cellGame: cellGameDataCheck(): directory not found',
            '·! 0:00:20.000000 {PPU Syscall Usage Thread} PPU: PPU Syscall Usage Stats:',
            '\t⁂ sys_ppu_thread_yield [1000000]',
            '\t⁂ sys_fs_read [300]',
            '·! 0:00:30.000000 {PPU Syscall Usage Thread} PPU: PPU Syscall Usage Stats:',
            '\t⁂ sys_ppu_thread_yield [1500000]',
            '\t⁂ sys_fs_read [400]',
            '\t⁂ sys_timer_usleep [90]',
            '·! 0:00:40.000000 {PPU Syscall Usage Thread} PPU: PPU Syscall Usage Stats:',
            '\t⁂ sys_ppu_thread_yield [2000000]',
            '\t⁂ sys_timer_usleep [190]',
        ]
        log = self.path / 'search.txt'
        log.write_text('\n'.join(lines), encoding='utf-8')
        query('log', 'index', str(log))
        header = query('log', 'summary')['header']
        # The emulation pad thread's list wins over the GUI's; device names stay hidden.
        self.assertEqual(header['Pads'], 'Pad 0 DualShock 3 (VID 0x54c, PID 0x268); 2 more ports empty (Null)')
        self.assertNotIn('Pat Doe', json.dumps(header))

        found = query('search', 'CELLGAMEDATACHECK')
        self.assertEqual((found['header']['lines'], found['header']['distinct']), (4, 3))
        rows = found['results']
        self.assertEqual([r['line'] for r in rows], [6, 7, 9])
        self.assertEqual((rows[1]['count'], rows[1]['first'], rows[1]['last'], rows[1]['last_line']), (2, 5, 6, 8))
        self.assertEqual(rows[2]['level'], 'E')
        self.assertEqual(len(query('search', 'cellGameDataCheck', '--thread', 'main', '--from', '6')['results']), 2)
        self.assertEqual(query('search', 'Usage Stats:')['header']['lines'], 3)  # channel and text both searched

        # The first usage list: each call's total since the start, and in a window that opens with it.
        first = {r['syscall']: r for r in query('calls', '--at', '0:10')['results']}
        self.assertEqual(
            (first['sys_ppu_thread_yield']['so_far'], first['sys_ppu_thread_yield']['status']), (1000000, 'first list')
        )
        later = {r['syscall']: r for r in query('calls', '--at', '0:30')['results']}
        self.assertEqual(later['sys_timer_usleep']['so_far'], 90)
        self.assertIsNone(later['sys_timer_usleep']['rate'])
        window = {r['syscall']: r for r in query('calls')['results']}
        self.assertEqual(
            (window['sys_ppu_thread_yield']['so_far'], window['sys_ppu_thread_yield']['so_far_at']), (1000000, 20)
        )
        self.assertEqual(window['sys_ppu_thread_yield']['rate'], 50000)
        self.assertEqual((window['sys_timer_usleep']['so_far_at'], window['sys_timer_usleep']['rate']), (30, 10))
        with redirect_stdout(io.StringIO()) as out:
            main(['calls', '--at', '0:30'])
        text = out.getvalue()
        self.assertIn("RPCS3's first usage list is at 0:20.000 [line 10]", text)
        self.assertIn('sys_timer_usleep first listed (90 so far)', text)
        self.assertIn("RPCS3 counts each call over all the game's PPU threads together", text)
        self.assertIn('which thread', query('calls', '--at', '0:30')['header']['threads'])

    def test_thread_ids_long_lines_and_spu_compiler_notes(self):
        one = '{PPU[0x1000009] Thread (CThread) [0x00b34804]} '
        two = '{PPU[0x1000010] Thread (CThread) [0x00b34804]} '
        main_t = '{PPU[0x1000000] Thread (main_thread) [0x00b34804]} '
        long_error = "Trophy: Failed to copy TROPUSR.DAT from '" + 'a/' * 80 + "' to 'b' (error=Not found)"
        lines = [
            'Current Time: 2026-04-01T12:00:00',
            f'·! 0:00:01.000000 {one}cellSaveData: first CThread',
            f'·E 0:00:02.000000 {two}{long_error}',
            f'·! 0:00:03.000000 {main_t}sys_timer: sys_timer_usleep(sleep_time=100)',
            '·! 0:00:04.000000 {SpursKernel0} SPU: [0x06f38] GETLLAR pattern entry point',
            '·! 0:00:04.500000 {SpursKernel0} SPU: SPU block is a loop at [0x06f10 -> 0x06f54]',
        ]
        log = self.path / 'ids.txt'
        log.write_text('\n'.join(lines), encoding='utf-8')
        query('log', 'index', str(log))
        # An id picks one of the threads that share a name; with a name, both must match.
        raw = query('timeline', '--thread', 'PPU 0x1000010', '--type', 'raw')['results']
        self.assertEqual([r['line'] for r in raw], [3])
        self.assertEqual(
            [
                r['line']
                for r in query('timeline', '--thread', 'PPU[0x1000000] main_thread', '--type', 'raw')['results']
            ],
            [4],
        )
        self.assertEqual(query('timeline', '--thread', 'PPU[0x1000000] CThread', '--type', 'raw')['results'], [])
        self.assertEqual(
            [r['line'] for r in query('timeline', '--thread', '0x1000010', '--type', 'error')['results']], [3]
        )
        self.assertEqual([r['line'] for r in query('search', 'CThread', '--thread', '0x1000009')['results']], [2])
        group = {r['thread']: r for r in query('threads')['results']}['CThread']
        self.assertEqual((group['threads'], group['ids']), (2, ['0x1000009', '0x1000010']))
        self.assertEqual([r['tid'] for r in query('threads', '--thread', '0x1000010')['results']], ['0x1000010'])
        # A long line keeps its end.
        error = query('timeline', '--type', 'error')['results'][0]['summary']
        self.assertTrue(error.endswith("(error=Not found)"), error)
        self.assertIn(' … ', error)
        self.assertLessEqual(len(error), 180)
        # SPU recompiler notes are marked as notes about compiling, wherever they show.
        spu = [r for r in query('timeline', '--type', 'raw', '--thread', 'SpursKernel0')['results']]
        self.assertTrue(all('SPU recompiler note' in r['summary'] for r in spu), spu)
        self.assertTrue({r['thread']: r for r in query('threads')['results']}['SpursKernel0']['compiler_note'])
        self.assertTrue(query('search', 'GETLLAR')['results'][0]['compiler_note'])
        self.assertFalse(query('search', 'usleep')['results'][0]['compiler_note'])

    def test_header_game_and_settings_and_crash_state_at_a_fatal_error(self):
        main = '{PPU[0x1000000] Thread (main_thread) [0x0061c00c]} '
        rsx = '{RSX [0x02c417c]} '
        ppu_context = [
            "PPU[0x1000000] main_thread's thread context:",
            'PPU[0x1000000]; State: 0x4[w]',
            'In function: sys_timer_usleep',
            '',
            'Call stack:',
            '=========',
            '0x00815658 (0x0) called',
            '> from 0x00821af0 (sp=0xd00405b0)',
            '',
        ]
        lines = [
            'Current Time: 2026-04-01T12:00:00',
            'Video:',
            '  Renderer: Vulkan',
            '  Write Color Buffers: true',
            '  Strict Texture Flushing: false',
            'Audio:',
            '  Renderer: Cubeb',
            '·! 0:00:00.400000 SYS: Title: Some Game',
            '·! 0:00:00.400001 SYS: Serial: BLUS00001',
            '·! 0:00:00.400002 SYS: Applying database config',
            # RPCS3 also writes main_thread's context at boot; no fatal error follows, so it is not crash state.
            f'·! 0:00:04.000000 {main}PPU: ',
            *ppu_context,
            f'·! 0:00:04.100000 {main}sys_tty: tick',
            f'·! 0:00:09.000000 {rsx}VM: ',
            *ppu_context,
            "rsx::thread's thread context:",
            'RSX[0x55555555]; State: 0x4[w]',
            'Call stack:',
            '=========',
            '0x002c4114 (0x0) called',
            '[002c4104] ( )    NV406E semaphore: acquire: 0x3',
            '[002c417c] ( )    Texture 0: false, Min/Max LOD: 0/15',
            '[002c4184] ( )    NV4097_SET_TEXTURE_FILTER: 0x01012000',
            "rsx::thread's thread context:",
            'FIFO: EXEC=0x2c4114, GET=0x02c417c, PUT=0x02c417c, REF=0x0000000b',
            f'·F 0:00:09.000100 {rsx}VM: Access violation reading location 0x727af000 (unmapped memory)',
            '·! 0:00:12 {Performance Sensor} PERF: sample',
            '·! 0:00:13.000000 {Emulation Join Thread} SYS: ',
            'Accumulated RPCS3 TTY:',
            '',
            'game says hello',
            '·! 0:00:13.100000 {Emulation Join Thread} SYS: All CPU threads have been stopped.',
        ]
        log = self.path / 'context.txt'
        log.write_text('\n'.join(lines), encoding='utf-8')
        query('log', 'index', str(log))
        # The empty first line of each block without a log prefix says what follows it.
        raw = {r['line']: r['summary'] for r in query('timeline', '--type', 'raw', '--full')['results']}
        self.assertEqual(
            raw[11],
            '(thread-context dump for main_thread, with no fatal error: lines 12–20; timeline types ["context"] reads it)',
        )
        self.assertEqual(
            raw[22],
            '(thread-context dump for main_thread, RSX at the fatal error: lines 23–41; timeline types ["context"] reads it)',
        )
        self.assertEqual(raw[44], "(RPCS3's copy of the game's TTY output: lines 45–47)")
        header = query('log', 'summary')['header']
        self.assertEqual(
            {
                k: header.get(k)
                for k in ('title', 'serial', 'Renderer', 'Write Color Buffers', 'Strict Texture Flushing')
            },
            {
                'title': 'Some Game',
                'serial': 'BLUS00001',
                'Renderer': 'Vulkan',
                'Write Color Buffers': 'true',
                'Strict Texture Flushing': 'false',
            },
        )
        self.assertIn('applied', header['database_config'])
        rows = [
            (r['type'], r['gtime'], r['thread'], r['summary'])
            for r in query('mem')['results']
            if r['type'] == 'context'
        ]
        self.assertEqual(
            rows,
            [
                (
                    'context',
                    4,
                    'main_thread',
                    "main_thread's state at 0:04.000, written with no fatal error (where the thread was then, not a "
                    'crash state): 0x4[w]; in sys_timer_usleep; call stack 0x815658 < 0x821af0',
                ),
                (
                    'context',
                    9,
                    'main_thread',
                    "main_thread's state when RSX hit the fatal error: 0x4[w]; in sys_timer_usleep; the log does not say "
                    'what it waits on, so this alone does not tie it to RSX; call stack 0x815658 < 0x821af0',
                ),
                (
                    'context',
                    9,
                    'RSX',
                    "RSX's state at its own fatal error: 0x4[w]; FIFO EXEC=0x2c4114, GET=0x02c417c, PUT=0x02c417c, "
                    'REF=0x0000000b; last commands: [002c4104] NV406E semaphore: acquire: 0x3 | '
                    '[002c417c] Texture 0: false, Min/Max LOD: 0/15',
                ),
            ],
        )

    def test_fatal_error_place_leads_the_summary_with_gpu_driver_and_vram_limit(self):
        rsx = '{RSX [0x58749cc]} '
        before = [
            'Current Time: 2026-04-01T12:00:00',
            'Video:',
            '  Renderer: Vulkan',
            '  Vulkan:',
            '    VRAM allocation limit (MB): 4096',
            "·A 0:00:00.196884 {Vulkan Device Enumeration Thread} RSX: Found Vulkan-compatible GPU: 'Some GPU' running on driver 1.2.3.4",
            '·! 0:00:00.400000 SYS: Title: Some Game',
            '·! 0:00:00.400001 SYS: Serial: BLUS00001',
        ]
        prefixed = sum(1 for line in before if line.startswith('·')) + 2  # the dump's opening line and the fatal
        # Enough lines that the fatal error is the last of a full insert batch: its place is joined after it is stored.
        filler = [f'·! 0:00:{1 + i / 10000:09.6f} {{Some Thread}} SYS: tick {i}' for i in range(2048 - prefixed)]
        lines = [
            *before,
            *filler,
            f'·! 0:00:09.000000 {rsx}SYS: ',
            "PPU[0x1000000] main_thread's thread context:",
            'PPU[0x1000000]; State: 0x224[w|s|mem]',
            'In function: sys_semaphore_wait',
            "rsx::thread's thread context:",
            'FIFO: EXEC=0x58748c0, GET=0x58749cc, PUT=0x5882b80, REF=0x00000001',
            f'·F 0:00:09.000100 {rsx}SIG: Thread terminated due to fatal error: Verification failed (object: 0x0)',
            r"(in file D:\a\rpcs3\rpcs3\rpcs3\Emu\RSX\VK\VKDraw.cpp:806[:3], in function 'bool VKGSRender::bind_texture_env(void)') (error=Not enough memory resources are available to process this command. (0x8))",
            f'·W 0:00:09.012000 {rsx}SYS: Emulation has been frozen! You can either use debugger tools to inspect current emulation state or terminate it.',
            '·! 0:00:12 {Performance Sensor} PERF: sample',
        ]
        log = self.path / 'fatal.txt'
        log.write_text('\n'.join(lines), encoding='utf-8')
        query('log', 'index', str(log))
        place = (
            r"Verification failed (object: 0x0) (in file Emu\RSX\VK\VKDraw.cpp:806[:3], "
            "in function 'bool VKGSRender::bind_texture_env(void)') (error=Not enough memory resources"
        )
        header = query('log', 'summary')['header']
        self.assertEqual((header['gpu'], header['gpu_driver']), ('Some GPU', '1.2.3.4'))
        self.assertEqual(header['VRAM allocation limit (MB)'], '4096')
        self.assertIn('0:09.000 RSX: Thread terminated due to fatal error: ' + place, header['fatal'])
        self.assertIn('not proof of the cause)', header['fatal'])
        self.assertIn('[line 2058]; RPCS3 stopped emulation itself at 0:09.012 [line 2060]', header['fatal'])
        self.assertTrue(
            header['fatal'].endswith(
                'RPCS3 wrote the state of main_thread, RSX at the fatal error (timeline types ["context"]). '
                'To a player, RPCS3 stopping on a fatal error looks like the picture freezing or going black and the '
                'game no longer responding: reports describe that, not the log line.'
            )
        )
        found = query('search', 'bind_texture_env')['results']  # the stored line carries its place
        self.assertEqual([(r['level'], r['line']) for r in found], [('F', 2058)])
        self.assertIn(place, found[0]['text'])
        with redirect_stdout(io.StringIO()) as text:
            main(['search', 'bind_texture_env'])
        self.assertIn('(0x8))', text.getvalue())  # a fatal error is printed whole, not cut in the middle
        events = {r['type']: r['summary'] for r in query('timeline', '--type', 'error', '--type', 'frozen')['results']}
        self.assertIn(place, events['error'])
        self.assertIn(
            '0.012 s after a fatal error on RSX: Thread terminated due to fatal error: ' + place, events['frozen']
        )
        self.assertIn("the thread's last OS error code", events['frozen'])

    def test_kernel_explorer_dump_threads_waits_and_a_deadlock_circle(self):
        log = self.path / 'kex.txt'
        log.write_text(
            '\n'.join(
                [
                    '·S 0:00:01.000000 SYS: Booting',
                    '·! 0:00:05.000000 {PPU[0x1000000] Thread (main_thread) [HLE:0x4000, LR:0x10]} sys: tick()',
                ]
            )
            + '\n',
            encoding='utf-8',
        )
        query('log', 'index', str(log))
        with redirect_stderr(io.StringIO()) as err, self.assertRaises(SystemExit):
            query('kernel')
        self.assertIn('Utilities > Kernel Explorer > Log All', err.getvalue())
        log.write_text(
            '\n'.join(
                [
                    '·S 0:00:01.000000 SYS: Booting',
                    '·S 0:00:09.500000 SYS: Kernel Explorer: Toy Game [BLUS00000]',
                    ' Process 0x00000001: Total Memory Usage: 0x1000/0x2000 (0.00/0.01 MB)',
                    '  Mutexes (2)',
                    '   Mutex 0x85000100: “mA”, PRIO, Owner: 0x1000000, Locks: 1, Key: 00, Conds: 0 (1)',
                    '    Waiter: ID: 0x1000001',
                    '   Mutex 0x85000200: “idle”, PRIO, Owner: 00, Locks: 0, Key: 00, Conds: 1',
                    '  Condition Variables (1)',
                    '   Cond 0x86000300: “cv”, PRIO, Mutex: 0x85000200, Key: 00 (1)',
                    '    Waiter: ID: 0x1000002',
                    '  Light Weight Mutexes (1)',
                    '   LWMutex 0x95000400: “lwB”, PRIO, Owner: 0x1000001, Locks: 1, Signal: 00, Control: *0x10000 (1)',
                    '    Waiter: ID: 0x1000000',
                    '  PPU Threads (3)',
                    '   PPU 0x1000000: PRIO: 1001, “main_thread”Joiner: detached, Status: SLEEP, State: 0x224[w|s|mem], '
                    'In func: “_sys_lwmutex_lock” (4.0s)',
                    '   PPU 0x1000001: PRIO:  500, “worker”Joiner: detached, Status: SLEEP, State: 0x224[w|s|mem], '
                    'In func: “sys_mutex_lock” (3.5s)',
                    '   PPU 0x1000002: PRIO:  600, “audio”Joiner: detached, Status: SLEEP, State: 0x224[w|s|mem], '
                    'In func: “sys_cond_wait” (1.2s)',
                    '  SPU Threads (2)',
                    '   SPU 0x0000000: “”, State: 0x5[STOP|w], Type: Raw, Func: "" (1)',
                    '    Interrupt Tag 0: ID: 0xa006700, Mask: 0x7, Status: 0x0',
                    '   SPU 0x0000100: “mixer”, State: 0x4[w], Type: Threaded, Func: ""',
                    '',
                    '·! 0:00:10.000000 {PPU[0x1000002] Thread (audio) [HLE:0x4000, LR:0x10]} sys: tick()',
                ]
            )
            + '\n',
            encoding='utf-8',
        )
        query('log', 'index', str(log))
        self.assertIn(
            '[line 2]: Kernel Explorer dump; kernel (MCP kernel) reads it', query('log', 'summary')['header']['kernel']
        )
        event = [r for r in query('timeline', '--type', 'kernel')['results'] if r['type'] == 'kernel']
        self.assertEqual((len(event), event[0]['line']), (1, 2))
        self.assertIn(
            '2 locks held, 3 threads wait on a kernel object; deadlock: main_thread waits on LWMutex 0x95000400',
            event[0]['summary'],
        )
        out = query('kernel')
        h, rows = out['header'], out['results']
        self.assertEqual((h['title'], h['line'], h['last_line'], h['note']), ('Toy Game [BLUS00000]', 2, 21, None))
        self.assertEqual([s['stopped'] for s in h['spu']], [True, False])
        self.assertIn('; SPU Raw 0x0000000 stopped (0x5[STOP|w])', event[0]['summary'])
        self.assertEqual(
            h['verdict'],
            [
                'deadlock: main_thread waits on LWMutex 0x95000400 “lwB” held by worker, '
                'worker waits on Mutex 0x85000100 “mA” held by main_thread',
                'Stopped SPU threads: Raw 0x0000000 0x5[STOP|w] [line 19]. ' + kernel.SPU_STOPPED,
            ],
        )
        self.assertEqual([r['thread'] for r in rows], ['main_thread', 'worker', 'audio'])
        self.assertEqual(
            rows[1]['waits'],
            'waits on Mutex 0x85000100 “mA” held by main_thread 0x1000000; holds LWMutex 0x95000400 “lwB”',
        )
        self.assertEqual(rows[2]['waits'], 'waits on cond 0x86000300 “cv” (its mutex 0x85000200)')
        self.assertEqual(rows[0]['call'], 'In func _sys_lwmutex_lock (4 s)')
        self.assertEqual(len(h['held']), 2)
        self.assertIn('dump at or before', query('kernel', '--at', '0:05')['header']['note'])
        with redirect_stdout(io.StringIO()) as text:
            main(['kernel'])
        self.assertIn(
            'Held: Mutex 0x85000100 “mA” by main_thread 0x1000000; waiting: worker 0x1000001', text.getvalue()
        )
        self.assertNotIn('a lock inside RPCS3 itself', text.getvalue())

    def test_cellaudio_loop_signature_is_main_thread_only_and_shows_ppu_threads(self):
        ppu = 'be8c27615beccf058308e16989545a6357027934'

        def run(name, thread, threads, after=()):
            head = f' {{PPU[0x1000000] Thread ({thread}) [HLE:0x4000, LR:0x421114]}} cellAudio: cellAudioPortOpen()'
            lines = ['Current Time: 2026-04-01T12:00:00', f'  PPU Threads: {threads}', '·! 0:00:00 SYS: PPU-' + ppu]
            # 20 s of the loop (3+ five-second slices, so a later silence counts as quiet).
            lines += [f'·W 0:00:{10 + n // 5:02}.{(n % 5) * 2}00000' + head for n in range(100)]
            lines += after
            lines.append('·! 0:00:50 {Performance Sensor} PERF: sample')
            path = self.path / name
            path.write_text('\n'.join(lines), encoding='utf-8')
            query('log', 'index', str(path))
            return query('timeline', '--type', 'match')['results']

        rows = run('main.txt', 'main_thread', 3)
        self.assertEqual([r['fields']['id'] for r in rows], ['blitz-cellaudio-port-loop'])
        self.assertEqual(rows[0]['fields']['settings'], {'PPU Threads': '3'})
        self.assertTrue(rows[0]['summary'].endswith('[PPU Threads: 3]'))
        self.assertIn('cannot prove', rows[0]['summary'])
        self.assertEqual(run('other.txt', 'worker', 2), [])
        # The loop ended but main_thread kept logging: a normal lobby, not a freeze.
        busy = [
            f'·W 0:00:{s}.000000 {{PPU[0x1000000] Thread (main_thread) [HLE:0x4000, LR:0x10]}} sys: tick()'
            for s in (32, 36, 40, 44, 48)
        ]
        self.assertEqual(run('busy.txt', 'main_thread', 3, busy), [])
