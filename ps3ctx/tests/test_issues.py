# SPDX-License-Identifier: GPL-2.0-only
from contextlib import redirect_stdout
import gzip
import io
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
import urllib.error
import urllib.parse
import zipfile

from ps3ctx import online
from ps3ctx.index import cache_dir
from ps3ctx.log_cli import main


def query(*args):
    with redirect_stdout(io.StringIO()) as out:
        main([*args, '--json'])
    return json.loads(out.getvalue())


def issue(number, state, title, updated, body='', pull=False):
    item = {
        'number': number,
        'state': state,
        'title': title,
        'created_at': '2022-08-05T10:00:00Z',
        'updated_at': updated + 'T10:00:00Z',
        'comments': 3,
        'labels': [{'name': 'Regression'}],
        'html_url': f'https://github.com/RPCS3/rpcs3/issues/{number}',
        'body': body,
    }
    if pull:
        item['pull_request'] = {}
    return item


class Reply(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class IssueTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name)
        # Network use on, as the user would turn it on; the config file lives in this test's own folder.
        env = patch.dict(os.environ, LOCALAPPDATA=temp.name, APPDATA=temp.name, PS3CTX_ONLINE='1')
        env.start()
        self.addCleanup(env.stop)
        cache_dir().mkdir()
        log = self.path / 'game.txt'
        log.write_text(
            '\n'.join(
                [
                    'Current Time: 2026-04-01T12:00:00',
                    '·! 0:00:00.400000 SYS: Title: [Some] "Game"™',
                    '·! 0:00:00.400001 SYS: Serial: BLUS00001',
                    '·! 0:00:01.000000 {PPU[0x1000000] Thread (main_thread) [0x1]} sys_timer: tick',
                ]
            ),
            encoding='utf-8',
        )
        query('log', 'index', str(log))
        self.urls = []
        self.release = {'name': 'v0.0.39-18400-1a2b3c4d', 'tag_name': 'build-1a2b3c4d', 'published_at': '2026-12-01T10:00:00Z'}

    def fake(self, by_query, comments=None):
        def urlopen(request, timeout):
            self.urls.append(request.full_url)
            url = urllib.parse.urlparse(request.full_url)
            if url.path.endswith('/releases/latest'):
                return Reply(json.dumps(self.release).encode())
            if url.path.endswith('/comments'):
                number = int(url.path.split('/')[-2])
                return Reply(json.dumps((comments or {}).get(number, [])).encode())
            q = urllib.parse.parse_qs(url.query)['q'][0]
            return Reply(json.dumps({'items': by_query[q]}).encode())

        return patch('ps3ctx.issues.urllib.request.urlopen', urlopen)

    def test_known_issues_open_first_cached_and_only_title_and_serial_sent(self):
        title_q = 'repo:RPCS3/rpcs3 is:issue in:title "Some Game"'
        serial_q = 'repo:RPCS3/rpcs3 is:issue BLUS00001'
        replies = {
            title_q: [
                issue(2, 'closed', 'Some Game old crash', '2026-01-01'),
                issue(
                    5,
                    'open',
                    'Some Game hangs on the first logo',
                    '2025-05-01',
                    '### Quick summary\n[log](https://x/a.log) hangs at 10.0.0.7 ' + 'x' * 600,
                ),
                issue(9, 'open', 'Fix Some Game', '2026-06-01', pull=True),
                issue(11, 'open', 'Some Game 2 black screen', '2026-07-01'),  # a title word, another game
            ],
            serial_q: [
                issue(5, 'open', 'Some Game hangs on the first logo', '2025-05-01'),
                issue(7, 'open', 'BLUS00001 audio', '2026-02-01'),
            ],
        }
        said = [
            {'created_at': f'2026-0{n}-01T10:00:00Z', 'body': f'comment {n}: [build](https://x/b) works'}
            for n in range(1, 5)
        ]
        with self.fake(replies, {5: said}):
            out = query('issues')
            again = query('issues')
        self.assertEqual(len(self.urls), 5)  # two searches, three open issues' comments; then the day's cache
        self.assertEqual(out, again)
        # Open first; those naming the serial before a title-word match; newest first; no pull requests.
        self.assertEqual([i['number'] for i in out['results']], [7, 5, 11, 2])
        self.assertEqual((out['header']['open'], out['header']['closed']), (3, 1))
        five = out['results'][1]
        self.assertEqual(five['body'], 'Quick summary log hangs at <ip#1> ' + 'x' * 600)  # the whole opening text
        self.assertNotIn('10.0.0.7', json.dumps(out))  # IPs in issue text are masked like everything else
        self.assertNotIn('](', five['body'])
        self.assertEqual(
            five['newest_comments'],
            [{'created': f'2026-0{n}-01', 'body': f'comment {n}: build works'} for n in (2, 3, 4)],
        )
        sent = ' '.join(urllib.parse.unquote_plus(u) for u in self.urls)
        self.assertIn('"Some Game"', sent)  # quotes, brackets and the trademark sign are dropped from the query
        self.assertNotIn('™', sent)
        self.assertIn('/repos/RPCS3/rpcs3/issues/5/comments', sent)  # comments are asked for by issue number
        self.assertNotIn('main_thread', sent)
        self.assertNotIn('2026-04-01', sent)
        with redirect_stdout(io.StringIO()) as text:
            with self.fake(replies, {5: said}):
                main(['issues'])
        self.assertIn('3 open, 1 closed', text.getvalue())
        self.assertIn(
            '#5 open, names BLUS00001, opened 2022-08-05, updated 2025-05-01, 3 comments [Regression]: Some Game hangs',
            text.getvalue(),
        )
        self.assertIn('#11 open, opened', text.getvalue())
        self.assertIn('    newest 3 of 3 comments:\n      2026-02-01: comment 2: build works', text.getvalue())

    def test_attached_logs_are_matched_by_the_function_their_fatal_error_names(self):
        fatal = [
            '·F 0:23:28.739000 {RSX [0x0000000]} SIG: Thread terminated due to fatal error: Verification failed',
            "(in file C:\\build\\rpcs3\\Emu\\RSX\\VK\\VKDraw.cpp:806, in function 'bool VKGSRender::bind_texture_env()')"
            ' (error=Not enough memory resources are available to process this command.(0x8))',
        ]
        log = self.path / 'fatal.txt'
        log.write_text(
            '\n'.join(
                [
                    'Current Time: 2026-04-01T12:00:00',
                    '·! 0:00:00.400000 SYS: Title: [Some] "Game"™',
                    '·! 0:00:00.400001 SYS: Serial: BLUS00001',
                    *fatal,
                ]
            ),
            encoding='utf-8',
        )
        query('log', 'index', str(log))

        def attached(*lines):  # an RPCS3 log opens with a BOM and its build
            return '\n'.join(['﻿RPCS3 v0.0.36-17979 Alpha | master', *lines]).encode('utf-8')

        # Another player's log of the same failure: an older build that wrote the signature with (void).
        same = gzip.compress(attached('·! 0:00:00.1 SYS: x', fatal[0], fatal[1].replace('()', '(void)')))
        clean = attached('·! 0:00:00.1 SYS: x', '·E 0:01:00.0 RSX: something else')
        other = io.BytesIO()
        with zipfile.ZipFile(other, 'w') as archive:
            archive.writestr(
                'RPCS3.log',
                attached(
                    '·! 0:00:00.1 SYS: x',
                    '·F 0:02:00.0 {PPU[0x1000000] Thread (main_thread) [0x1]} SIG: Thread terminated: Unknown',
                    "(in file C:\\b\\rpcs3\\Emu\\Cell\\PPUThread.cpp:12, in function 'void ppu_thread::cpu_task()')",
                ),
            )
            archive.writestr('save.bin', b'\0')
        files = {'1001': same, '1002': clean, '1003': other.getvalue()}
        link = 'https://github.com/user-attachments/files/{}/{}'
        title_q = 'repo:RPCS3/rpcs3 is:issue in:title "Some Game"'
        serial_q = 'repo:RPCS3/rpcs3 is:issue BLUS00001'
        replies = {
            title_q: [
                issue(
                    5,
                    'open',
                    'Some Game black screen',
                    '2026-05-01',
                    f'[RPCS3.log.gz]({link.format(1001, "RPCS3.log.gz")})',
                ),
                issue(6, 'open', 'Some Game crash', '2026-04-01', f'see {link.format(1003, "logs.zip")}'),
            ],
            serial_q: [],
        }
        said = {5: [{'created_at': '2026-05-02T10:00:00Z', 'body': f'mine: {link.format(1002, "RPCS3.log")}'}]}
        fake = self.fake(replies, said)

        def urlopen(request, timeout):
            url = urllib.parse.urlparse(request.full_url)
            if url.netloc == 'github.com':
                self.urls.append(request.full_url)
                return Reply(files[url.path.split('/')[-2]])
            return fake.new(request, timeout)

        with patch('ps3ctx.issues.urllib.request.urlopen', urlopen):
            out = query('issues')
            again = query('issues')
            with redirect_stdout(io.StringIO()) as text:
                main(['issues'])
        self.assertEqual(out, again)
        self.assertEqual(sum('user-attachments' in u for u in self.urls), 3)  # each file is read once, then cached
        five, six = out['results']
        self.assertEqual(
            [(a['name'], a['same_fatal'], len(a['fatals'])) for a in five['attached_logs']],
            [('RPCS3.log', False, 0), ('RPCS3.log.gz', True, 1)],
        )  # newest first
        self.assertEqual(five['attached_logs'][1]['build'], 'RPCS3 v0.0.36-17979 Alpha')
        self.assertEqual([(a['name'], a['same_fatal']) for a in six['attached_logs']], [('logs.zip/RPCS3.log', False)])
        header = out['header']
        self.assertEqual(header['fatal_functions'], ['VKGSRender::bind_texture_env'])
        self.assertEqual(header['same_fatal_in'], ['#5 (1 of 2 attached logs)'])
        self.assertEqual(header['attached_logs_read'], 3)
        self.assertIn('not on the description alone', header['evidence'])
        shown = text.getvalue()
        self.assertIn(
            'RPCS3.log.gz, RPCS3 v0.0.36-17979 Alpha: Thread terminated due to fatal error: Verification failed '
            'in VKGSRender::bind_texture_env (VKDraw.cpp:806) (the same function as this log)',
            shown,
        )
        self.assertIn('RPCS3.log, RPCS3 v0.0.36-17979 Alpha: no fatal error', shown)
        self.assertIn('in ppu_thread::cpu_task (PPUThread.cpp:12) (not this log)', shown)

    def test_access_violations_are_compared_by_their_pc(self):
        av = '·F 0:00:57.825648 {{PPU[0x1000000] Thread (main_thread) [{pc}]}} VM: Access violation reading location {a} (unmapped memory)'
        log = self.path / 'av.txt'
        log.write_text(
            '\n'.join(
                [
                    'Current Time: 2026-04-01T12:00:00',
                    '·! 0:00:00.400000 SYS: Title: Some Game',
                    '·! 0:00:00.400001 SYS: Serial: BLUS00001',
                    av.format(pc='0x005e6800', a='0x284'),
                ]
            ),
            encoding='utf-8',
        )
        query('log', 'index', str(log))

        def attached(*lines):
            return '\n'.join(['\ufeffRPCS3 v0.0.43-20152 Alpha | master', *lines]).encode('utf-8')

        files = {
            '2001': attached(av.format(pc='0x007f66f8', a='0x14d')),
            '2002': attached(av.format(pc='0x005e6800', a='0x290')),
        }
        link = 'https://github.com/user-attachments/files/{}/RPCS3.log'
        replies = {
            'repo:RPCS3/rpcs3 is:issue in:title "Some Game"': [
                issue(7, 'open', 'Some Game crash', '2026-05-01', f'{link.format(2001)} {link.format(2002)}')
            ],
            'repo:RPCS3/rpcs3 is:issue BLUS00001': [],
        }
        fake = self.fake(replies, {})

        def urlopen(request, timeout):
            url = urllib.parse.urlparse(request.full_url)
            if url.netloc == 'github.com':
                return Reply(files[url.path.split('/')[-2]])
            return fake.new(request, timeout)

        with patch('ps3ctx.issues.urllib.request.urlopen', urlopen):
            out = query('issues')
            with redirect_stdout(io.StringIO()) as text:
                main(['issues'])
        logs = out['results'][0]['attached_logs']
        self.assertEqual([(a['pcs'], a['same_pc']) for a in logs], [(['0x5e6800'], True), (['0x7f66f8'], False)])
        self.assertEqual(out['header']['fatal_pcs'], ['0x5e6800'])
        self.assertEqual(out['header']['same_pc_in'], ['#7 (1 of 2 attached logs)'])
        self.assertIn(
            'a different PC, or a different address read or written, is a different fault', out['header']['evidence']
        )
        shown = text.getvalue()
        self.assertIn(
            'Access violation reading location 0x14d (unmapped memory) at PC 0x7f66f8 (not this log\'s PC)', shown
        )
        self.assertIn('at PC 0x5e6800 (the same PC as this log)', shown)
        self.assertIn('a similar description or the same game is not enough', shown)

    def test_known_issues_offline_says_where_to_look(self):
        def down(request, timeout):
            raise urllib.error.URLError('no network')

        with patch('ps3ctx.issues.urllib.request.urlopen', down), redirect_stdout(io.StringIO()):
            with self.assertRaises(SystemExit):
                main(['issues'])

    def test_build_age_against_the_newest_build(self):
        log = self.path / 'built.txt'
        text = (self.path / 'game.txt').read_text(encoding='utf-8')
        log.write_text('RPCS3 v0.0.38-18299-abcd1234 Alpha | master\n' + text, encoding='utf-8')
        query('log', 'index', str(log))
        replies = {'repo:RPCS3/rpcs3 is:issue in:title "Some Game"': [], 'repo:RPCS3/rpcs3 is:issue BLUS00001': []}
        with self.fake(replies):
            header = query('issues')['header']
        self.assertEqual(header['build'], 'v0.0.38-18299-abcd1234')
        self.assertEqual((header['newest_build'], header['builds_behind']), ('v0.0.39-18400-1a2b3c4d', 101))
        self.assertIn('101 build(s) behind the newest, v0.0.39-18400-1a2b3c4d (published 2026-12-01)', header['build_note'])
        self.assertTrue(any(u.endswith('/repos/RPCS3/rpcs3-binaries-win/releases/latest?') for u in self.urls))
        self.release = {'name': 'v0.0.38-18299-abcd1234', 'published_at': '2026-11-01T10:00:00Z'}
        for cached in cache_dir().glob('issues-*.json'):
            cached.unlink()
        with self.fake(replies):
            header = query('issues')['header']
        self.assertEqual(header['builds_behind'], 0)
        self.assertIn('is the newest published one', header['build_note'])

    def test_network_use_is_off_unless_turned_on(self):
        calls = []

        def counted(request, timeout):
            calls.append(request.full_url)
            raise urllib.error.URLError('no network')

        def refused():
            with redirect_stdout(io.StringIO()), patch('sys.stderr', io.StringIO()) as err:
                with self.assertRaises(SystemExit):
                    main(['issues'])
            return err.getvalue()

        with patch('ps3ctx.issues.urllib.request.urlopen', counted), patch.object(online, 'forced', False):
            os.environ['PS3CTX_ONLINE'] = ''
            said = refused()  # the default: off
            self.assertIn('skipped: needs --online', said)
            self.assertIn('https://github.com/RPCS3/rpcs3/issues?q=is%3Aissue+%22Some+Game%22', said)
            self.assertEqual(calls, [])
            with redirect_stdout(io.StringIO()):
                online.main(['on'])  # the kept switch
            self.assertTrue(online.enabled())
            os.environ['PS3CTX_ONLINE'] = '0'  # the environment wins over the config file
            self.assertFalse(online.enabled())
            self.assertIn('skipped: needs --online', refused())
            self.assertEqual(calls, [])
            with redirect_stdout(io.StringIO()):
                online.main(['off'])
            os.environ['PS3CTX_ONLINE'] = ''
            self.assertFalse(online.enabled())
            os.environ['PS3CTX_ONLINE'] = 'disc'  # one feature: the disc check on, the known-issue lookup off
            self.assertEqual((online.enabled('disc'), online.enabled('issues')), (True, False))
            said = refused()
            self.assertIn('PS3CTX_ONLINE=issues turns on only this', said)
            # Off for the lookup is not off for everything: the disc check is named as on.
            self.assertIn('Network use is on here for the disc check (disc, MCP disc_files).', said)
            self.assertEqual(calls, [])
            with redirect_stdout(io.StringIO()):
                online.main(['disc'])
            os.environ['PS3CTX_ONLINE'] = ''
            self.assertEqual((online.enabled('disc'), online.enabled('issues')), (True, False))
            with redirect_stdout(io.StringIO()):
                online.main(['off'])
        with patch('ps3ctx.issues.urllib.request.urlopen', counted), patch.object(online, 'forced', False):
            with redirect_stdout(io.StringIO()), patch('sys.stderr', io.StringIO()):
                with self.assertRaises(SystemExit):
                    main(['issues', '--online'])  # one run
            self.assertTrue(calls)


if __name__ == '__main__':
    unittest.main()
