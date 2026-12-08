from contextlib import redirect_stdout
import io
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
import urllib.error
import urllib.parse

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
        env = patch.dict(os.environ, LOCALAPPDATA=temp.name)
        env.start()
        self.addCleanup(env.stop)
        cache_dir().mkdir()
        log = self.path / 'game.txt'
        log.write_text(
            '\n'.join(
                [
                    'Current Time: 2026-04-01T12:00:00',
                    '·! 0:00:00.400000 SYS: Title: Some "Game"',
                    '·! 0:00:00.400001 SYS: Serial: BLUS00001',
                    '·! 0:00:01.000000 {PPU[0x1000000] Thread (main_thread) [0x1]} sys_timer: tick',
                ]
            ),
            encoding='utf-8',
        )
        query('log', 'index', str(log))
        self.urls = []

    def fake(self, by_query):
        def urlopen(request, timeout):
            self.urls.append(request.full_url)
            q = urllib.parse.parse_qs(urllib.parse.urlparse(request.full_url).query)['q'][0]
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
                    '### Quick summary\n[log](https://x/a.log) hangs at 10.0.0.7',
                ),
                issue(9, 'open', 'Fix Some Game', '2026-06-01', pull=True),
            ],
            serial_q: [
                issue(5, 'open', 'Some Game hangs on the first logo', '2025-05-01'),
                issue(7, 'open', 'BLUS00001 audio', '2026-02-01'),
            ],
        }
        with self.fake(replies):
            out = query('issues')
            again = query('issues')
        self.assertEqual(len(self.urls), 2)  # the second question came from the day's cache
        self.assertEqual(out, again)
        self.assertEqual([i['number'] for i in out['results']], [7, 5, 2])  # open first, newest first; no pull requests
        self.assertEqual((out['header']['open'], out['header']['closed']), (2, 1))
        five = out['results'][1]
        self.assertEqual(five['body'], 'Quick summary log hangs at <ip#1>')
        self.assertNotIn('10.0.0.7', json.dumps(out))  # IPs in issue text are masked like everything else
        self.assertNotIn('](', five['body'])
        sent = ' '.join(urllib.parse.unquote_plus(u) for u in self.urls)
        self.assertIn('"Some Game"', sent)  # quotes in the title are dropped from the query
        self.assertNotIn('main_thread', sent)
        self.assertNotIn('2026-04-01', sent)
        with redirect_stdout(io.StringIO()) as text:
            with self.fake(replies):
                main(['issues'])
        self.assertIn('2 open, 1 closed', text.getvalue())
        self.assertIn(
            '#5 open, opened 2022-08-05, updated 2025-05-01, 3 comments [Regression]: Some Game hangs', text.getvalue()
        )

    def test_known_issues_offline_says_where_to_look(self):
        def down(request, timeout):
            raise urllib.error.URLError('no network')

        with patch('ps3ctx.issues.urllib.request.urlopen', down), redirect_stdout(io.StringIO()):
            with self.assertRaises(SystemExit):
                main(['issues'])


if __name__ == '__main__':
    unittest.main()
