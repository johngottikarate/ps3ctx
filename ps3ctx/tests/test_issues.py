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
                    '·! 0:00:00.400000 SYS: Title: [Some] "Game"™',
                    '·! 0:00:00.400001 SYS: Serial: BLUS00001',
                    '·! 0:00:01.000000 {PPU[0x1000000] Thread (main_thread) [0x1]} sys_timer: tick',
                ]
            ),
            encoding='utf-8',
        )
        query('log', 'index', str(log))
        self.urls = []

    def fake(self, by_query, comments=None):
        def urlopen(request, timeout):
            self.urls.append(request.full_url)
            url = urllib.parse.urlparse(request.full_url)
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

    def test_known_issues_offline_says_where_to_look(self):
        def down(request, timeout):
            raise urllib.error.URLError('no network')

        with patch('ps3ctx.issues.urllib.request.urlopen', down), redirect_stdout(io.StringIO()):
            with self.assertRaises(SystemExit):
                main(['issues'])


if __name__ == '__main__':
    unittest.main()
