# SPDX-License-Identifier: GPL-2.0-only
"""The MCP server: protocol handling, tool calls and a case folder, on synthetic files."""

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from ps3ctx import mcp_server
from ps3ctx.tests.test_index import fixture

DUMP = Path(__file__).with_name('snaps') / 'cdb.txt'


def request(id, method, params=None):
    return {'jsonrpc': '2.0', 'id': id, 'method': method, 'params': params or {}}


def call(name, **arguments):
    reply = mcp_server.handle(request(1, 'tools/call', {'name': name, 'arguments': arguments}))
    result = reply['result']
    return result['content'][0]['text'], result['isError']


def toy_log():
    lines = ['Current Time: 2026-04-01T12:00:00', '·! 0:00:00 SYS: PPU-' + 'a' * 40]
    head = ' {PPU[0x1] Thread (toy) [HLE:0x4000, LR:0x10004]}'
    for n in range(60):
        t = f'0:00:{n:02}'
        lines += [
            '·W ' + t + '.000001' + head + ' audio: open_port()',
            '·W ' + t + '.000002' + head + ' audio: refresh()',
        ]
    lines.append('·! 0:01:11 {Performance Sensor} PERF: sample')
    return '\n'.join(lines)


class ServerTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.temp = Path(tmp.name)
        env = patch.dict(os.environ, LOCALAPPDATA=tmp.name)
        env.start()
        self.addCleanup(env.stop)

    def case(self, stacks=True):
        folder = self.temp / 'case'
        folder.mkdir()
        (folder / 'EBOOT.elf').write_bytes(fixture())
        (folder / 'toy.log').write_text(toy_log(), encoding='utf-8')
        if stacks:
            shutil.copy(DUMP, folder / 'freeze-stacks.txt')
        return folder

    def test_initialize_and_tool_list(self):
        init = mcp_server.handle(request(0, 'initialize', {'protocolVersion': '2025-03-26'}))['result']
        self.assertEqual(init['protocolVersion'], '2025-03-26')
        self.assertEqual(init['serverInfo']['name'], 'ps3ctx')
        self.assertIn('case_open', init['instructions'])
        newer = mcp_server.handle(request(0, 'initialize', {'protocolVersion': '2099-01-01'}))['result']
        self.assertEqual(newer['protocolVersion'], mcp_server.PROTOCOLS[0])
        tools = mcp_server.handle(request(1, 'tools/list'))['result']['tools']
        names = {t['name'] for t in tools}
        self.assertTrue(
            {'case_open', 'at', 'fn', 'xrefs', 'quiet', 'loops', 'timeline', 'stuck', 'net_summary'} <= names
        )
        for tool in tools:
            schema = tool['inputSchema']
            self.assertFalse(schema['additionalProperties'])
            self.assertIn('max_lines', schema['properties'])
            self.assertNotIn('gdb', schema['properties'])  # the GDB stub pauses RPCS3: CLI only
        self.assertEqual(mcp_server.handle(request(2, 'ping'))['result'], {})

    def test_protocol_errors(self):
        self.assertEqual(mcp_server.handle(request(1, 'nope'))['error']['code'], -32601)
        self.assertEqual(mcp_server.handle({'id': 1, 'method': 'ping'})['error']['code'], -32600)
        self.assertIsNone(mcp_server.handle({'jsonrpc': '2.0', 'method': 'notifications/initialized'}))
        unknown = mcp_server.handle(request(1, 'tools/call', {'name': 'rm', 'arguments': {}}))
        self.assertEqual(unknown['error']['code'], -32602)
        self.assertEqual(call('at', address='0x10', colour='red'), ('Unknown argument: colour', True))
        self.assertEqual(call('at'), ('Missing argument: address', True))
        self.assertTrue(call('quiet', max_lines=0)[1])
        self.assertTrue(call('quiet', max_lines='5')[1])
        replies = []
        mcp_server.serve(
            ['', 'junk', json.dumps([request(1, 'ping'), {'jsonrpc': '2.0', 'method': 'x'}])], replies.append
        )
        self.assertEqual(replies[0]['error']['code'], -32700)
        self.assertEqual([r['id'] for r in replies[1]], [1])

    def test_case_folder_answers_a_freeze(self):
        text, failed = call('stuck')
        self.assertTrue(failed)
        self.assertIn('open a case', text)
        report, failed = call('case_open', path=str(self.case()))
        self.assertFalse(failed, report)
        self.assertIn('current log: toy.log', report)
        self.assertIn('freeze-stacks.txt', report)
        loops, _ = call('loops')
        self.assertIn('fn 0x10000', loops)  # the case linked the log to its EBOOT
        self.assertIn('cellAudioPortOpen', loops)
        quiet, _ = call('quiet')
        self.assertIn('quiet', quiet)
        stuck, failed = call('stuck', at='12:01:00')
        self.assertFalse(failed, stuck)
        self.assertIn('MATCH', stuck)
        self.assertIn('cellAudio', stuck)
        at, _ = call('at', address='0x10004')
        self.assertIn('cellAudioPortOpen', at)

    def test_line_budget_and_case_json(self):
        folder = self.case(stacks=False)
        (folder / 'case.json').write_text(json.dumps({'eboot': 'EBOOT.elf', 'logs': ['toy.log']}), encoding='utf-8')
        self.assertFalse(call('case_open', path=str(folder / 'case.json'))[1])
        text, _ = call('timeline', types=['raw'], max_lines=3)
        lines = text.splitlines()
        self.assertEqual(len(lines), 3)
        self.assertIn('raise max_lines', lines[-1])
        self.assertNotIn('--full', text)
        text, _ = call('timeline', types=['raw'], max_lines=400)
        self.assertGreater(len(text.splitlines()), 40)
        missing = folder / 'bad.json'
        missing.write_text(json.dumps({'logs': ['gone.log']}), encoding='utf-8')
        self.assertEqual(call('case_open', path=str(missing)), ('Case files not found: gone.log', True))
        self.assertTrue(call('case_open', path=str(self.temp / 'nowhere'))[1])

    def test_stdio_carries_only_protocol_messages(self):
        messages = [
            request(0, 'initialize', {'protocolVersion': '2025-06-18'}),
            {'jsonrpc': '2.0', 'method': 'notifications/initialized'},
            request(1, 'tools/list'),
            request(2, 'tools/call', {'name': 'index', 'arguments': {'path': str(self.temp / 'missing.log')}}),
        ]
        root = Path(__file__).resolve().parents[2]
        proc = subprocess.run(
            [sys.executable, '-m', 'ps3ctx', 'mcp'],
            input=''.join(json.dumps(m) + '\n' for m in messages),
            capture_output=True,
            text=True,
            encoding='utf-8',
            cwd=root,
            env=dict(os.environ, LOCALAPPDATA=str(self.temp)),
            timeout=60,
        )
        replies = [json.loads(line) for line in proc.stdout.splitlines()]
        self.assertEqual([r['id'] for r in replies], [0, 1, 2])
        self.assertTrue(replies[2]['result']['isError'])
        self.assertEqual(proc.returncode, 0)


if __name__ == '__main__':
    unittest.main()
