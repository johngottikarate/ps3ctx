# SPDX-License-Identifier: GPL-2.0-only
"""The local acceptance runner's matching rules, on made-up output."""

import unittest

from ps3ctx.tests.acceptance_local import evaluate

OUTPUT = {
    'header': {'raw': 10, 'copies': '2x5'},
    'results': [
        {'type': 'gap', 'seconds': 0.828, 'wall': '19:47:13.824'},
        {'type': 'stop', 'fields': {'count': 3}},
        {'type': 'gap', 'seconds': 0.5, 'wall': '19:47:16.373'},
    ],
}


class RunnerTests(unittest.TestCase):
    def test_passes(self):
        expect = [
            {'header': {'raw': 10, 'copies': '2x5'}},
            {'row': {'type': 'gap', 'seconds': {'~': 0.83, 'tol': 0.01}, 'wall': {'has': '13.824'}}},
            {'row': {'fields.count': 3}},
            {'in_order': [{'type': 'gap'}, {'type': 'stop'}, {'type': 'gap'}]},
            {'where': {'type': 'gap'}, 'count': 2},
            {'where': {'type': 'gap'}, 'values': 'seconds', 'equal': [0.828, 0.5]},
        ]
        self.assertEqual(evaluate(OUTPUT, expect), [])

    def test_failures(self):
        expect = [
            {'header': {'raw': 11}},
            {'row': {'type': 'gap', 'seconds': {'~': 0.9, 'tol': 0.01}}},
            {'row': {'fields.missing': 1}},
            {'in_order': [{'type': 'stop'}, {'type': 'stop'}]},
            {'where': {'type': 'gap'}, 'count': 3},
            {'where': {'type': 'gap'}, 'values': 'seconds', 'equal': [0.5, 0.828]},
            {'header': {'list.1': {'has': 'second'}}},  # a list item that is not there fails, not stops the run
        ]
        self.assertEqual(len(evaluate(dict(OUTPUT, header={**OUTPUT['header'], 'list': ['first']}), expect)), 7)

    def test_threads_shape(self):
        # stuck has no "results"; its rows are "threads" and its header is the whole object.
        output = {'counts': {'threads': 2}, 'threads': [{'name': 'main_thread', 'state': 'parked'}]}
        self.assertEqual(
            evaluate(output, [{'header': {'counts.threads': 2}}, {'row': {'name': 'main_thread', 'state': 'parked'}}]),
            [],
        )


if __name__ == '__main__':
    unittest.main()
