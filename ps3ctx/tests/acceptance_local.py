# SPDX-License-Identifier: GPL-2.0-only
"""Re-run the real-file acceptance checks in one command (local only).

The expected values live in acceptance_expected.json next to this file. They are
file names, SHA-1s, counts, addresses and times only, so they are safe to commit.
The files themselves stay on the machine that has them. Tell the runner where to
look with a local, uncommitted %LOCALAPPDATA%\\ps3ctx\\acceptance-paths.json:

    {"dirs": ["C:\\\\ps3 emulator online\\\\log", "%USERPROFILE%\\\\blitz-captures"]}

or with --dir (repeatable). Each run uses a fresh, temporary cache unless --cache
is given, so earlier results never leak into a check.

    python -m ps3ctx.tests.acceptance_local [--phase 3] [--check P4.2] [--dir D]

A step either runs a CLI command ("run", checked with "expect") or calls an MCP tool
("mcp" with "args", or "case" for case_open; checked with "text", strings the answer
must contain). Network use is on for every step (as PS3CTX_ONLINE=1), except a step marked
"offline": true, which runs with no switch set (the default), or one with "online": "disc",
which turns on only that feature.
"""

import argparse
from contextlib import redirect_stdout
import hashlib
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import time
from unittest.mock import patch

EXPECTED = Path(__file__).with_name('acceptance_expected.json')


def sha1(path):
    digest = hashlib.sha1()
    with path.open('rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            digest.update(chunk)
    return digest.hexdigest()


def locate(files, dirs):
    """Map each file key to a path whose name and SHA-1 match, or to a reason it can't be used."""
    found = {}
    for key, spec in files.items():
        candidates = [Path(d) / spec['name'] for d in dirs]
        path = next((p for p in candidates if p.is_file()), None)
        if path is None:
            found[key] = 'not found'
        elif sha1(path) != spec['sha1']:
            found[key] = 'SHA-1 differs'
        else:
            # "up": n stands for the folder n levels above the file (a test dump's root, found by one of its files).
            found[key] = path.parents[spec['up'] - 1] if spec.get('up') else path
    return found


def run(argv):
    """Run one ps3ctx command in-process and return its parsed --json output."""
    from ps3ctx import cli

    out = io.StringIO()
    with patch('sys.argv', ['ps3ctx', *argv, '--json']), redirect_stdout(out):
        try:
            cli.main()
        except SystemExit as exc:
            if exc.code not in (None, 0):
                raise RuntimeError(f'exit status {exc.code}') from None
    return json.loads(out.getvalue())


def lookup(obj, path):
    for part in path.split('.'):
        if isinstance(obj, list):
            if not part.isdigit() or int(part) >= len(obj):
                return KeyError  # a missing item fails the check rather than stopping the run
            obj = obj[int(part)]
        elif isinstance(obj, dict) and part in obj:
            obj = obj[part]
        else:
            return KeyError
    return obj


def equal(actual, want):
    """want is a literal, or {"~": number, "tol": t}, {"has": text}, {"lacks": text} or {"prefix": text}."""
    if isinstance(want, dict) and '~' in want:
        return isinstance(actual, (int, float)) and abs(actual - want['~']) <= want.get('tol', 0.001)
    if isinstance(want, dict) and 'has' in want:
        return isinstance(actual, str) and want['has'] in actual
    if isinstance(want, dict) and 'lacks' in want:
        return isinstance(actual, str) and want['lacks'] not in actual
    if isinstance(want, dict) and 'prefix' in want:
        return isinstance(actual, str) and actual.startswith(want['prefix'])
    return actual == want


def matches(row, spec):
    return all(equal(lookup(row, path), want) for path, want in spec.items())


def evaluate(output, expect):
    """Return a list of failure messages for one command's output."""
    header = output.get('header') or output
    rows = output.get('results', output.get('threads', []))
    failures = []
    for item in expect:
        where = [r for r in rows if matches(r, item.get('where', {}))]
        if 'header' in item:
            for path, want in item['header'].items():
                got = lookup(header, path)
                if not equal(got, want):
                    failures.append(f'header {path}: wanted {want!r}, got {got!r}')
        if 'row' in item and not any(matches(r, item['row']) for r in where):
            failures.append(f'no row matching {item["row"]}')
        if 'in_order' in item:
            pos = 0
            for spec in item['in_order']:
                pos = next((i + 1 for i in range(pos, len(where)) if matches(where[i], spec)), None)
                if pos is None:
                    failures.append(f'not found in order: {spec}')
                    break
        if 'count' in item and len(where) != item['count']:
            failures.append(f'wanted {item["count"]} rows where {item.get("where", {})}, got {len(where)}')
        if 'values' in item:
            got = [lookup(r, item['values']) for r in where]
            if got != item['equal']:
                failures.append(f'{item["values"]}: wanted {item["equal"]}, got {got}')
    return failures


def substitute(argv, paths):
    out = []
    for arg in argv:
        if arg.startswith('{') and arg.endswith('}'):
            value = paths.get(arg[1:-1])
            if not isinstance(value, Path):
                return None, f'{arg[1:-1]}: {value}'
            arg = str(value)
        out.append(arg)
    return out, None


def fill(value, paths):
    """Replace "{key}" strings anywhere in value with the located file path."""
    if isinstance(value, str) and value.startswith('{') and value.endswith('}'):
        found = paths.get(value[1:-1])
        if not isinstance(found, Path):
            raise LookupError(f'{value[1:-1]}: {found}')
        return str(found)
    if isinstance(value, list):
        return [fill(v, paths) for v in value]
    if isinstance(value, dict):
        return {k: fill(v, paths) for k, v in value.items()}
    return value


def run_mcp(step, paths, workdir):
    """Call one MCP tool in-process. A "case" is written to a temporary case.json first."""
    from ps3ctx import mcp_server

    arguments = fill(step.get('args', {}), paths)
    if 'case' in step:
        case = Path(workdir) / 'case.json'
        case.write_text(json.dumps(fill(step['case'], paths)), encoding='utf-8')
        arguments['path'] = str(case)
    try:
        text = mcp_server.call_tool(step['mcp'], arguments)
    except mcp_server.ToolError as exc:
        if step.get('expect_error'):
            return str(exc)
        raise
    if step.get('expect_error'):
        raise RuntimeError('expected an error answer, got: ' + text[:200])
    return text


def text_failures(text, wanted):
    return [f'answer lacks {w!r}' for w in wanted if w not in text]


def main(argv=None):
    parser = argparse.ArgumentParser(prog='acceptance_local', description=__doc__.split('\n')[0])
    parser.add_argument('--dir', action='append', default=[], help='folder to search for the input files')
    parser.add_argument('--phase', help='run only checks of this phase, for example 3')
    parser.add_argument('--check', help='run only this check id, for example P4.2')
    parser.add_argument('--cache', help='reuse this LOCALAPPDATA instead of a fresh temporary one')
    args = parser.parse_args(argv)

    if hasattr(sys.stdout, 'reconfigure'):
        sys.stdout.reconfigure(encoding='utf-8')
    spec = json.loads(EXPECTED.read_text(encoding='utf-8'))
    dirs = list(args.dir)
    config = Path(os.environ.get('LOCALAPPDATA', '')) / 'ps3ctx' / 'acceptance-paths.json'
    if config.is_file():
        dirs += json.loads(config.read_text(encoding='utf-8-sig')).get('dirs', [])
    dirs = [os.path.expandvars(d) for d in dirs]
    paths = locate(spec['files'], dirs)

    temp = None
    saved = os.environ.get('LOCALAPPDATA')
    saved_online = os.environ.get('PS3CTX_ONLINE')
    if args.cache:
        os.environ['LOCALAPPDATA'] = args.cache
    else:
        temp = tempfile.TemporaryDirectory(prefix='ps3ctx-acceptance-')
        os.environ['LOCALAPPDATA'] = temp.name

    totals = {'pass': 0, 'fail': 0, 'skip': 0}
    # The user's own `ps3ctx online on` must not reach the checks: they get a config file of their own.
    from ps3ctx import online

    config_patch = patch.object(online, 'config_path', lambda: Path(os.environ['LOCALAPPDATA']) / 'config.json')
    config_patch.start()
    try:
        for check in spec['checks']:
            if args.phase and not check['id'].startswith(f'P{args.phase}.'):
                continue
            if args.check and check['id'] != args.check:
                continue
            failures, skipped, seconds = [], None, 0.0
            for step in check['steps']:
                if step.get('offline'):  # the default: no switch set (no config file in a fresh install)
                    os.environ.pop('PS3CTX_ONLINE', None)
                else:  # "online": "disc" turns on only that feature
                    os.environ['PS3CTX_ONLINE'] = step.get('online', '1')
                if 'mcp' in step:
                    label = 'mcp ' + step['mcp']
                    try:
                        fill([step.get('args', {}), step.get('case', {})], paths)
                    except LookupError as exc:
                        skipped = str(exc)
                        break
                    action = lambda: run_mcp(step, paths, os.environ['LOCALAPPDATA'])  # noqa: E731
                else:
                    label = ' '.join(step['run'])
                    argv_, missing = substitute(step['run'], paths)
                    if missing:
                        skipped = missing
                        break
                    action = lambda: run(argv_)  # noqa: E731
                started = time.perf_counter()
                try:
                    output = action()
                except Exception as exc:  # report and keep going with the next check
                    failures.append(f'{label}: {type(exc).__name__}: {exc}')
                    break
                elapsed = time.perf_counter() - started
                seconds += elapsed
                if 'max_seconds' in step and elapsed > step['max_seconds']:
                    failures.append(f'{label} took {elapsed:.1f} s (limit {step["max_seconds"]} s)')
                if 'mcp' in step:
                    failures += [f'{label}: {f}' for f in text_failures(output, step.get('text', []))]
                else:
                    failures += [f'{label}: {f}' for f in evaluate(output, step.get('expect', []))]
            if skipped:
                status = 'skip'
                print(f'SKIP  {check["id"]}  {check["title"]}  ({skipped})')
            elif failures:
                status = 'fail'
                print(f'FAIL  {check["id"]}  {check["title"]}  ({seconds:.1f} s)')
                for failure in failures:
                    print(f'        {failure}')
            else:
                status = 'pass'
                print(f'PASS  {check["id"]}  {check["title"]}  ({seconds:.1f} s)')
            totals[status] += 1
    finally:
        config_patch.stop()
        if saved_online is None:
            os.environ.pop('PS3CTX_ONLINE', None)
        else:
            os.environ['PS3CTX_ONLINE'] = saved_online
        if saved is None:
            os.environ.pop('LOCALAPPDATA', None)
        else:
            os.environ['LOCALAPPDATA'] = saved
        if temp:
            temp.cleanup()
    print(
        f'{totals["pass"]} passed, {totals["fail"]} failed, {totals["skip"]} skipped. '
        'Not covered here: legacy wrapper comparisons (P1.6) and the live L1 check.'
    )
    return 1 if totals['fail'] else 0


if __name__ == '__main__':
    sys.exit(main())
