# SPDX-License-Identifier: GPL-2.0-only
"""MCP server for ps3ctx: the same questions as the CLI, over stdio, with no extra dependencies.

Start it with `python -m ps3ctx mcp`. Each tool runs the matching CLI command in-process and
returns its plain-text answer, so the CLI and the server always agree. Output stays within a
line budget (40 lines unless the caller asks for more, up to 400).
"""

from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime
import hashlib
import io
import json
import os
from pathlib import Path
import sys
from unittest.mock import patch

from . import cli
from .index import cache_dir
from .log_cli import Mask

PROTOCOLS = ('2025-06-18', '2025-03-26', '2024-11-05')
DEFAULT_LINES = 40
MAX_LINES = 400
EBOOT = ('.elf', '.self', '.bin')
CAPTURE = ('.pcapng', '.pcap', '.etl')

INSTRUCTIONS = """ps3ctx answers questions about one PS3 game run in RPCS3: the decrypted EBOOT, the RPCS3 \
log, packet captures and freeze stack dumps. Start with case_open on a case folder or case.json, then:
- "Why did it freeze?": log_summary, then quiet (threads that stopped logging) and loops (repeating \
waits), threads (each thread's first and last line, its longest silence and its last message; with from, which \
threads still log after a time), calls (every syscall's rate in one interval against the one before), then \
timeline around the last activity (types ["raw"] with a thread shows that thread's own log lines), then \
stuck with the case's stack dump. log_search finds any text in the log's lines (a function, a module, a \
message) without reading the file.
- "Is it a deadlock?": when the log has a Kernel Explorer dump (log_summary's kernel= line; RPCS3's Utilities > \
Kernel Explorer > Log All while the game is frozen), kernel lists every PPU thread's kernel call, the object it \
waits on and who holds it, and any circle of threads waiting on each other's locks.
- "Did RPCS3 stop on an error?": log_summary's fatal= line gives each fatal error with its file and function, \
when RPCS3 stopped emulation, the threads whose state it wrote then (timeline types ["context"]: for \
the failing thread, the instruction that likely faulted and registers pointing at text), and a part of a split game \
file the game could not find just before (timeline types ["missing"]: an incomplete game copy). Its checks= \
line names causes outside RPCS3's code that the log shows (a damaged dump, a missing license or firmware, a \
corrupted cache or save, a screen recorder's hook in the crash, the game asking again and again to go online \
while RPCS3's network is off, RPCS3 in a problem folder; timeline types ["note"]), install= says whether RPCS3's \
folder is a problem, and network= says when the game asked to connect to PSN with RPCS3's network off. A log can hold several boots (RPCS3 keeps one log until it is closed): boots= lists each and how it ended, and ended= is the last boot of the game. gpu_lost= says when the graphics driver lost the GPU, even when RPCS3 went on after it: the player then sees a frozen picture while frames are still counted. thread_states= lists the thread states RPCS3 wrote with no fatal error (timeline types ["context"] reads each: where the thread was, its call stack and the instructions around it), and boots= says for each stop whether the frames had fallen before it and, when they had, which threads had blocked together and since when (from the waits RPCS3 cut short at the stop) and which game threads were still running, and whether RSX (the graphics thread) went silent with them.
- "Is the dump complete?": disc_files checks every disc path the game could not find against the disc's own \
file list (its IRD file): a file the disc has but the dump lacks is an incomplete dump; one the disc lacks too is \
the game probing for an optional file. It also compares the size of every disc file the game opened with the \
disc's: a file cut short reads with no error in the log and fails the game later; with contents it reads the \
dump and compares each file's MD5 with the disc's (a file of the right size with damaged bytes). It needs network \
use on.
- "Was it slow, or did it stutter?": log_summary's compiles= line counts the PPU code, SPU code and shaders RPCS3 \
compiled and when. Many early and few later is a first boot: RPCS3 caches them, so later boots compile only what is \
new. perf has CPU and RAM. frames= gives frames per interval where the log can count them.
- "What is this address?": at or fn (functions, imports and strings are named where the image knows them).
- Network: net_summary, net_changes, and timeline (it joins the capture to the log on one clock).
- "Is it a known bug?" comes last. Find the cause from the log's own evidence first (fatal=, the missing files, \
checks=, the threads that stopped and what they last waited on) and say what it is. Use known_issues only to \
confirm that cause, or when the log does not show one. It reads the RPCS3 issues on GitHub that name the game, with \
their state, opening text and newest comments, and the fatal errors in logs attached to the first open ones, marked \
when they fail in the same function as this run. It needs network use on; when it is off, it says so, and \
log_summary's known_issues line names the issue search, compatibility entry and wiki page to check by hand. An issue \
matches only when the log shares its evidence, not a similar description; a run can fail for its own reasons \
(missing game files, settings), and "no issue matches" is a valid answer.
Times are game time from the log (seconds, M:SS or H:MM:SS); addresses are hexadecimal. Answers cite \
their source ([elf], [heuristic], [nid]); each log event ends with its line in the log as grep -n \
counts it ([line 123], or [lines 120–180] for a collapsed run), so a report can quote it without reading \
the log. IPs and user names are masked."""


def string(description):
    return {'type': 'string', 'description': description}


def number(description):
    return {'type': 'number', 'description': description}


LINES = {
    'type': 'integer',
    'minimum': 1,
    'maximum': MAX_LINES,
    'description': f'Line budget for the answer (default {DEFAULT_LINES}).',
}
WINDOW = {
    'from': string('Start of the window, game time (seconds, M:SS or H:MM:SS).'),
    'to': string('End of the window, game time.'),
    'thread': string(
        'Only this thread: any part of its name (case ignored), or its id such as 0x1000010 when several threads '
        'share a name, or both, for example "PPU[0x1000000] main_thread".'
    ),
    'log_sha1': string('Use this indexed log instead of the current one.'),
    'anchor': string('Wall-clock anchor GAME=HH:MM:SS(.f) when the log header time is not precise enough.'),
}


def window_args(a, keys=('from', 'to', 'thread', 'log_sha1', 'anchor')):
    flags = {'from': '--from', 'to': '--to', 'thread': '--thread', 'log_sha1': '--log-sha1', 'anchor': '--anchor'}
    out = []
    for key in keys:
        if a.get(key) not in (None, ''):
            out += [flags[key], str(a[key])]
    return out


def optional(a, key, flag):
    return [flag, str(a[key])] if a.get(key) not in (None, '') else []


class Tool:
    def __init__(self, name, title, description, properties, build, required=(), writes=False):
        self.name, self.title, self.description = name, title, description
        self.properties = dict(properties, max_lines=LINES)
        self.required = list(required)
        self.build = build
        self.writes = writes

    def schema(self):
        return {
            'name': self.name,
            'title': self.title,
            'description': self.description,
            'inputSchema': {
                'type': 'object',
                'properties': self.properties,
                'required': self.required,
                'additionalProperties': False,
            },
            'annotations': {
                'title': self.title,
                'readOnlyHint': not self.writes,
                'destructiveHint': False,
                'idempotentHint': True,
                'openWorldHint': False,
            },
        }


def timeline_args(a):
    argv = ['timeline', *window_args(a)]
    for kind in a.get('types') or []:
        argv += ['--type', kind]
    if a.get('around'):
        argv += ['--around', str(a['around']), str(a.get('around_seconds', 5))]
    return argv + optional(a, 'capture', '--net')


TOOLS = [
    Tool(
        'case_open',
        'Open a case',
        'Index one run: a case folder or a case.json file listing the EBOOT, RPCS3 logs, captures and stack '
        'dumps. Indexes everything once (cached by SHA-1) and makes the newest log the current one. '
        'Run this first.',
        {'path': string('Case folder or case.json path.')},
        None,
        required=['path'],
        writes=True,
    ),
    Tool(
        'index',
        'Index one file',
        'Index a single EBOOT (.elf), RPCS3 log (.log/.txt) or capture (.pcapng/.pcap/.etl) and make it current.',
        {'path': string('File to index.')},
        lambda a: (
            ['index', a['path']]
            if a['path'].lower().endswith(EBOOT)
            else ['net', 'index', a['path']]
            if a['path'].lower().endswith(CAPTURE)
            else ['log', 'index', a['path']]
        ),
        required=['path'],
        writes=True,
    ),
    Tool(
        'at',
        'Explain an address',
        'What is at a PPU address: segment, containing function, import stub, nearby instructions with '
        'imports and strings named, and callers.',
        {'address': string('Hexadecimal address, for example 0x10200.')},
        lambda a: ['at', a['address']],
        required=['address'],
    ),
    Tool(
        'fn',
        'Describe a function',
        'The function containing an address: bounds, every call and string reference inside it, and callers.',
        {'address': string('Hexadecimal address inside the function.')},
        lambda a: ['fn', a['address']],
        required=['address'],
    ),
    Tool(
        'xrefs',
        'Find references',
        'Everything that references an address, a string or an import name (calls and TOC-relative loads).',
        {'target': string('Hexadecimal address, exact string, or import name such as cellGcmInit.')},
        lambda a: ['xrefs', a['target']],
        required=['target'],
    ),
    Tool(
        'strings',
        'Search strings',
        'Strings in the EBOOT containing this text (case-insensitive), with their addresses.',
        {'text': string('Text to search for.')},
        lambda a: ['strings', a['text']],
        required=['text'],
    ),
    Tool(
        'imports',
        'List imports',
        'The import table with names, NIDs, stubs and call counts, optionally for one library.',
        {'library': string('Library name, for example cellSysutil.')},
        lambda a: ['imports', *([a['library']] if a.get('library') else [])],
    ),
    Tool(
        'log_summary',
        'Summarize the log',
        'Header facts for the current RPCS3 log (title, build, GPU and driver, settings, wall clock); fatal= gives '
        "any fatal error with its place in RPCS3's source, RPCS3 stopping emulation and the thread states it wrote; "
        'then the notable events.',
        {k: WINDOW[k] for k in ('log_sha1', 'anchor')},
        lambda a: ['log', 'summary', *window_args(a, ('log_sha1', 'anchor'))],
    ),
    Tool(
        'timeline',
        'Timeline',
        'Log events (and capture events when a capture is indexed) on one clock, with repeated lines '
        'collapsed into loops. Narrow it with from/to, thread, types or around.',
        dict(
            WINDOW,
            types={
                'type': 'array',
                'items': {'type': 'string'},
                'description': 'Event types to keep, for example quiet, loop, error, warn, frozen, mem, context, missing, note, rate, usage, tty, spu-stop, match, gpu, net-gap. '
                'raw gives the parsed source lines themselves: with thread and a short window, a thread\'s last lines before a hang. '
                'SPU recompiler notes (SPU block is a loop, GETLLAR or PUTLLC pattern, Building function) are marked: they describe '
                'code being compiled, not code running or stuck.',
            },
            around=string('Event type or game time to center on.'),
            around_seconds=number('Half-width of the around window in seconds (default 5).'),
            capture=string('Capture file to join instead of the current one.'),
        ),
        timeline_args,
    ),
    Tool(
        'quiet',
        'Threads that went quiet',
        'Threads that logged steadily, then stopped while others kept going: the first thing to read for a freeze. '
        'Also the usage event: the syscalls that stopped for good in one interval, with the ones that fell and the '
        'ones that kept their pace, each list complete (some threads still running means a livelock or a wait that '
        'never ends).',
        WINDOW,
        lambda a: ['quiet', *window_args(a)],
    ),
    Tool(
        'threads',
        'Thread activity',
        'Every thread with its first and last log line, its line count, its longest silence (with where it began), '
        'the silence after its last line when that runs to the end, and its last message, newest last line first, '
        'and the threads still logging at the end of the log. A final silence longer than any earlier one is the '
        'hang; a thread that often goes quiet that long (shader compiles, loading) is not evidence. With from (and to), only the threads that logged in that '
        'window, plus the ones that had logged before it and went silent: use it to see which threads still run '
        'after a freeze. Worker pools (SPUW.*, RSX.W*) and threads sharing a name are one row.',
        WINDOW,
        lambda a: ['threads', *window_args(a)],
    ),
    Tool(
        'kernel',
        'Kernel Explorer dump',
        'RPCS3\'s Kernel Explorer dump in the log (Utilities > Kernel Explorer > Log All): every PPU thread\'s '
        'status, the kernel call it is in and for how long, the sync object it waits on (mutex, cond, event queue, '
        'semaphore) and who holds that object, and any circle of threads each waiting on a lock the next one holds '
        '(a deadlock among the game\'s locks). With at, the dump at or before that time when the log has several. '
        'A lock inside RPCS3 itself is not a kernel object: stuck with a stack dump shows those.',
        {
            'at': string('Game time; the Kernel Explorer dump at or before it (default: the last one).'),
            'log_sha1': string('Use this indexed log instead of the current one.'),
        },
        lambda a: ['kernel', *window_args(a, ('log_sha1',)), *optional(a, 'at', '--at')],
    ),
    Tool(
        'calls',
        'Syscall rates',
        'Every syscall\'s rate from RPCS3\'s PPU usage lists (about every 10 s). With at, the interval that ends at '
        'or after that time against the interval before it, marking calls that stopped or started; without at, the '
        'average rate over from/to (or the whole log), with the first and last interval\'s rate. Use it before '
        'and after a hang to see what kept running. RPCS3\'s first list holds each call\'s total since the game '
        'started: at with its time lists those totals, so you can see what ran before the first interval. The lists '
        'count all the game\'s PPU threads together, so they do not say which thread made a call.',
        {
            'at': string('Game time; shows the usage interval ending at or after it.'),
            'from': WINDOW['from'],
            'to': WINDOW['to'],
            'log_sha1': WINDOW['log_sha1'],
        },
        lambda a: ['calls', *window_args(a, ('from', 'to', 'log_sha1')), *optional(a, 'at', '--at')],
    ),
    Tool(
        'known_issues',
        'Known RPCS3 issues',
        'Use it last: after finding the cause from the log\'s own evidence, to confirm it, or when the log does '
        'not show one. The RPCS3 issues on GitHub whose title names this log\'s game, or that mention its serial: open first, '
        'the ones naming the serial before title matches (a title word can match other games), with when each was '
        'opened and updated, its labels, its opening text, the newest comments of the first open ones, and its '
        'link. For the first three open issues it reads up to three RPCS3 logs attached to each, newest first, keeping '
        'only their build and fatal errors, and marks each log whose fatal error is in the same function as this '
        'log\'s. Reports describe what a player saw (a black screen, the game stops responding), not the log line, '
        'so a match rests on such evidence, and a mismatch is shown as plainly: a similar description is not a '
        'match, and when no issue shares the log\'s evidence, none matches. It sends only the '
        'game\'s title and serial to GitHub (then the found issues\' numbers, for their comments, and downloads '
        'the attached logs those name), and keeps the answers for a day and what an attached log showed for good. '
        'It needs network use turned on (PS3CTX_ONLINE=1 in this server\'s launch settings, or `ps3ctx online on`); '
        'when it is off it says "skipped: needs --online" and gives the links to search by hand.',
        {'log_sha1': WINDOW['log_sha1']},
        lambda a: ['issues', *window_args(a, ('log_sha1',))],
    ),
    Tool(
        'disc_files',
        'Disc files missing from the dump',
        'For a disc game (serial starting with B or M): every disc path (/dev_bdvd/) the game failed to find in the '
        'log, checked against the disc\'s own file list from its IRD file in the public IRD database. A path the disc '
        'has but the dump lacks means an incomplete or damaged dump; a path the disc does not have either is the game '
        'looking for an optional file. It also compares the size RPCS3 logged for every disc file the game opened '
        'with that file\'s size on the disc: a different size means the file was cut short, padded or replaced. '
        'With contents, it also reads the dump (the folder or decrypted ISO the log ran from, or dump) and compares '
        'each disc file\'s MD5 with the disc\'s: a file of the right size with other bytes is damaged (opened: the '
        'files the game opened, quick; all: every disc file, minutes for a large game). It sends only the serial (it reads the database\'s list and downloads that '
        'disc\'s IRD) and needs network use on (PS3CTX_ONLINE=1); off, it says "skipped: needs --online".',
        {
            'contents': {
                'type': 'string',
                'enum': ['opened', 'all'],
                'description': "Also compare the dump's files with the disc's MD5s: the files the game opened, or all.",
            },
            'dump': string('The dump (a folder copy or an ISO) when it is not where the log says the game ran from.'),
            'log_sha1': WINDOW['log_sha1'],
        },
        lambda a: [
            'disc',
            *(['--contents', a['contents']] if a.get('contents') else []),
            *(['--dump', a['dump']] if a.get('dump') else []),
            *window_args(a, ('log_sha1',)),
        ],
    ),
    Tool(
        'log_search',
        'Search the log',
        'Every log line containing a text (case ignored), for example a function, module or message name: '
        'identical lines from one thread are one row with their count, first and last time and line numbers. '
        'Use it instead of grep on the log. It searches timestamped lines; settings are in log_summary.',
        {
            'text': string('Text to find.'),
            'from': WINDOW['from'],
            'to': WINDOW['to'],
            'thread': WINDOW['thread'],
            'log_sha1': WINDOW['log_sha1'],
        },
        lambda a: ['search', a['text'], *window_args(a, ('from', 'to', 'thread', 'log_sha1'))],
        required=['text'],
    ),
    Tool(
        'loops',
        'Repeating loops',
        'Repeating log patterns per thread (for example one call repeated hundreds of times), with the return address.',
        WINDOW,
        lambda a: ['loops', *window_args(a)],
    ),
    Tool(
        'rate',
        'Rate changes',
        'Frames per interval, with drop and zero flags, from sys_rsx_context_attribute. When a game never calls it '
        '30 times in 10 s, it does not flip through it: frames show as unknown, not zero. Also the usage event (the '
        'syscalls that stopped for good, fell or kept their pace).',
        WINDOW,
        lambda a: ['rate', *window_args(a)],
    ),
    Tool(
        'perf',
        'CPU and RAM',
        'CPU and RAM samples from RPCS3\'s Performance Sensor about every 10 s (with the cores at 90% or more, '
        'or the busiest core: a pinned core with the game stopped means a thread is spinning), and ram-high when RAM '
        'passes 95% of the PC\'s total (re-armed below 90%). The sensor\'s RAM is the whole PC\'s memory in use (all '
        'programs), not RPCS3\'s own. The header gives ram_total_mb and ram_peak_mb, and compiles (what RPCS3 compiled and when: the usual cause of a slow first boot). Without full, a long log shows '
        'about 30 evenly spaced samples plus every ram-high and the peak.',
        WINDOW,
        lambda a: ['perf', *window_args(a)],
    ),
    Tool(
        'files',
        'Files, movies, saves and reads',
        'Parts of split game files the game could not find after reading the part before (missing: an incomplete '
        'game copy, unlike the many failed lookups of optional files every game makes), files the game opened '
        '(path, size, bytes read or written, how long open), movies (video files such as '
        '.sfd, .usm, .pam, .bik), save-data calls, and bursts of file reads (20 or more sys_fs_read calls per 10 s, '
        'from the syscall stats). From RPCS3\'s own logging, so it works for any game. Use it with a window to see '
        'what the game was doing, for example while RAM climbed.',
        WINDOW,
        lambda a: ['files', *window_args(a)],
    ),
    Tool(
        'mem',
        'Memory faults and maps',
        'For each access violation, which logged shared-memory or RSX I/O mapping held the faulting address and '
        'whether the game had already unmapped it (and when, by which thread), plus RPCS3\'s notice when it stopped '
        'emulation itself. With address, every logged map and unmap that covered that guest address. From RPCS3\'s '
        'own syscall logging, so it works for any game.',
        dict(WINDOW, address=string('Guest address (hex) to trace, for example the address of an access violation.')),
        lambda a: ['mem', *window_args(a), *(['--addr', a['address']] if a.get('address') else [])],
    ),
    Tool(
        'log_net',
        'Network events in the log',
        'DNS lookups, connects and teardowns that RPCS3 logged.',
        WINDOW,
        lambda a: ['net', *window_args(a)],
    ),
    Tool(
        'stuck',
        'Freeze report',
        'Each thread at a freeze: state (parked, lock-wait, idle, running; the output says what each means), where '
        'it is, last log activity and '
        'any matched known signature. Uses a saved cdb stack dump, or attaches cdb read-only to a running '
        'RPCS3 by process ID. Without either, uses the stack dump listed in the open case.',
        {
            'stacks': string('Saved cdb stack dump (.txt).'),
            'pid': string('RPCS3 process ID for a live, read-only cdb attach.'),
            'log': string('RPCS3 log to join instead of the current one.'),
            'at': string('Wall-clock time of the dump (HH:MM) when the file does not record it.'),
            'eboot': string('SHA-1 of the indexed EBOOT (defaults to the open case).'),
        },
        None,
    ),
    Tool(
        'snapshots',
        'Saved freeze snapshots',
        'List saved stuck snapshots, or show one: every thread\'s state, the stopped PPU threads first '
        '(parked, lock-wait), or with thread one thread\'s frames.',
        {
            'id': string('Snapshot ID or prefix to show; omit to list.'),
            'thread': string('Thread name, host ID or PPU ID within the snapshot.'),
        },
        lambda a: ['snap', 'show', a['id'], *optional(a, 'thread', '--thread')] if a.get('id') else ['snap', 'list'],
    ),
    Tool(
        'net_summary',
        'Capture summary',
        'Traffic per direction for the current capture: packets, rates, first and last times, packet kinds.',
        {'sha1': string('Use this indexed capture instead of the current one.')},
        lambda a: ['net', 'summary', *optional(a, 'sha1', '--sha1')],
    ),
    Tool(
        'net_changes',
        'Capture changes',
        'Where traffic changed: new packet kinds, the last steady stretch, pauses and stops per direction.',
        {
            'from': string('Start, wall clock HH:MM:SS or capture seconds.'),
            'to': string('End.'),
            'sha1': string('Indexed capture SHA-1.'),
        },
        lambda a: [
            'net',
            'changes',
            *optional(a, 'from', '--from'),
            *optional(a, 'to', '--to'),
            *optional(a, 'sha1', '--sha1'),
        ],
    ),
    Tool(
        'net_gaps',
        'Capture gaps',
        'Pauses in each direction longer than a minimum.',
        {
            'min': number('Minimum gap in seconds.'),
            'from': string('Start.'),
            'to': string('End.'),
            'sha1': string('Indexed capture SHA-1.'),
        },
        lambda a: [
            'net',
            'gaps',
            *optional(a, 'min', '--min'),
            *optional(a, 'from', '--from'),
            *optional(a, 'to', '--to'),
            *optional(a, 'sha1', '--sha1'),
        ],
    ),
    Tool(
        'net_seq',
        'Sequence counters',
        'Counters found in the payloads per direction (offset, width, highest value), to spot stalls.',
        {'sha1': string('Indexed capture SHA-1.')},
        lambda a: ['net', 'seq', *optional(a, 'sha1', '--sha1')],
    ),
]
BY_NAME = {t.name: t for t in TOOLS}


class ToolError(Exception):
    pass


def masked(text):
    return Mask(cache_dir()).text(text)


def run_cli(argv, max_lines=DEFAULT_LINES):
    """Run one CLI command in-process and return its text, within the line budget."""
    full = max_lines > DEFAULT_LINES
    out, err = io.StringIO(), io.StringIO()
    code = 0
    with (
        patch('sys.argv', ['ps3ctx', *argv, *(['--full'] if full else [])]),
        redirect_stdout(out),
        redirect_stderr(err),
    ):
        try:
            cli.main()
        except SystemExit as exc:
            code = exc.code if isinstance(exc.code, int) else (0 if exc.code is None else 1)
    if code:
        message = err.getvalue().strip().splitlines()
        raise ToolError(message[-1] if message else f'exit status {code}')
    raw = out.getvalue().rstrip('\n').splitlines()
    # The CLI's own "More ... with --full" line names a CLI flag; replace it with the budget hint.
    lines = [line for line in raw if not (line.startswith('More ') and line.endswith('with --full'))]
    more = len(lines) != len(raw)
    if len(lines) > max_lines:
        lines = lines[: max_lines - 1]
        more = True
    if more:
        hint = 'raise max_lines (up to 400)' if max_lines < MAX_LINES else 'narrow it with from/to or thread'
        lines.append(f'[more results: {hint}]')
    return '\n'.join(lines) or '(no results)'


def expand(value, base):
    path = Path(os.path.expandvars(value))
    return path if path.is_absolute() else base / path


def read_case(path):
    """Return the case's files as dict(eboot=Path|None, logs=[...], captures=[...], stacks=[...])."""
    path = Path(os.path.expandvars(path))
    if path.is_dir() and not (path / 'case.json').is_file():
        files = sorted((p for p in path.iterdir() if p.is_file()), key=lambda p: (p.stat().st_mtime, p.name))
        eboots = [p for p in files if p.suffix.lower() in EBOOT]
        captures = [p for p in files if p.suffix.lower() in CAPTURE]
        stems = {p.stem for p in captures if p.suffix.lower() != '.etl'}
        return dict(
            eboot=eboots[-1] if eboots else None,
            logs=[p for p in files if p.suffix.lower() == '.log'],
            captures=[p for p in captures if not (p.suffix.lower() == '.etl' and p.stem in stems)],
            stacks=[p for p in files if p.suffix.lower() == '.txt' and 'stack' in p.name.lower()],
        )
    if path.is_dir():
        path = path / 'case.json'
    if not path.is_file():
        raise ToolError('Case not found: give a case folder or a case.json file')
    try:
        spec = json.loads(path.read_text(encoding='utf-8-sig'))
    except ValueError as exc:
        raise ToolError(f'case.json is not valid JSON: {exc}') from None
    base = path.parent
    lists = {k: [expand(v, base) for v in spec.get(k, [])] for k in ('logs', 'captures', 'stacks')}
    return dict(eboot=expand(spec['eboot'], base) if spec.get('eboot') else None, **lists)


def case_file():
    return cache_dir() / 'current-case.json'


def open_case(path):
    case = read_case(path)
    missing = [
        str(p.name) for p in [case['eboot'], *case['logs'], *case['captures'], *case['stacks']] if p and not p.is_file()
    ]
    if missing:
        raise ToolError('Case files not found: ' + ', '.join(missing))
    if not (case['eboot'] or case['logs'] or case['captures']):
        raise ToolError('The case lists no EBOOT, log or capture')
    report = []
    steps = []
    if case['eboot']:
        steps.append(('EBOOT', case['eboot'], ['index', str(case['eboot'])]))
    for p in case['captures']:
        steps.append(('capture', p, ['net', 'index', str(p)]))
    for p in case['logs']:  # the last log indexed becomes the current one
        steps.append(('log', p, ['log', 'index', str(p)]))
    eboot = sha1(case['eboot']) if case['eboot'] else None
    if not eboot:  # no EBOOT in this case: another case's EBOOT must not name this game's addresses
        (cache_dir() / 'current').unlink(missing_ok=True)
    for kind, p, argv in steps:
        text = run_cli(argv, 6)
        report.append(f'{kind} {p.name}:\n  ' + '\n  '.join(text.splitlines()))
        if kind == 'log' and eboot:
            # Remember that this log's game runs this EBOOT, so log answers name functions.
            run_cli(['log', 'summary', '--eboot', eboot], 1)
    if case['logs']:
        report.append(f'current log: {case["logs"][-1].name}')
    if case['stacks']:
        report.append('stack dumps: ' + ', '.join(p.name for p in case['stacks']) + ' (stuck uses the newest)')
    root = cache_dir()
    root.mkdir(parents=True, exist_ok=True)
    case_file().write_text(
        json.dumps(
            dict(
                opened=datetime.now().isoformat(timespec='seconds'),
                eboot=eboot,
                stacks=[str(p) for p in case['stacks']],
            )
        ),
        encoding='utf-8',
    )
    return '\n'.join(report)


def sha1(path):
    digest = hashlib.sha1()
    with path.open('rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            digest.update(chunk)
    return digest.hexdigest()


def current_case():
    return json.loads(case_file().read_text(encoding='utf-8')) if case_file().is_file() else {}


def stuck_args(a):
    case = current_case()
    argv = ['stuck', *optional(a, 'stacks', '--stacks'), *optional(a, 'pid', '--pid')]
    if not (a.get('stacks') or a.get('pid')):
        stacks = case.get('stacks') or []
        if not stacks:
            raise ToolError('Give stacks (a saved cdb dump) or pid, or open a case that lists a stack dump')
        argv += ['--stacks', stacks[-1]]
    eboot = a.get('eboot') or case.get('eboot')
    return argv + optional(a, 'log', '--log') + optional(a, 'at', '--at') + (['--eboot', eboot] if eboot else [])


def call_tool(name, arguments):
    tool = BY_NAME.get(name)
    if tool is None:
        raise KeyError(name)
    arguments = dict(arguments or {})
    unknown = set(arguments) - set(tool.properties)
    if unknown:
        raise ToolError('Unknown argument: ' + ', '.join(sorted(unknown)))
    missing = [k for k in tool.required if arguments.get(k) in (None, '')]
    if missing:
        raise ToolError('Missing argument: ' + ', '.join(missing))
    budget = arguments.pop('max_lines', DEFAULT_LINES)
    if not isinstance(budget, int) or not 1 <= budget <= MAX_LINES:
        raise ToolError(f'max_lines must be an integer from 1 to {MAX_LINES}')
    if name == 'case_open':
        return open_case(arguments['path'])
    argv = stuck_args(arguments) if name == 'stuck' else tool.build(arguments)
    return run_cli(argv, budget)


def result(id, value):
    return {'jsonrpc': '2.0', 'id': id, 'result': value}


def error(id, code, message):
    return {'jsonrpc': '2.0', 'id': id, 'error': {'code': code, 'message': message}}


def handle(message):
    """Return the response for one JSON-RPC message, or None for a notification."""
    if not isinstance(message, dict) or message.get('jsonrpc') != '2.0' or not isinstance(message.get('method'), str):
        return error(message.get('id') if isinstance(message, dict) else None, -32600, 'Invalid request')
    id, method, params = message.get('id'), message['method'], message.get('params') or {}
    if 'id' not in message:
        return None  # notifications (initialized, cancelled) need no answer
    if method == 'initialize':
        asked = params.get('protocolVersion')
        from . import __version__

        return result(
            id,
            {
                'protocolVersion': asked if asked in PROTOCOLS else PROTOCOLS[0],
                'capabilities': {'tools': {'listChanged': False}},
                'serverInfo': {'name': 'ps3ctx', 'version': __version__},
                'instructions': INSTRUCTIONS,
            },
        )
    if method == 'ping':
        return result(id, {})
    if method == 'tools/list':
        return result(id, {'tools': [t.schema() for t in TOOLS]})
    if method == 'tools/call':
        name = params.get('name')
        if name not in BY_NAME:
            return error(id, -32602, f'Unknown tool: {name}')
        try:
            text, failed = call_tool(name, params.get('arguments')), False
        except ToolError as exc:
            text, failed = masked(str(exc)), True
        except Exception as exc:  # a bug in ps3ctx: report it to the caller instead of dying
            text, failed = masked(f'ps3ctx internal error: {type(exc).__name__}: {exc}'), True
        return result(id, {'content': [{'type': 'text', 'text': text}], 'isError': failed})
    return error(id, -32601, f'Method not found: {method}')


def serve(lines, write):
    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            message = json.loads(line)
        except ValueError:
            write(error(None, -32700, 'Parse error'))
            continue
        if isinstance(message, list):
            replies = (
                [r for r in map(handle, message) if r is not None]
                if message
                else [error(None, -32600, 'Invalid request')]
            )
            if replies:
                write(replies)
        else:
            reply = handle(message)
            if reply is not None:
                write(reply)


def main(argv=()):
    if argv:
        print('usage: python -m ps3ctx mcp   (speaks MCP over stdin/stdout)', file=sys.stderr)
        return 2
    # Keep the real stdout for protocol messages only. Anything else that writes to
    # file descriptor 1 (a child process, a stray print) goes to stderr instead.
    protocol = io.TextIOWrapper(os.fdopen(os.dup(1), 'wb'), encoding='utf-8', newline='\n')
    os.dup2(2, 1)
    sys.stdout = io.TextIOWrapper(os.fdopen(os.dup(2), 'wb'), encoding='utf-8', errors='replace', line_buffering=True)

    def write(reply):
        protocol.write(json.dumps(reply, ensure_ascii=False) + '\n')
        protocol.flush()

    serve(io.TextIOWrapper(sys.stdin.buffer, encoding='utf-8', errors='replace'), write)
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
