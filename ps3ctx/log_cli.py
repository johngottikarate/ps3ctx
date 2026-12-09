# SPDX-License-Identifier: GPL-2.0-only
"""Timeline selection, image annotations, and privacy-aware rendering."""

import argparse
from contextlib import ExitStack, closing
from datetime import datetime, time, timedelta
import ipaddress
import json
from pathlib import Path
import re
from urllib.parse import quote_plus
import sqlite3
import sys

from .index import cache_dir, connect
from .logs import log_index, open_log, seconds

COMMANDS = (
    'log',
    'timeline',
    'quiet',
    'loops',
    'net',
    'rate',
    'perf',
    'files',
    'mem',
    'threads',
    'calls',
    'search',
    'issues',
    'disc',
    'kernel',
)
TYPES = {
    'quiet': ('quiet', 'usage'),
    'loops': ('loop',),
    'net': ('dns', 'connect', 'teardown'),
    'rate': ('rate', 'usage'),
    'perf': ('perf', 'ram-high'),
    'files': ('note', 'missing', 'file', 'movie', 'save', 'reads'),
    'mem': ('mem', 'frozen', 'context'),
}
IP = re.compile(
    r'(?<!\d)(?:\d{1,3}\.){3}\d{1,3}(?!\d)|'
    r'(?<![\w:])(?:[a-fA-F0-9]{0,4}:){2,}[a-fA-F0-9:.]*(?![\w:])'
)


class Mask:
    def __init__(self, root, visible=False):
        p = root / 'roles.json'
        self.roles = json.loads(p.read_text(encoding='utf-8-sig')) if p.exists() else {}
        p = root / 'redact.txt'
        self.literals = (
            sorted(filter(None, p.read_text(encoding='utf-8-sig').splitlines()), key=len, reverse=True)
            if p.exists()
            else []
        )
        self.visible = visible
        self.unknown = {}

    def text(self, value):
        def sub(match):
            raw = match[0]
            try:
                addr = str(ipaddress.ip_address(raw))
            except ValueError:
                return raw
            if addr in self.roles:
                return '<' + self.roles[addr] + '>'
            return self.unknown.setdefault(addr, f'<ip#{len(self.unknown) + 1}>')

        if not self.visible:
            value = IP.sub(sub, value)
        value = re.sub(
            r'''(?i)(\b(?:username|online[_ ]?id|account[_ ]?name)\s*[:=]?\s*['"])[^'"]+(['"])''',
            r'\1<redacted>\2',
            value,
        )
        # RPCS3 writes both C:\Users\name and C:/Users/name.
        value = re.sub(r'''(?i)([a-z]:[\\/]+users[\\/]+)[^\\/\s'"`]+''', r'\1<redacted>', value)
        # And on Linux /home/name, on macOS /Users/name.
        value = re.sub(r'''(?<![\w:])(/(?:home|Users)/)[^/\s'"`<]+''', r'\1<redacted>', value)
        for token in self.literals:
            value = value.replace(token, '<redacted>')
        return value

    def apply(self, obj):
        if isinstance(obj, str):
            return self.text(obj)
        if isinstance(obj, dict):
            return {self.text(k) if isinstance(k, str) else k: self.apply(v) for k, v in obj.items()}
        if isinstance(obj, list):
            return [self.apply(v) for v in obj]
        return obj


def clock(t):
    ms = round(t * 1000)
    return f'{ms // 60000}:{ms // 1000 % 60:02}.{ms % 1000:03}'


def origin(meta, anchor):
    start = datetime.fromisoformat(meta['start']) if 'start' in meta else None
    if anchor:
        game, wall = anchor.split('=', 1)
        date = (start or datetime(1970, 1, 1)).date()
        return datetime.combine(date, time.fromisoformat(wall)) - timedelta(seconds=seconds(game)), 'override'
    return start, 'Current Time' if start else 'unavailable'


def image_for(stack, meta, explicit):
    path = cache_dir() / 'log-image-notes.sqlite'
    ppu = meta.get('ppu')
    if not explicit and (not ppu or not path.exists()):
        return None
    with closing(sqlite3.connect(path)) as notes:
        notes.execute('CREATE TABLE IF NOT EXISTS mapping(ppu TEXT PRIMARY KEY, sha1 TEXT)')
        match = notes.execute('SELECT sha1 FROM mapping WHERE ppu=?', (ppu,)).fetchone()
        sha = explicit or (match and match[0])
        if not sha:
            return None
        image = stack.enter_context(closing(connect(sha)))
        if explicit and ppu:
            notes.execute('INSERT OR REPLACE INTO mapping VALUES (?,?)', (ppu, sha))
            notes.commit()
        return image


def annotate(image, row):
    lr = row.get('lr')
    addr = lr or row.get('addr')
    if not addr or not image:
        return
    fn = image.execute('SELECT va,end FROM functions WHERE va<=? ORDER BY va DESC LIMIT 1', (addr,)).fetchone()
    if fn and addr < fn[1]:
        row['function'] = hex(fn[0])
    if lr:
        imp = image.execute(
            "SELECT name FROM refs JOIN imports ON target=stub WHERE pc=? AND kind='call'", (lr - 4,)
        ).fetchone()
        if imp:
            row['after'] = imp[0]


POOL = re.compile(r'^(.*\.W?)\d+$')  # worker pools such as SPUW.3 and RSX.W12
END_MARGIN = 12  # seconds: the syscall stats and the performance sensor log about every 10 s
THREAD_ID = re.compile(r'0x[0-9a-fA-F]+')
# Notes the SPU recompiler writes while it compiles a task: they describe code, not code running or stuck.
SPU_COMPILER = re.compile(
    r'^(?:\[0x[0-9a-fA-F]+\] )?(?:New SPU block compiled|Precompiling fallthrough|SPU block is a loop'
    r'|Postponed r\d+ store|PUTLLC(?:16)? [Pp]attern|GETLLAR pattern|Reduced loop pattern|SPU Block Dump'
    r'|Building function|At 0x[0-9a-fA-F]+: indirect branch)'
)
COMPILER_NOTE = ' (SPU recompiler note: about code being compiled, not a sign it runs or is stuck)'


def clip(text, limit):
    """Shorten a long line in the middle, so its end (often the error or the result) survives."""
    if len(text) <= limit:
        return text
    tail = limit // 3
    return text[: limit - tail - 3] + ' … ' + text[-tail:]


def thread_spec(spec):
    """--thread as (part of a name, thread id): 'main', '0x1000010', 'PPU[0x1000000] main_thread'.
    Several threads can share a name (seven CThreads), so an id picks one."""
    if not spec:
        return None, None
    found = THREAD_ID.search(spec)
    if not found:
        return spec, None
    rest = spec[: found.start()] + spec[found.end() :]
    rest = re.sub(r'\b(?:PPU|SPU|RawSPU|Thread)\b|[\[\](){}]', ' ', rest, flags=re.IGNORECASE)
    return ' '.join(rest.split()) or None, hex(int(found[0], 16))


def thread_sql(spec):
    """SQL conditions and values for --thread on a table with thread and line columns."""
    name, tid = thread_spec(spec)
    clauses, values = [], []
    if name:
        clauses.append('instr(lower(thread),lower(?))>0')
        values.append(name)
    if tid:
        clauses.append('line IN (SELECT line FROM raw WHERE tid=?)')
        values.append(tid)
    return clauses, values


def threads_view(db, args, mask, base):
    """Each thread's first and last line, newest last line first, and which threads still log in a window."""
    conditions, params = [], []
    for clause, value in (('gtime>=?', args.start), ('gtime<=?', args.stop)):
        if value is not None:
            conditions.append(clause)
            params.append(value)
    sql = """SELECT kind,tid,thread,count(*) AS lines,min(gtime) AS first,max(gtime) AS last,
             min(line) AS first_line,max(line) AS last_line FROM raw {} GROUP BY kind,tid,thread"""
    # One min() or max() per query, so SQLite takes the other columns from that row.
    gap_sql = """SELECT kind,tid,thread,max(gap) AS gap,gtime-gap AS gap_from,line AS gap_line FROM
             (SELECT kind,tid,thread,line,gtime,gtime-lag(gtime) OVER (PARTITION BY kind,tid,thread ORDER BY line) AS gap
              FROM raw {}) GROUP BY kind,tid,thread"""
    last_sql = 'SELECT kind,tid,thread,max(line),text FROM raw {} GROUP BY kind,tid,thread'

    want_name, want_tid = thread_spec(args.thread)

    def grouped(where, values):
        groups = {}
        gaps = {(r[0], r[1], r[2]): r[3:] for r in db.execute(gap_sql.format(where), values)}
        texts = {(r[0], r[1], r[2]): r[4] for r in db.execute(last_sql.format(where), values)}
        for r in db.execute(sql.format(where), values):
            r = dict(r)
            gap, gap_from, gap_line = gaps.get((r['kind'], r['tid'], r['thread'])) or (None, None, None)
            last_text = texts.get((r['kind'], r['tid'], r['thread']))
            if want_name and want_name.lower() not in (r['thread'] or '').lower():
                continue
            if want_tid and r['tid'] != want_tid:
                continue
            name = r['thread'] or r['kind'] or '?'
            pool = None if args.full else POOL.match(name)
            # Without --full, a worker pool and threads that share a name (one per task) are one row.
            # Pool workers log under their own names (SPUW.2), so the pool is the kind too.
            kind = pool[1] + '*' if pool else r['kind']
            key = (kind, pool[1] + '*' if pool else name) if not args.full else (kind, r['tid'], name)
            g = groups.get(key)
            if g is None:
                groups[key] = dict(
                    type='thread',
                    thread=key[1] if not args.full else name,
                    kind=kind,
                    tid=r['tid'],
                    threads=1,
                    lines=r['lines'],
                    first=r['first'],
                    last=r['last'],
                    first_line=r['first_line'],
                    last_line=r['last_line'],
                    latest=name,
                    longest_gap=gap,
                    gap_from=gap_from,
                    gap_line=gap_line,
                    last_text=last_text,
                    ids=[r['tid']],
                )
                continue
            g['threads'] += 1
            g['ids'].append(r['tid'])
            g['lines'] += r['lines']
            if g['tid'] != r['tid']:
                g['tid'] = None
            if r['first'] < g['first']:
                g['first'], g['first_line'] = r['first'], r['first_line']
            if r['last'] > g['last']:
                g['last'], g['last_line'], g['latest'], g['last_text'] = r['last'], r['last_line'], name, last_text
            if gap is not None and (g['longest_gap'] is None or gap > g['longest_gap']):
                g['longest_gap'], g['gap_from'], g['gap_line'] = gap, gap_from, gap_line
        return sorted(groups.values(), key=lambda g: (-g['last'], g['thread']))

    (log_end,) = db.execute('SELECT max(gtime) FROM raw').fetchone()
    rows = grouped('WHERE ' + ' AND '.join(conditions) if conditions else '', params)
    silent = []
    if args.start is not None:
        seen = {(g['kind'], g['thread']) for g in rows}
        silent = [g for g in grouped('WHERE gtime<?', [args.start]) if (g['kind'], g['thread']) not in seen]
    for g in rows + silent:
        g['gtime'] = g['last']
        g['thread'] = mask.text(g['thread'])
        g['latest'] = mask.text(g['latest'])
        g['last_text'] = clip(mask.text(g['last_text'] or ''), 160)
        g['compiler_note'] = bool(SPU_COMPILER.match(g['last_text']))
        ids = g.pop('ids')
        if g['threads'] > 1 and all(i and i.startswith('0x') for i in ids):
            g['ids'] = sorted(ids, key=lambda i: int(i, 16))
        g['line'] = g['first_line']
        # The silence after the last line, when it runs to the end of the log: compare it with longest_gap.
        end = log_end if args.stop is None else min(log_end, args.stop)
        g['silent_to_end'] = round(end - g['last'], 3) if end - g['last'] > END_MARGIN else None
        # Only a final silence longer than every earlier one marks where a thread stopped; a thread that is
        # often quiet that long (RSX logs only shader compiles) says nothing by its last line.
        if g['silent_to_end'] is not None and g['longest_gap'] is not None:
            g['final_silence'] = 'longest' if g['silent_to_end'] > g['longest_gap'] else 'usual'
    ending = [g['thread'] for g in rows if log_end is not None and g['last'] >= log_end - END_MARGIN]
    if args.json:
        print(
            json.dumps(
                {
                    'header': {'log_end': log_end, 'logging_at_end': ending, 'window': [args.start, args.stop]},
                    'results': rows,
                    'silent': silent,
                }
            )
        )
        return

    def ident(g):
        tag = g['kind'] if g['kind'] and g['kind'] not in g['thread'] else ''
        if g['tid'] and g['threads'] == 1:
            tag = f"{tag} {g['tid']}".strip()
        return f"{g['thread']}" + (f' ({tag})' if tag else '') + (f" ×{g['threads']}" if g['threads'] > 1 else '')

    def where(t):
        wall = (base + timedelta(seconds=t)).strftime('%H:%M:%S.%f')[:-3] if base else '?'
        return f'{clock(t)} ({wall})'

    window = ''
    if args.start is not None or args.stop is not None:
        window = f" from {clock(args.start) if args.start is not None else 'the start'}"
        window += f" to {clock(args.stop) if args.stop is not None else 'the end'}"
    print(
        f'{len(rows)} threads logged{window}, newest last line first'
        + ('' if args.full else '; worker pools and threads sharing a name are one row (--full lists each)')
        + '.'
    )
    if log_end is not None:
        print(
            f'Log ends at {where(log_end)}. Logging in its last {END_MARGIN} s: ' + (', '.join(ending) or 'none') + '.'
        )
    limit = None if args.full else 34
    shown = rows if limit is None else rows[:limit]
    for g in shown:
        latest = f", latest {g['latest']}" if g['threads'] > 1 else ''
        span = (
            f"lines {g['first_line']}–{g['last_line']}"
            if g['last_line'] > g['first_line']
            else f"line {g['first_line']}"
        )
        quiet = ''
        if g['longest_gap'] is not None:
            who = ' (of any one of them)' if g['threads'] > 1 else ''
            quiet = (
                f"; longest silence{who} {g['longest_gap']:.1f} s from {clock(g['gap_from'])} [line {g['gap_line']}]"
            )
        if g['silent_to_end'] is not None:
            quiet += f"; then silent {g['silent_to_end']:.1f} s to the end"
            if g.get('final_silence') == 'longest':
                quiet += ' (longer than any silence before it: where this thread stopped)'
            elif g.get('final_silence') == 'usual':
                quiet += (
                    ' (no longer than its silences before it: it is often quiet this long, so its last line '
                    'does not mark a stop or say what came next)'
                )
        last_text = f'; last: {clip(g["last_text"], 110)}' if g['last_text'] else ''
        if g['compiler_note']:
            last_text += COMPILER_NOTE
        if g.get('ids'):
            shown_ids = g['ids'][:8]
            latest += ', ids ' + ', '.join(shown_ids) + (' …' if len(g['ids']) > 8 else '')
        print(
            f"{where(g['last'])} thread {ident(g)}  {g['lines']} lines from {clock(g['first'])} to {clock(g['last'])}"
            f'{latest}{quiet}{last_text} [{span}]'
        )
    if silent:
        names = [f"{ident(g)} last at {clock(g['last'])} [line {g['last_line']}]" for g in silent]
        cap = None if args.full else 12
        more = f' and {len(names) - cap} more' if cap and len(names) > cap else ''
        print('Silent in this window (logged before it): ' + '; '.join(names[:cap]) + more)
    if limit is not None and len(rows) > limit:
        print('More threads available with --full')
    print(
        "A thread's own source lines: timeline with --thread NAME --type raw (a window keeps it short); "
        'loops collapses its repeated calls. Threads that share a name: pick one by its id (--thread 0x1000010).'
    )


def calls_view(db, args, mask, base):
    """Every syscall's rate from RPCS3's usage lists: averaged over a window, or one interval against the one before."""
    from .log_events import usage_blocks

    blocks = usage_blocks(db)
    spans = [(i, blocks[i - 1][0], blocks[i][0]) for i in range(1, len(blocks))]

    def rate(i, name):
        """Calls per second in interval i, or None when this list is the call's first (its whole total so far)."""
        if name in blocks[i][3]:
            return None
        return blocks[i][2].get(name, 0) / max(blocks[i][0] - blocks[i - 1][0], 1e-9)

    def per_second(r):
        if r is None:
            return 'first listed'
        return f'{r:.0f}/s' if r >= 10 else f'{r:.1f}/s'

    if not blocks:
        raise ValueError('No PPU syscall usage lists in this log')
    # A call's first listing: its whole total since the game started, and when that was.
    first_seen = {}
    for i, block in enumerate(blocks):
        for name in block[3]:
            first_seen[name] = (block[2][name], block[0], i)
    first_list = (
        f"RPCS3's first usage list is at {clock(blocks[0][0])} [line {blocks[0][1] - 1}]: it holds each call's total "
        f"since the game started (calls --at {clock(blocks[0][0])} lists them)."
    )

    rows = []
    if args.at is not None:
        pick = next((i for i, block in enumerate(blocks) if block[0] >= args.at), None)
        if pick is None:
            raise ValueError('No usage list at or after that time')
        if pick == 0:
            title = f'The first usage list, at {clock(blocks[0][0])}: each call\'s total since the game started, with no list before it to give a rate'
            for name, count in blocks[0][2].items():
                rows.append(dict(syscall=name, rate=None, before=None, status='first list', so_far=count))
        else:
            title = f'Syscall rates in the interval {clock(blocks[pick - 1][0])}–{clock(blocks[pick][0])}'
            title += (
                f', against {clock(blocks[pick - 2][0])}–{clock(blocks[pick - 1][0])} before it' if pick >= 2 else ''
            )
        names = set(blocks[pick][2]) | (set(blocks[pick - 1][2]) if pick >= 2 else set()) if pick else set()
        for name in names:
            now = rate(pick, name)
            before = rate(pick - 1, name) if pick >= 2 else None
            status = ''
            if now == 0 and before:
                status = 'stopped'
            elif now and before == 0 and pick >= 2 and name not in blocks[pick - 1][3]:
                status = 'started'
            elif now and before and now >= 1 and 0.8 <= now / before <= 1.25:
                status = 'same pace'
            row = dict(syscall=name, rate=now, before=before, status=status)
            if now is None:
                row['so_far'] = blocks[pick][2][name]
            rows.append(row)
        key = 'rate'
        line = blocks[pick][1] - 1
        gtime = blocks[pick][0]
    else:
        chosen = [
            (i, a, b)
            for i, a, b in spans
            if (args.start is None or b > args.start) and (args.stop is None or a < args.stop)
        ]
        if not chosen:
            raise ValueError('No usage interval in that window')
        title = f'Syscall rates over {len(chosen)} intervals from {clock(chosen[0][1])} to {clock(chosen[-1][2])}'
        names = {n for i, _, _ in chosen for n in blocks[i][2]} | set(blocks[chosen[0][0] - 1][2])
        for name in names:
            rates = [(i, rate(i, name)) for i, _, _ in chosen]
            known = [(i, r) for i, r in rates if r is not None]
            # Its first listing, when that falls in the window or is the list that opens it.
            so_far = first_seen.get(name)
            so_far = so_far if so_far and chosen[0][0] - 1 <= so_far[2] <= chosen[-1][0] else None
            if not known and not so_far:
                continue
            elapsed = sum(blocks[i][0] - blocks[i - 1][0] for i, _ in known)
            count = sum(blocks[i][2].get(name, 0) for i, _ in known)
            row = dict(
                syscall=name,
                rate=count / max(elapsed, 1e-9) if known else None,
                first_rate=known[0][1] if known else None,
                last_rate=known[-1][1] if known else None,
                present=sum(1 for _, r in known if r),
                intervals=len(known),
            )
            if so_far:
                row.update(so_far=so_far[0], so_far_at=so_far[1])
            rows.append(row)
        key = 'rate'
        line = blocks[chosen[-1][0]][1] - 1
        gtime = chosen[-1][2]
    # Calls that stopped first: they are the point at a hang, and rate order would put them last.
    rows.sort(
        key=lambda r: (
            r.get('status') != 'stopped',
            -(r[key] or 0),
            -(r.get('before') or 0),
            -(r.get('so_far') or 0),
            r['syscall'],
        )
    )
    for r in rows:
        r.update(type='calls', gtime=gtime, line=line, thread='PPU Syscall Usage Thread')
    if args.json:
        header = {'title': title, 'first_list': blocks[0][0], 'threads': CALLS_SCOPE}
        print(json.dumps({'header': header, 'results': rows}))
        return
    if args.at is not None and pick == 0:
        print(title + '.')
    else:
        print(title + '. A call first listed in an interval has no rate there (the list gives its whole total so far).')
        print(first_list)
    print(CALLS_SCOPE)
    if args.at is not None and any(r['status'] == 'stopped' for r in rows) and any(
        r['status'] == 'same pace' for r in rows
    ):
        print(
            'Calls marked "same pace" ran at the same rate in both intervals (a busy-wait, the frame loop): they kept '
            'going, so they are not what stopped; the "stopped" calls are.'
        )
    limit = None if args.full else 36
    for r in rows[:limit]:
        if args.at is not None and r['status'] == 'first list':
            text = f"{r['syscall']} {r['so_far']:,} so far"
        elif args.at is not None:
            text = f"{r['syscall']} {per_second(r['rate'])}"
            if r['rate'] is None:
                text += f" ({r['so_far']:,} so far)"
            if r['before'] is not None or r['status']:
                text += f" (before {per_second(r['before'])})"
            text += f" {r['status']}".rstrip()
        elif r['rate'] is None:
            text = f"{r['syscall']} first listed at {clock(r['so_far_at'])} with {r['so_far']:,} so far; no rate in the window"
        else:
            text = (
                f"{r['syscall']} {per_second(r['rate'])} (first interval {per_second(r['first_rate'])}, "
                f"last {per_second(r['last_rate'])}; called in {r['present']} of {r['intervals']}"
            )
            if r.get('so_far') is not None:
                text += f"; {r['so_far']:,} by {clock(r['so_far_at'])}, its first list"
            text += ')'
        print(text)
    print(f'[line {line}]' if args.at is not None else f'Last list in the window: [line {line}]')
    if limit is not None and len(rows) > limit:
        print(f'{len(rows) - limit} more calls with --full')


NO_KERNEL_DUMP = (
    'No Kernel Explorer dump in this log. To get one, while the game is frozen: in RPCS3, Utilities > Kernel '
    'Explorer > Log All, then close RPCS3 so the log is written'
)


def kernel_view(db, args, mask, base):
    """The Kernel Explorer dump: each PPU thread's status, call and wait, who holds which lock, circles of waits."""
    from . import kernel

    dumps = db.execute(
        "SELECT gtime,thread,summary,fields,line FROM events WHERE type='kernel' ORDER BY gtime,line"
    ).fetchall()
    if not dumps:
        raise ValueError(NO_KERNEL_DUMP)
    pick, note = dumps[-1], None
    if args.at is not None:
        before = [d for d in dumps if d[0] <= args.at]
        pick = before[-1] if before else dumps[0]
        if not before:
            note = f'no dump at or before {clock(args.at)}: this is the first one, after it'
    gtime, _, summary, fields, line = pick
    dump = json.loads(fields)
    wall = (base + timedelta(seconds=gtime)).strftime('%H:%M:%S.%f')[:-3] if base else '?'
    names = {t['id']: t['name'] for t in dump['threads']}
    objects = {o['id']: o for o in dump['objects']}

    def waits(t):
        parts = []
        for oid in t.get('waits_on', []):
            o = objects.get(oid)
            if not o:
                continue
            text = 'waits on ' + kernel.describe(o)
            if o.get('mutex'):
                text += f" (its mutex {o['mutex']})"
            if o['owner'] and o['owner'] != t['id']:
                text += f" held by {names.get(o['owner'], o['owner'])} {o['owner']}"
            parts.append(text)
        held = [kernel.describe(objects[h]) for h in t.get('holds', []) if h in objects]
        if held:
            parts.append('holds ' + ', '.join(held))
        return '; '.join(parts)

    blocked = set(dump['blocked'])
    order = sorted(
        dump['threads'],
        key=lambda t: (t['id'] not in blocked, not t.get('holds'), t['place'] != 'In', -(t['waited'] or 0)),
    )
    rows = []
    for t in order:
        call = f"{t['place']} func {t['func'] or '(none)'}" + (
            f" ({t['waited']:g} s)" if t['waited'] is not None else ''
        )
        rows.append(
            dict(
                type='kernel-thread',
                thread=t['name'],
                id=t['id'],
                status=t['status'],
                state=t['state'],
                call=call,
                waits=waits(t),
                prio=t['prio'],
                line=t['line'],
            )
        )
    verdict = kernel.cycle_text(dump) or [
        f"{len(blocked)} threads wait on a lock another thread holds (no circle)"
        if blocked
        else 'No thread waits on a lock another thread holds: no deadlock among kernel locks in this dump'
    ]
    stopped = [s for s in dump['spu'] if s['stopped']]
    if stopped:
        verdict.append(
            'Stopped SPU threads: '
            + ', '.join(f"{kernel.spu_name(s)} {s['state']} [line {s['line']}]" for s in stopped)
            + '. '
            + kernel.SPU_STOPPED
        )
    if not dump['cycles']:
        verdict.append(kernel.HOST_LOCKS)
    held = [o for o in dump['objects'] if o['kind'] in kernel.HELD and o['owner']]
    head = (
        f"Kernel Explorer dump at {clock(gtime)} ({wall}) [lines {line}–{dump['last_line']}]: {dump['title']}"
        + (f'; dump {dumps.index(pick) + 1} of {len(dumps)} in this log (at picks one)' if len(dumps) > 1 else '')
        + (f'; {note}' if note else '')
    )
    if args.json:
        header = dict(
            title=dump['title'],
            gtime=gtime,
            line=line,
            last_line=dump['last_line'],
            verdict=verdict,
            sections=dump['sections'],
            held=held,
            spu=dump['spu'],
            dumps=len(dumps),
            status_note=kernel.STATUS_NOTE,
            note=note,
        )
        print(json.dumps({'header': mask.apply(header), 'results': [mask.apply(r) for r in rows]}))
        return
    out = [head, *verdict]
    for o in held:
        waiting = ', '.join(names.get(w.split()[0], w) + ' ' + w for w in o['waiters'])
        out.append(
            f"Held: {kernel.describe(o)} by {names.get(o['owner'], o['owner'])} {o['owner']}"
            + (f'; waiting: {waiting}' if waiting else '')
        )
    out.append(f"PPU threads ({len(rows)}), the ones waiting on a held lock first, then by time in their call:")
    for r in rows:
        out.append(
            f"  {r['thread']} {r['id']} {r['status']} {r['state']} {r['call']}"
            + (f"; {r['waits']}" if r['waits'] else '')
        )
    if dump['spu']:
        out.append(
            f"SPU threads ({len(dump['spu'])}): "
            + '; '.join(f"{s['name'] or s['id']} {s['type']} {s['state']}" for s in dump['spu'])
        )
    out.append('Kernel objects: ' + ', '.join(f'{k} {v}' for k, v in dump['sections'].items()))
    out.append(kernel.STATUS_NOTE)
    if not args.full and len(out) > 40:
        out = out[:39] + ['More with --full']
    print('\n'.join(mask.text(s) for s in out))


def search_view(db, args, mask, base):
    """Log lines containing a text (case ignored), identical lines from one thread collapsed into one row."""
    conditions = ["instr(lower(channel || ': ' || text), lower(?)) > 0"]
    params = [args.text]
    for clause, value in [('gtime>=?', args.start), ('gtime<=?', args.stop)]:
        if value is not None:
            conditions.append(clause)
            params.append(value)
    clauses, values = thread_sql(args.thread)
    conditions += clauses
    params += values
    sql = f"""SELECT thread, level, channel, text, count(*) AS count, min(gtime) AS first, max(gtime) AS last,
                     min(line) AS line, max(line) AS last_line
              FROM raw WHERE {' AND '.join(conditions)} GROUP BY thread, level, channel, text ORDER BY first, line"""
    rows = []
    for r in db.execute(sql, params):
        row = dict(r)
        row.update(type='search', gtime=row['first'], text=mask.text(row['text'] or ''))
        row['compiler_note'] = row['channel'] == 'SPU' and bool(SPU_COMPILER.match(row['text']))
        rows.append(row)
    total = sum(r['count'] for r in rows)
    if args.json:
        print(json.dumps({'header': {'text': args.text, 'lines': total, 'distinct': len(rows)}, 'results': rows}))
        return
    if not rows:
        print(f'No log line contains "{args.text}" (timestamped lines; the settings dump is in log summary).')
        return
    print(
        f'{total} log lines contain "{args.text}", {len(rows)} distinct (identical lines from one thread are one row), '
        f'from {clock(rows[0]["first"])} to {clock(max(r["last"] for r in rows))}.'
    )
    limit = None if args.full else 38
    for r in rows[:limit]:
        wall = (base + timedelta(seconds=r['first'])).strftime('%H:%M:%S.%f')[:-3] if base else '?'
        level = {'E': 'error ', 'F': 'FATAL ', 'W': 'warn '}.get(r['level'], '')
        repeat = f" ×{r['count']} to {clock(r['last'])}" if r['count'] > 1 else ''
        span = f"lines {r['line']}–{r['last_line']}" if r['last_line'] > r['line'] else f"line {r['line']}"
        thread = r['thread'] or '-'
        note = COMPILER_NOTE if r['compiler_note'] else ''
        text = r['text'] if r['level'] == 'F' else clip(r['text'], 200)  # a fatal error arrives whole, with its place
        print(f"{clock(r['first'])} ({wall}) {level}{thread}  {r['channel']}: {text}{repeat}{note} [{span}]")
    if limit is not None and len(rows) > limit:
        print(f'{len(rows) - limit} more distinct lines with --full, or narrow with --from/--to/--thread')


MISSING_BEFORE = 60  # seconds before a fatal error in which a missing game file is named with it
PLAYER_VIEW = (
    'To a player, RPCS3 stopping on a fatal error looks like the picture freezing or going black and the game no '
    'longer responding: reports describe that, not the log line.'
)


def disc_view(db, facts, args):
    """The game's failed look-ups of disc files against the disc's own file list, and the sizes of the disc files it
    opened against the disc's, from its IRD files (online); with --contents, the dump's files against the disc's MD5s."""
    from . import online
    from .ird import contents_check, disc_check, disc_misses

    serial = facts.get('serial')
    misses = disc_misses(db)
    online.require(
        f'Checking the {len(misses)} disc path(s) the game could not find against the disc\'s own file list (its IRD '
        'file) needs the network.',
        'disc',
    )
    found = disc_check(db, serial)
    contents = None
    if args.contents and found['irds']:
        place = None
        if args.dump:
            place = ('iso' if args.dump.suffix.lower() == '.iso' else 'folder', str(args.dump))
        contents = contents_check(db, found, every=args.contents == 'all', place=place)
        contents['place'] = Mask(cache_dir()).text(contents['place'] or '')
    changed = (contents or {}).get('differs', [])
    # The firmware update on a disc is for the console, not the game: dumps often leave it out and no game reads it.
    lost = [r for r in (contents or {}).get('not_in_dump', []) if r['path'].upper() != UPDATE_FILE]
    short = (contents or {}).get('ends_early', [])
    readable = [i for i in found['irds'] if 'error' not in i]
    count = max((i['files'] for i in readable), default=0)
    if not found['irds']:
        verdict = (
            f'The IRD database has no IRD for {serial}, so which disc files exist is unknown; the failed look-ups '
            'alone do not show a missing file.'
        )
    elif not readable:
        verdict = 'No IRD file for this disc could be read, so which disc files exist is unknown.'
    elif found['missing'] or found['size_differs'] or changed or lost or short:
        verdict = ''
        if found['missing']:
            shown = ', '.join(f"{m['path']} [line {m['line']}]" for m in found['missing'][:10])
            verdict = (
                f"The disc has {len(found['missing'])} file(s) or folder(s) the game could not find in this dump: "
                f'{shown}. '
            )
        if found['size_differs']:
            shown = ', '.join(
                f"{d['path']} is {d['size_in_dump']:,} bytes here, {disc_sizes(d)} bytes on the disc [line {d['line']}]"
                for d in found['size_differs'][:10]
            )
            verdict += (
                f"{len(found['size_differs'])} disc file(s) the game opened differ in size from the disc's: {shown}. "
                'A disc file\'s size is fixed, so that file was cut short, padded or replaced; a file cut short reads '
                'without an error in the log, and the game fails only when it uses the missing data. '
            )
        if changed:
            shown = ', '.join(f"{r['path']}{at_line(r)}" for r in changed[:10])
            verdict += (
                f'{len(changed)} disc file(s) have the right size but not the disc\'s bytes (their MD5 differs from '
                f'the IRD\'s): {shown}. '
            )
            if any(r['path'].upper().endswith('/EBOOT.BIN') for r in changed):
                verdict += (
                    'An EBOOT.BIN patched or decrypted on purpose differs too; if this one was, the rest stands. '
                )
        if lost or short:
            shown = ', '.join(f"{r['path']}{at_line(r)}" for r in (lost + short)[:10])
            verdict += f'{len(lost) + len(short)} disc file(s) are not in the dump or end early: {shown}. '
        verdict += 'The dump is incomplete or damaged: dump the disc again (or restore those files).'
        if found['size_same'] and not found['size_differs']:
            verdict += f" The {found['size_same']} disc file(s) the game opened have the disc's size."
        if contents and contents.get('same'):
            verdict += f" {contents['same']} disc file(s) read match the disc's bytes."
    else:
        verdict = (
            f"All {len(misses)} disc path(s) the game could not find are also absent from the disc (it looks for "
            'optional files), so the log shows no file missing from the dump.'
            if misses
            else 'The game found every disc path it looked for.'
        )
        if found['size_same']:
            verdict += (
                f" All {found['size_same']} disc file(s) the game opened have the disc's size, so none was cut short"
            )
            verdict += (
                f"; all {contents['same']} read match the disc's bytes (MD5)."
                if contents and contents.get('checked') and contents['same'] == contents['checked']
                else ' (a size check cannot see changed bytes in a file of the right size: --contents compares them).'
                if not contents
                else '.'
            )
    header = {
        'serial': serial,
        'irds_read': [
            {k: v for k, v in i.items() if k in ('link', 'game_version', 'files', 'error')} for i in found['irds']
        ],
        'disc_files': count,
        'failed_lookups': len(misses),
        'missing_from_dump': len(found['missing']),
        'not_on_disc': len(found['absent_on_disc']),
        'opened': found['opened'],
        'size_same': found['size_same'],
        'size_differs': len(found['size_differs']),
        'verdict': verdict,
    }
    if contents:
        header['contents'] = {k: v if isinstance(v, (str, int)) or v is None else len(v) for k, v in contents.items()}
        header['contents_note'] = contents_note(contents)
    rows = [dict(m, type='missing-from-dump') for m in found['missing']] + [
        dict(d, type='size-differs') for d in found['size_differs']
    ]
    if found['case_only']:
        shown = ', '.join(
            f"{c['path']} (the disc has {c['disc_name']}) [line {c['line']}]" for c in found['case_only'][:5]
        )
        note = (
            f"{len(found['case_only'])} failed look-up(s) differ from a disc name only in letter case: {shown}. RPCS3 "
            'reads an ISO matching each name by its exact case, so these fail from an ISO whatever the dump; they '
            'are not files missing from it.'
        )
        header['case_only'] = len(found['case_only'])
        header['case_note'] = note
        rows += [dict(c, type='case-only') for c in found['case_only']]
    if contents:
        rows += [dict(r, type='content-differs') for r in changed]
        rows += [dict(r, type='not-in-dump') for r in contents.get('not_in_dump', [])]
        rows += [dict(r, type='ends-early') for r in short]
    if args.json:
        print(json.dumps({'header': header, 'results': rows}))
        return
    case_only = f", {len(found['case_only'])} differing from a disc name only in case" if found['case_only'] else ''
    print(
        f"Disc files of {serial} from {len(readable)} IRD file(s) ({count} files): {len(misses)} failed disc "
        f"look-up(s) in the log, {len(found['missing'])} of them files the disc has, {len(found['absent_on_disc'])} "
        f"not on the disc{case_only}; {found['opened']} disc file(s) opened, {found['size_same']} with the disc's size, "
        f"{len(found['size_differs'])} with another."
    )
    print(verdict)
    if found['case_only']:
        print(header['case_note'])
    if contents:
        print(header['contents_note'])
    for m in found['missing'][: None if args.full else 40]:
        print(f"  {m['path']} ({m['kind']}): {m['call']} {m['error']} [line {m['line']}]")
    for d in found['size_differs'][: None if args.full else 40]:
        print(
            f"  {d['path']}: {d['size_in_dump']:,} bytes in this dump, {disc_sizes(d)} on the disc [line {d['line']}]"
        )
    for r in changed[: None if args.full else 40]:
        print(
            f"  {r['path']}: MD5 {r['md5_in_dump']} in this dump, {' or '.join(r['md5_on_disc'])} on the disc{at_line(r)}"
        )
    for r in ((contents or {}).get('not_in_dump', []) + short)[: None if args.full else 40]:
        print(f"  {r['path']}: {'ends early' if r in short else 'not in the dump'}{at_line(r)}")


UPDATE_FILE = '/DEV_BDVD/PS3_UPDATE/PS3UPDAT.PUP'


def at_line(r):
    return f" [line {r['line']}]" if r.get('line') else ''


def contents_note(c):
    """One line on the MD5 comparison of the dump's files."""
    where = f"{'ISO' if c['kind'] == 'iso' else 'folder'} {c['place']}" if c['kind'] else 'the dump'
    if c.get('error'):
        return f"Contents not compared ({c['scope']}): {c['error']}."
    text = (
        f"Contents of the {where}, {c['scope']}: {c['checked']} file(s) read, {c['same']} with the disc's MD5, "
        f"{len(c['differs'])} with other bytes, {len(c['not_in_dump'])} not in the dump"
    )
    if c['ends_early']:
        text += f", {len(c['ends_early'])} past the image's end"
    if c['skipped_size']:
        text += f" ({c['skipped_size']} with the wrong size left out)"
    text += '.'
    if any(r['path'].upper() == UPDATE_FILE for r in c['not_in_dump']):
        text += (
            ' PS3_UPDATE/PS3UPDAT.PUP is the console firmware update, which dumps often leave out; no game reads it.'
        )
    return text


def disc_sizes(d):
    return ' or '.join(f'{s:,}' for s in d['size_on_disc'])


def issues_view(db, facts, args, mask):
    """The RPCS3 issues that name this log's game, read from GitHub so a diagnosis can match its symptoms."""
    from .issues import fatal_place, known_issues as fetch

    title, serial = facts.get('title'), facts.get('serial')
    if not (title or serial):
        raise ValueError('The log names no game (no title or serial), so there is nothing to search for')
    from . import online

    online.require("Reading RPCS3's issues on GitHub needs the network. Meanwhile: " + known_issues(facts), 'issues')
    issues, queries, fetched = fetch(title, serial)
    from .issues import build_age

    try:
        age = build_age(facts.get('build'))
    except ValueError:
        age = {
            'build_note': "The newest RPCS3 build could not be read from GitHub just now, so how far this log's build "
            'is behind it is unknown.'
        }
    if age and 'builds_behind' in age:
        age['build_note'] = (
            f"This log's RPCS3 build {age['build']} is {age['builds_behind']} build(s) behind the newest, "
            f"{age['newest_build']} (published {age['newest_published']}): a bug may already be fixed there, so "
            'retest on it before reporting.'
            if age['builds_behind']
            else f"This log's RPCS3 build {age['build']} is the newest published one."
        )
    # This log's fatal errors by the function in RPCS3's source that failed: the one fact an attached log can share.
    # A fatal error without a place in RPCS3's source (an access violation) is compared by the guest PC instead.
    mine, mine_pcs = {}, {}
    for text, addr in db.execute(
        "SELECT summary,addr FROM events WHERE type='error' AND json_extract(fields,'$.level')='F' ORDER BY gtime"
    ):
        where, function = fatal_place(text)
        if function:
            mine.setdefault(function, where)
        elif addr is not None:
            mine_pcs.setdefault(hex(addr), text.split(' (the error=', 1)[0])
    matched, read = [], 0
    for issue in issues:
        issue['type'] = 'issue'
        issue['title'] = mask.text(issue['title'])
        issue['body'] = mask.text(issue['body'])
        for comment in issue.get('newest_comments', ()):
            comment['body'] = mask.text(comment['body'])
        same = 0
        for log in issue.get('attached_logs', ()):
            if 'error' in log:
                continue
            read += 1
            log['fatals'] = [mask.text(f) for f in log['fatals']]
            functions = [fatal_place(f)[1] for f in log['fatals']]
            pcs = [p for p in log.get('pcs', ()) if p]
            log['same_fatal'] = any(f in mine for f in functions) if mine else None
            if mine_pcs:
                log['same_pc'] = any(p in mine_pcs for p in pcs)
            same += bool(log['same_fatal'] or log.get('same_pc'))
        if same:
            matched.append(f"#{issue['number']} ({same} of {len(issue['attached_logs'])} attached logs)")
    name = ' '.join(f'{title or ""} ({serial})'.split()) if serial else title
    opened = sum(1 for i in issues if i['state'] == 'open')
    if mine:
        places = ', '.join(f'{f} ({w})' for f, w in mine.items())
        evidence = (
            f'This log ends in a fatal error in {places}. {PLAYER_VIEW} A match rests on evidence, such as the same '
            "fatal error in an issue's attached logs, not on the description alone. "
            + (
                f'Attached logs that end in the same fatal error: {"; ".join(matched)}.'
                if matched
                else f'None of the {read} attached logs read ends in this fatal error.'
            )
        )
    elif mine_pcs:
        faults = ', '.join(f'{text} at PC {pc}' for pc, text in mine_pcs.items())
        evidence = (
            f'This log ends in a fatal error with no place in RPCS3\'s source: {faults}. {PLAYER_VIEW} It can be '
            "compared by the guest PC: the same game failing at the same PC is evidence; a different PC, or a different "
            'address read or written, is a different fault. '
            + (
                f'Attached logs with a fatal error at the same PC: {"; ".join(matched)}.'
                if matched
                else f'None of the {read} attached logs read has a fatal error at this PC.'
            )
        )
    else:
        evidence = None
    if args.json:
        header = {'game': name, 'queries': queries, 'fetched': fetched, 'open': opened, 'closed': len(issues) - opened}
        if age:
            header.update(age)
        if mine:
            header.update(fatal_functions=list(mine), same_fatal_in=matched, attached_logs_read=read, evidence=evidence)
        if mine_pcs and not mine:
            header.update(fatal_pcs=list(mine_pcs), same_pc_in=matched, attached_logs_read=read, evidence=evidence)
        print(json.dumps({'header': header, 'results': issues}))
        return
    print(
        f"RPCS3 issues for {name} from GitHub's issue search ({' and '.join(queries)}; read {fetched}): "
        f'{opened} open, {len(issues) - opened} closed. {MATCH_RULE}'
    )
    if age:
        print(age['build_note'])
    if evidence:
        print(evidence)
    limit = None if args.full else 15
    for issue in issues[:limit]:
        labels = f" [{', '.join(issue['labels'])}]" if issue['labels'] else ''
        serial_note = f', names {serial}' if serial and issue.get('names_serial') else ''
        print(
            f"#{issue['number']} {issue['state']}{serial_note}, opened {issue['created']}, updated {issue['updated']}, "
            f"{issue['comments']} comments{labels}: {issue['title']}"
        )
        if issue['body']:
            print(f"    {issue['body']}")
        newest = issue.get('newest_comments', [])
        if newest:
            print(f'    newest {len(newest)} of {issue["comments"]} comments:')
        for comment in newest:
            print(f"      {comment['created']}: {comment['body']}")
        logs = issue.get('attached_logs', [])
        if logs:
            print(f'    {len(logs)} attached logs read (their build and fatal errors only):')
        for log in logs:
            if 'error' in log:
                print(f"      {log['name']}: {log['error']}")
                continue
            if not log['fatals']:
                print(f"      {log['name']}, {log['build']}: no fatal error")
                continue
            verdict = {True: ' (the same function as this log)', False: ' (not this log)'}.get(log['same_fatal'], '')
            if 'same_pc' in log and not verdict:
                verdict = ' (the same PC as this log)' if log['same_pc'] else ' (not this log\'s PC)'
            shown = []
            for text, pc in zip(log['fatals'], log.get('pcs') or [None] * len(log['fatals'])):
                where, function = fatal_place(text)
                message = text.split(' (in file ', 1)[0]
                at = f' at PC {pc}' if pc else ''
                shown.append(f'{message} in {function} ({where})' if function else f'{message}{at}')
            print(f"      {log['name']}, {log['build']}: {'; '.join(shown)}{verdict}")
        print(f"    {issue['url']}")
    if limit is not None and len(issues) > limit:
        print(f'{len(issues) - limit} more with --full')


# What RPCS3's own counters cover: the sensor's RAM is the whole PC's (GlobalMemoryStatusEx, /proc/meminfo), and
# the PPU usage lists add up every thread.
RAM_SCOPE = (
    "RPCS3's Performance Sensor gives the whole PC's memory in use (all programs, as the OS counts it), not RPCS3's own"
)
CALLS_SCOPE = (
    "RPCS3 counts each call over all the game's PPU threads together: a rate does not say which thread made the calls."
)
# Where a label's explanation came from: notes of the project that found it, not files a case or ps3ctx has.
SOURCE_NOTE = "the Blitz revival project's own notes; not shipped with ps3ctx or in this case"


def disc_size_state():
    from . import online

    if online.enabled('disc'):
        return 'that check is on here'
    return 'it needs network use for the disc check (PS3CTX_ONLINE=disc), which is off here'


def disc_check_note():
    """For a game file the dump lacks: the check that tells a bad dump from a file the disc never had, and whether it
    can run here (it reads the disc's IRD file online)."""
    from . import online

    check = (
        "to tell a file this dump lost from one the disc never had, disc_files (CLI `disc`) checks it against the "
        "disc's own file list"
    )
    if online.enabled('disc'):
        return check + '; that check is on here'
    return check + '; it needs network use for the disc check (PS3CTX_ONLINE=disc), which is off here'


def fatal_errors(db, facts=None):
    """The log's fatal errors, RPCS3 stopping emulation, and the thread states it wrote: the summary leads with them,
    whatever the event list's budget reaches. With facts, also whether the game was presenting frames up to it."""
    parts = [
        f"{clock(t)} {thread or 'an RPCS3 thread (no game thread named)'}: {text} [line {line}]"
        for t, thread, text, line in db.execute(
            "SELECT gtime,thread,summary,line FROM events WHERE type='error' AND json_extract(fields,'$.level')='F' "
            'ORDER BY gtime LIMIT 3'
        )
    ]
    for t, line in db.execute("SELECT gtime,line FROM events WHERE type='frozen' ORDER BY gtime LIMIT 1"):
        parts.append(f'RPCS3 stopped emulation itself at {clock(t)} [line {line}]')
    if facts and facts.get('open_at_fatal'):
        parts.append(
            'the last game files the game opened before the first fatal error, the latest first (what it was loading when '
            'it failed; the log does not say which one, if any, the failing code read): ' + facts['open_at_fatal']
        )
    states = [
        r[0]
        for r in db.execute(
            "SELECT DISTINCT thread FROM events WHERE type='context' AND json_extract(fields,'$.fatal_line') IS NOT NULL "
            'ORDER BY gtime'
        )
    ]
    if states:
        parts.append(
            'RPCS3 wrote the state of ' + ', '.join(states) + ' at the fatal error (timeline types ["context"])'
        )
    first = db.execute(
        "SELECT gtime FROM events WHERE type='error' AND json_extract(fields,'$.level')='F' ORDER BY gtime LIMIT 1"
    ).fetchone()
    if first:
        sql = "SELECT gtime,summary,line FROM events WHERE type='missing' AND gtime BETWEEN ? AND ? ORDER BY gtime"
        missing = db.execute(sql, (first[0] - MISSING_BEFORE, first[0])).fetchall()
        for t, text, line in missing:
            parts.append(f'{first[0] - t:.1f} s before the first fatal error, {text} [line {line}]')
        if missing:
            parts.append(disc_check_note())
        # Whether the picture was still moving: the frame counts of the intervals up to the one holding the fatal
        # error (only when the counter counts frames for this game).
        trusted = facts is not None and not str(facts.get('frames') or '').startswith('unknown')
        rows = db.execute(
            "SELECT gtime, json_extract(fields,'$.frames') FROM events WHERE type='rate' AND "
            "json_extract(fields,'$.frames') IS NOT NULL AND gtime <= ? ORDER BY gtime DESC LIMIT 4",
            (first[0],),
        ).fetchall()[::-1]
        after = db.execute(
            "SELECT gtime, json_extract(fields,'$.frames') FROM events WHERE type='rate' AND "
            "json_extract(fields,'$.frames') IS NOT NULL AND gtime > ? ORDER BY gtime LIMIT 1",
            (first[0],),
        ).fetchone()
        counts = [r[1] for r in rows] + ([after[1]] if after else [])
        if trusted and counts:
            if all(counts):
                parts.append(
                    'frames presented per interval up to and through the first fatal error: '
                    + ', '.join(str(c) for c in counts)
                    + ', so the game was rendering until it failed, not stalled before it (RSX logs only shader '
                    'compiles and warnings, so its own silence before it is not a stall)'
                )
            elif not counts[-1] or (len(counts) > 1 and not counts[-2]):
                parts.append(
                    'frames presented per interval up to the first fatal error: '
                    + ', '.join(str(c) for c in counts)
                    + ', so the picture had stopped before it'
                )
    return '; '.join(parts) + (f'. {PLAYER_VIEW}' if parts else '')


MATCH_RULE = (
    'An issue is this run\'s bug only when the log shares its evidence (the same fatal error and place or address, the '
    'same error lines); a similar description or the same game is not enough. Many reports for one game look alike '
    '(a freeze at a mission start), and a run can fail for its own reasons, such as missing game files. When no issue '
    'shares the evidence, say that none matches.'
)


def known_issues(facts):
    """Where to check whether a freeze is a known RPCS3 bug for this game."""
    title, serial = facts.get('title'), facts.get('serial')
    if not (title or serial):
        return None
    from .issues import title_words

    words = title_words(title) if title else ''
    links = []
    if words:
        links.append(
            f'issues https://github.com/RPCS3/rpcs3/issues?q={quote_plus(f"is:issue {chr(34)}{words}{chr(34)}")}'
        )
    if serial:
        links.append(
            f'issues naming the serial https://github.com/RPCS3/rpcs3/issues?q={quote_plus(f"is:issue {serial}")}'
        )
        links.append(f'compatibility https://rpcs3.net/compatibility?g={quote_plus(serial)}')
    if words:
        links.append(f'wiki https://wiki.rpcs3.net/index.php?search={quote_plus(words)}')
    name = ' '.join(f'{title or ""} ({serial})'.split()) if serial else title
    return (
        f'Whether this is a known RPCS3 bug for {name}: '
        + ', '.join(links)
        + f'. {MATCH_RULE} If one does, say so, add this log there and retest on the newest RPCS3 build. '
        + 'Find the cause in this log first (fatal=, missing files, checks=, the threads that stopped); known issues '
        + 'confirm it, or help when the log shows none. `issues` (MCP known_issues, online only) reads the issues '
        + 'that name the game.'
    )


def select(db, args, summary):
    conditions, params = [], []
    start, stop = args.start, args.stop
    if args.around:
        center, width = args.around
        try:
            center = seconds(center)
        except ValueError:
            event_source = 'events'
            if args.command == 'timeline':
                event_source = '(SELECT type,gtime,summary FROM events UNION ALL SELECT type,gtime,summary FROM snapshot_events UNION ALL SELECT type,gtime,summary FROM capture_events)'
            found = db.execute(
                f"SELECT gtime FROM {event_source} WHERE type=? OR instr(lower(summary),lower(?)) ORDER BY gtime LIMIT 1",
                (center, center),
            ).fetchone()
            if not found:
                raise ValueError('No matching event for --around')
            center = found[0]
        width = seconds(width.lstrip('±+').removesuffix('s'))
        start, stop = center - width, center + width
    for clause, value in [('gtime>=?', start), ('gtime<=?', stop)]:
        if value is not None:
            conditions.append(clause)
            params.append(value)
    clauses, values = thread_sql(args.thread)
    conditions += clauses
    params += values
    where_params = list(params)  # the window's values, repeated for each table joined below
    where = ' AND '.join(conditions) or '1'
    types = tuple(args.type or TYPES.get(args.command, ()))
    derived = 'SELECT type,gtime,thread,lr,addr,summary,fields,line FROM events WHERE ' + where
    if args.command == 'mem' and getattr(args, 'addr', None) is not None:
        # Every logged mapping that covered the address: one row when it was made, one when it was removed.
        what = """CASE kind WHEN 'shared' THEN printf('shared memory 0x%x-0x%x (%d KB, mem_id %s)', base, base+size-1, size/1024, mem_id)
          ELSE printf('RSX I/O mapping of 0x%x-0x%x (io 0x%x)', base, base+size-1, io) END"""
        cover = 'FROM maps WHERE size IS NOT NULL AND base<=? AND ?<base+size'
        derived = (
            f"""SELECT * FROM (
          SELECT 'map' AS type,start AS gtime,thread,NULL AS lr,base AS addr,{what} || ' mapped' AS summary,
                 json_object('kind',kind,'base',printf('0x%x',base),'size',size,'end',end) AS fields,start_line AS line {cover}
          UNION ALL
          SELECT 'unmap',end,end_thread,NULL,base,{what} || ' removed',
                 json_object('kind',kind,'base',printf('0x%x',base),'size',size,'start',start),end_line {cover} AND end IS NOT NULL
          UNION ALL
          SELECT type,gtime,thread,lr,addr,summary,fields,line FROM events WHERE type IN ('mem','frozen','context')
        ) WHERE """
            + where
        )
        params[:0] = [args.addr] * 4
        types = ()
    if types:
        derived += ' AND type IN (' + ','.join('?' for _ in types) + ')'
        params.extend(types)
    if args.command == 'timeline' and (not types or 'raw' in types):
        # Include diagnostic source lines in context. Explicit raw selection exposes
        # other parsed lines while keeping the normal timeline compact.
        raw = (
            """SELECT 'raw',gtime,thread,lr,addr,text,json_object('channel',channel,'level',level,
                 'tid',tid,'kind',kind,'library',library,'hle',hle),line FROM raw WHERE """
            + where
        )
        if 'raw' not in types:
            raw += " AND level='F'"
        derived += ' UNION ALL ' + raw
        params.extend(where_params)
    if args.command == 'timeline' and (not types or 'snapshot' in types):
        derived += ' UNION ALL SELECT * FROM snapshot_events WHERE ' + where
        params.extend(where_params)
    if args.command == 'timeline' and (not types or any(t.startswith('net-') for t in types)):
        derived += ' UNION ALL SELECT * FROM capture_events WHERE ' + where
        params.extend(where_params)
        if types:
            derived += ' AND type IN (' + ','.join('?' for _ in types) + ')'
            params.extend(types)
    if summary and not args.full and not types:
        # Reserve space for uncommon diagnoses even when one thread has many loops.
        derived = (
            """SELECT type,gtime,thread,lr,addr,summary,fields,line FROM
          (SELECT *, row_number() OVER (PARTITION BY type ORDER BY
          CASE WHEN type='error' AND (summary LIKE '%ECONNRESET%' OR summary LIKE '%EDEADLK%') THEN 0 ELSE 1 END,
          CASE WHEN type='loop' OR type='tty' THEN -json_extract(fields,'$.count') END,gtime) AS rank
          FROM ("""
            + derived
            + """)) WHERE rank<=CASE type WHEN 'rate' THEN 0 WHEN 'perf' THEN 0 WHEN 'file' THEN 0 WHEN 'reads' THEN 0 WHEN 'loop' THEN 5
          WHEN 'error' THEN 8 WHEN 'patch' THEN 6 WHEN 'warn' THEN 6 WHEN 'tty' THEN 6 WHEN 'dns' THEN 2 WHEN 'connect' THEN 2 ELSE 3 END"""
        )
    if args.command == 'perf' and not args.full:
        # Fit a long session in one answer: about 30 evenly spaced samples, every ram-high and the peak.
        sql = "SELECT count(*) FROM events WHERE type='perf' AND " + where
        (count,) = db.execute(sql, where_params).fetchone()
        stride = max(1, -(-count // 30))
        derived = f"""SELECT type,gtime,thread,lr,addr,summary,fields,line FROM
          (SELECT *, row_number() OVER (PARTITION BY type ORDER BY gtime) - 1 AS n,
                  max(json_extract(fields,'$.ram_mb')) OVER (PARTITION BY type) AS peak FROM ({derived}))
          WHERE type!='perf' OR n % {stride} = 0 OR json_extract(fields,'$.ram_mb') = peak"""
    sql = 'SELECT * FROM (' + derived + ') ORDER BY gtime,line'
    if not args.full:
        sql += ' LIMIT 41'
    return db.execute(sql, params)


def run(args):
    with ExitStack() as stack:
        key = log_index(args.file) if getattr(args, 'file', None) else args.log_sha1
        db = stack.enter_context(closing(open_log(key)))
        facts = {k: json.loads(v) for k, v in db.execute('SELECT * FROM meta')}
        base, method = origin(facts, args.anchor)
        capture_joined = False
        if args.command == 'timeline':
            from .snap import stage_timeline
            from .net_cli import stage_timeline as stage_capture

            stage_timeline(db, facts['sha1'], base)
            capture_joined = stage_capture(db, base, facts.get('last'), args.net)
        header = dict(anchor=method, start=base.isoformat() if base else None)
        if capture_joined and args.anchor is None:
            header['clock_precision'] = 'log clock ±1 s (header)'
        if args.command == 'log':
            header.update(facts)
            header.pop('open_at_fatal', None)  # given inside fatal=
        if args.command == 'perf':
            header.update(ram_total_mb=facts.get('ram_total_mb'), ram_peak_mb=facts.get('ram_peak_mb'), ram=RAM_SCOPE)
            if facts.get('compiles'):
                header['compiles'] = facts['compiles']
        header['anchor_origin'] = base.isoformat() if base else None
        if getattr(args, 'action', None) == 'summary' and (hint := known_issues(facts)):
            from .issues import fatal_place

            ending = fatal_errors(db, facts)
            where, function = fatal_place(ending or '')
            if function and not (facts.get('missing_game_files') or facts.get('checks')):
                hint += (
                    f" The fatal error is in RPCS3's own code ({where}, {function}) and the log shows no other cause "
                    '(no missing game files, none of the checks): that is an RPCS3 bug, not the game or the PC, and '
                    'known issues tell whether it is already reported and from which build it broke.'
                )
            if ending and not function and not (facts.get('missing_game_files') or facts.get('checks')):
                hint += (
                    ' The fatal error has no place in RPCS3\'s own code and the log shows no other cause. A damaged '
                    'dump can end this way with no error before it: a disc file cut short or with damaged bytes reads '
                    'normally, and the game fails only when it uses that data. disc_files (CLI `disc`) compares the '
                    'size of every disc file the game opened with the disc\'s, and with contents (`--contents`) their '
                    f'bytes; {disc_size_state()}. If the dump checks out, the game\'s own code failed under RPCS3\'s '
                    'emulation: an RPCS3 bug for this game. The log names no setting tied to it, so changing a setting '
                    'is an experiment, not a fix the log supports; a newer RPCS3 build and the issue tracker come first.'
                )
            quit_itself = 'and the game took the exit request and quit by itself' in str(facts.get('ended') or '')
            if facts.get('gpu_lost') and not ending:
                hint += (
                    ' The graphics driver lost the GPU in this run (gpu_lost=): that is the fault the log shows, '
                    'even though RPCS3 went on. An issue for this game that reports a device loss at the same point '
                    'confirms a known RPCS3 bug.'
                )
            elif not (ending or facts.get('missing_game_files') or facts.get('checks')) and quit_itself:
                hint += (
                    ' This log shows no fault: no fatal error, no missing game files, none of the checks (damaged '
                    'dump, license, firmware, caches, saves, hooked tools, network), and the game quit by itself when the '
                    'player stopped it (ended=), so it was still running then. Known issues help here only with a '
                    'problem the player saw while it ran.'
                )
            elif not (ending or facts.get('missing_game_files') or facts.get('checks')):
                hint += (
                    ' This log shows no cause of its own: no fatal error, no missing game files and none of the '
                    'checks (damaged dump, license, firmware, caches, saves, hooked tools). If the game froze, an '
                    'RPCS3 emulation bug in this game is the likely cause, and this is when known issues help: '
                    'name what stopped, then check them.'
                )
                if 'RSX, the graphics thread, had logged steadily' in facts.get('boots', '') + facts.get('ended', ''):
                    hint += (
                        ' RSX, the graphics thread, went silent at a freeze (boots=/ended=): an issue for this game '
                        'about an RSX or graphics hang is the first to compare.'
                    )
            header['known_issues'] = hint
        image = image_for(stack, facts, args.eboot)
        mask = Mask(cache_dir(), args.show_ips)
        header = mask.apply(header)
        if 'gpu_driver' in facts:  # a version number, not private, though one like 23.10.1.0 reads as an IP
            header['gpu_driver'] = facts['gpu_driver']
        if args.command == 'threads':
            threads_view(db, args, mask, base)
            return
        if args.command == 'calls':
            calls_view(db, args, mask, base)
            return
        if args.command == 'search':
            search_view(db, args, mask, base)
            return
        if args.command == 'kernel':
            kernel_view(db, args, mask, base)
            return
        if args.command == 'issues':
            issues_view(db, facts, args, mask)
            return
        if args.command == 'disc':
            disc_view(db, facts, args)
            return
        is_summary = getattr(args, 'action', None) == 'summary'
        if is_summary:
            frames = [
                str(r[0])
                for r in db.execute(
                    "SELECT json_extract(fields,'$.frames') FROM events WHERE type='rate' AND json_extract(fields,'$.frames') IS NOT NULL ORDER BY gtime"
                )
            ]
            header['frames_per_interval'] = facts.get('frames') or ','.join(
                frames if args.full or len(frames) <= 16 else frames[:8] + ['…'] + frames[-7:]
            )
            if not header['frames_per_interval']:
                blocks = db.execute('SELECT count(DISTINCT gtime) FROM counts').fetchone()[0]
                header['frames_per_interval'] = (
                    'none counted: frames are counted from the "PPU Syscall Usage" lines RPCS3 writes about every '
                    f'10 s while the game runs, two at least for one interval, and this log has {blocks}'
                    + (' (older RPCS3 builds do not write them)' if not blocks else '')
                    + ', so it cannot show whether the picture moved'
                )
            if ending := fatal_errors(db, facts):
                header['fatal'] = mask.text(ending)
            dumps = db.execute("SELECT gtime,line,summary FROM events WHERE type='kernel' ORDER BY gtime").fetchall()
            if dumps:
                header['kernel'] = (
                    ', '.join(f'{clock(g)} [line {n}]' for g, n, _ in dumps)
                    + f': Kernel Explorer dump; kernel (MCP kernel) reads it. Last: {dumps[-1][2]}'
                )
        if args.json:
            print('{"header":' + json.dumps(header) + ',"results":[', end='')
        else:
            print('  '.join(f'{k}={v}' for k, v in header.items() if k not in ('first', 'last', 'anchor_origin')))
            if header.get('first') is not None:

                def stamp(t):
                    wall = (base + timedelta(seconds=t)).strftime('%H:%M:%S.%f')[:-3] if base else '?'
                    return f'{clock(t)} ({wall})'

                print(f"{stamp(header['first'])} .. {stamp(header['last'])}")
        truncated = False
        limit = 37 if is_summary else 38
        if getattr(args, 'action', None) != 'index':
            for i, r in enumerate(select(db, args, is_summary)):
                if not args.full and i >= limit:
                    truncated = True
                    break
                row = dict(r)
                row['fields'] = json.loads(row['fields'])
                annotate(image, row)
                for k in ('lr', 'addr'):
                    if row[k] is not None:
                        row[k] = hex(row[k])
                row['wall'] = (
                    (base + timedelta(seconds=row['gtime'])).isoformat(timespec='milliseconds') if base else None
                )
                row = mask.apply(row)
                full_text = row['fields'].pop('full_text', None)
                if full_text and not is_summary:
                    row['summary'] = full_text  # every call outside the summary
                if (
                    row['type']
                    not in (
                        'match',
                        'patch',
                        'mem',
                        'frozen',
                        'context',
                        'usage',
                        'missing',
                        'note',
                        'kernel',
                        'gpu',
                    )
                    and row['fields'].get('level') != 'F'
                ):  # written by ps3ctx, or a fatal error: must arrive whole
                    row['summary'] = clip(row['summary'], 180)
                if row['type'] == 'missing':
                    check = disc_check_note()
                    row['summary'] += '. ' + check[0].upper() + check[1:]
                if (
                    row['type'] == 'raw'
                    and row['fields'].get('channel') == 'SPU'
                    and SPU_COMPILER.match(row['summary'])
                ):
                    row['summary'] += COMPILER_NOTE
                if 'last_message' in row['fields']:
                    row['fields']['last_message'] = clip(row['fields']['last_message'], 160)
                if args.json:
                    print((',' if i else '') + json.dumps(row), end='')
                else:
                    wall = row['wall'].split('T')[1] if row['wall'] else '?'
                    fields = row['fields']
                    detail = ' '.join(f'{k}={fields[k]}' for k in ('sockets', 'reset', 'flag') if fields.get(k))
                    if row['type'] == 'connect' and fields.get('evidence'):
                        detail += ' ' + fields['evidence'] + ' at ' + clock(fields['end'])
                    if row['type'] in ('error', 'warn') and fields.get('count', 1) > 1:
                        detail += ' ×' + str(fields['count'])
                    if row['type'] == 'tty' and fields.get('count', 1) > 1:
                        detail += ' ×' + str(fields['count']) + ' to ' + clock(fields['end'])
                    if row['type'] == 'loop':
                        detail += ' to ' + clock(fields['end'])
                    if row['type'] == 'spu-stop' and fields.get('count', 1) > 1:
                        detail += ' \u00d7' + str(fields['count']) + ' to ' + clock(fields['end'])
                    if row['type'] == 'match':
                        detail += ''.join(f' | {k} {fields[k]}' for k in ('workaround', 'fix') if fields.get(k))
                        if fields.get('see'):
                            detail += f" | source {fields['see']} ({SOURCE_NOTE})"
                    if row.get('lr'):
                        detail += ' LR ' + row['lr']
                    if row.get('function'):
                        detail += ' fn ' + row['function']
                    if row.get('after'):
                        detail += ', after ' + row['after']
                    if row.get('line'):
                        # The source log line (as grep -n counts it), so a report can cite it.
                        last = fields.get('last_line')
                        span = f"lines {row['line']}–{last}" if last and last > row['line'] else f"line {row['line']}"
                        detail += f' [{span}]'
                    print(
                        f"{clock(row['gtime'])} ({wall}) {row['type']} {row['thread']}  {row['summary']} {detail}".rstrip()
                    )
        if args.json:
            print('],"truncated":' + json.dumps(truncated) + '}')
        elif truncated:
            print('More events available with --full')


def main(argv):
    parser = argparse.ArgumentParser(prog='ps3ctx ' + argv[0])
    if argv[0] == 'log':
        parser.add_argument('action', choices=('index', 'summary'))
        parser.add_argument('file', type=Path, nargs='?')
    if argv[0] == 'search':
        parser.add_argument('text', help='text to find in log lines (case ignored)')
    parser.add_argument('--from', dest='start', type=seconds)
    parser.add_argument('--to', dest='stop', type=seconds)
    parser.add_argument('--thread')
    parser.add_argument('--type', action='append')
    parser.add_argument('--around', nargs=2, metavar=('EVENT_OR_TIME', 'SECONDS'))
    parser.add_argument('--log-sha1')
    parser.add_argument('--anchor')
    if argv[0] == 'timeline':
        parser.add_argument('--net', type=Path, metavar='CAPTURE')
    if argv[0] == 'calls':
        parser.add_argument('--at', type=seconds, help='the usage interval that ends at or after this game time')
    if argv[0] == 'kernel':
        parser.add_argument('--at', type=seconds, help='the Kernel Explorer dump at or before this game time')
    if argv[0] == 'disc':
        parser.add_argument(
            '--contents',
            nargs='?',
            const='opened',
            choices=('opened', 'all'),
            help="compare the dump's files with the disc's MD5s: the files the game opened, or all",
        )
        parser.add_argument('--dump', type=Path, help='the dump (folder or ISO) if not where the log says it ran from')
    if argv[0] == 'mem':
        parser.add_argument(
            '--addr', type=lambda v: int(v, 16), help='guest address (hex) to trace through map and unmap calls'
        )
    parser.add_argument('--eboot')
    parser.add_argument('--json', action='store_true')
    parser.add_argument('--full', action='store_true')
    parser.add_argument('--show-ips', action='store_true', help=argparse.SUPPRESS)
    parser.add_argument('--online', action='store_true', help='allow network calls for this run (issues)')
    args = parser.parse_args(argv[1:])
    args.command = argv[0]
    if args.online:
        from . import online

        online.forced = True
    if getattr(args, 'action', None) == 'index' and not args.file:
        parser.error('index requires a log file')
    try:
        run(args)
    except (ValueError, OSError, sqlite3.Error) as exc:
        parser.exit(1, 'error: ' + Mask(cache_dir()).text(str(exc)) + '\n')
