"""Timeline selection, image annotations, and privacy-aware rendering."""

import argparse
from contextlib import ExitStack, closing
from datetime import datetime, time, timedelta
import ipaddress
import json
from pathlib import Path
import re
import sqlite3
import sys

from .index import cache_dir, connect
from .logs import log_index, open_log, seconds

COMMANDS = ('log', 'timeline', 'quiet', 'loops', 'net', 'rate', 'perf', 'files', 'mem')
TYPES = {
    'quiet': ('quiet', 'usage'),
    'loops': ('loop',),
    'net': ('dns', 'connect', 'teardown'),
    'rate': ('rate', 'usage'),
    'perf': ('perf', 'ram-high'),
    'files': ('file', 'movie', 'save', 'reads'),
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
    for clause, value in [('gtime>=?', start), ('gtime<=?', stop), ('thread=?', args.thread)]:
        if value is not None:
            conditions.append(clause)
            params.append(value)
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
        params.extend(params[: len(conditions)])
    if args.command == 'timeline' and (not types or 'snapshot' in types):
        derived += ' UNION ALL SELECT * FROM snapshot_events WHERE ' + where
        params.extend(params[: len(conditions)])
    if args.command == 'timeline' and (not types or any(t.startswith('net-') for t in types)):
        derived += ' UNION ALL SELECT * FROM capture_events WHERE ' + where
        params.extend(params[: len(conditions)])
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
        (count,) = db.execute(sql, params[: len(conditions)]).fetchone()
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
        header['anchor_origin'] = base.isoformat() if base else None
        image = image_for(stack, facts, args.eboot)
        mask = Mask(cache_dir(), args.show_ips)
        header = mask.apply(header)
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
                if row['type'] not in (
                    'match',
                    'patch',
                    'mem',
                    'frozen',
                    'context',
                    'usage',
                ):  # written by ps3ctx and must arrive whole
                    row['summary'] = row['summary'][:180]
                if 'last_message' in row['fields']:
                    row['fields']['last_message'] = row['fields']['last_message'][:160]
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
                        detail += ''.join(f' | {k} {fields[k]}' for k in ('workaround', 'fix', 'see') if fields.get(k))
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
    parser.add_argument('--from', dest='start', type=seconds)
    parser.add_argument('--to', dest='stop', type=seconds)
    parser.add_argument('--thread')
    parser.add_argument('--type', action='append')
    parser.add_argument('--around', nargs=2, metavar=('EVENT_OR_TIME', 'SECONDS'))
    parser.add_argument('--log-sha1')
    parser.add_argument('--anchor')
    if argv[0] == 'timeline':
        parser.add_argument('--net', type=Path, metavar='CAPTURE')
    if argv[0] == 'mem':
        parser.add_argument(
            '--addr', type=lambda v: int(v, 16), help='guest address (hex) to trace through map and unmap calls'
        )
    parser.add_argument('--eboot')
    parser.add_argument('--json', action='store_true')
    parser.add_argument('--full', action='store_true')
    parser.add_argument('--show-ips', action='store_true', help=argparse.SUPPRESS)
    args = parser.parse_args(argv[1:])
    args.command = argv[0]
    if getattr(args, 'action', None) == 'index' and not args.file:
        parser.error('index requires a log file')
    try:
        run(args)
    except (ValueError, OSError, sqlite3.Error) as exc:
        parser.exit(1, 'error: ' + Mask(cache_dir()).text(str(exc)) + '\n')
