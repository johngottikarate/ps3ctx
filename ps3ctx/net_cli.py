# SPDX-License-Identifier: GPL-2.0-only
"""Packet-capture CLI and capture-to-log timeline integration."""

import argparse
from contextlib import closing
from datetime import datetime, time
import json
import re
import sqlite3
import struct

from . import net_events as net, pcap
from .index import cache_dir
from .log_cli import Mask, clock
from .logs import seconds

COMMANDS = ('index', 'summary', 'gaps', 'seq', 'changes')
TYPES = {
    'summary': ('net-gap', 'net-pause', 'net-seq', 'net-last-steady', 'net-new-kind', 'net-stop'),
    'gaps': ('net-gap', 'net-pause'),
    'seq': ('net-seq',),
    'changes': ('net-new-kind', 'net-last-steady', 'net-stop'),
}


def bound(value, facts, fallback):
    if value is None:
        return fallback
    if facts['first'] is None:
        raise ValueError('The capture has no transport packet times')
    if re.match(r'^\d{1,2}:\d{2}:\d{2}', value):
        date = net.central(facts['first']).date()
        return net.local_tick(datetime.combine(date, time.fromisoformat(value)))
    if 'T' in value:
        return net.local_tick(datetime.fromisoformat(value))
    return facts['first'] + round(seconds(value) * net.NANO)


def flow_rows(db, start, stop, series):
    sql = """SELECT f.*,MIN(p.tick) first,MAX(p.tick) last,COUNT(*) n
             FROM flows f JOIN packets p ON p.flow=f.id
             WHERE p.tick BETWEEN ? AND ? GROUP BY f.id ORDER BY f.id"""
    for r in db.execute(sql, (start, stop)):
        id = r['id']
        sizes = dict(
            db.execute(
                'SELECT size,COUNT(*) FROM packets WHERE flow=? AND tick BETWEEN ? AND ? GROUP BY size',
                (id, start, stop),
            )
        )
        elapsed = (r['last'] - r['first']) / net.NANO
        value = dict(
            type='net-flow',
            tick=r['first'],
            last=net.wall(r['last']),
            direction=net.direction(r),
            protocol=r['protocol'],
            count=r['n'],
            per_second=round(r['n'] / elapsed, 2) if elapsed else None,
            sizes=sizes,
        )
        if series:
            buckets = dict(
                db.execute(
                    """SELECT (tick-?)/?,COUNT(*) FROM packets
                                        WHERE flow=? AND tick BETWEEN ? AND ? GROUP BY 1 ORDER BY 1""",
                    (r['first'], net.NANO, id, start, stop),
                )
            )
            value['per_second_series'] = (
                [buckets.get(i, 0) for i in range(max(buckets) + 1)]
                if max(buckets) <= 86400
                else [{'second': i, 'count': n} for i, n in buckets.items()]
            )
        yield value


def event_rows(db, types, start, stop, minimum=None, largest=False):
    where = 'e.tick BETWEEN ? AND ? AND type IN (' + ','.join('?' for _ in types) + ')'
    query = (
        "SELECT e.*,f.source,f.sport,f.destination,f.dport,f.protocol FROM events e JOIN flows f ON f.id=e.flow WHERE "
        + where
    )
    rows = []
    gap_count = {}
    for r in db.execute(query + ' ORDER BY tick,flow,type', (start, stop, *types)):
        fields = json.loads(r['fields'])
        if minimum is not None and fields.get('seconds', 0) < minimum:
            continue
        row = dict(
            type=r['type'],
            tick=r['tick'],
            direction=net.direction(r),
            protocol=r['protocol'],
            summary=r['summary'],
            **fields,
        )
        rows.append((r['flow'], row))
    if largest:
        kept = set()
        for flow, r in sorted(rows, key=lambda pair: -pair[1].get('seconds', 0)):
            if r['type'] != 'net-gap':
                continue
            gap_count[flow] = gap_count.get(flow, 0) + 1
            if gap_count[flow] <= 4:
                kept.add(id(r))
        rows = [(flow, r) for flow, r in rows if r['type'] != 'net-gap' or id(r) in kept]
    if 'net-last-steady' in types:
        for flow, r in rows:
            if r['type'] == 'net-last-steady':
                r['sequence_stops'] = [
                    dict(offset=off, width=width, wall=net.wall(tick))
                    for off, width, tick in db.execute(
                        'SELECT offset,width,tick FROM sequences WHERE flow=? ORDER BY offset', (flow,)
                    )
                ]
    return [r for _, r in rows]


def previews(db, facts, start, stop, limit):
    from pathlib import Path

    targets = {
        r['n']: r
        for r in db.execute(
            """SELECT f.*,MIN(p.ordinal) n FROM flows f
               JOIN packets p ON p.flow=f.id WHERE p.tick BETWEEN ? AND ? GROUP BY f.id""",
            (start, stop),
        )
    }
    if not targets:
        return []
    rows = []
    path = Path(facts['source_path'])
    if facts['conversion'] is None and net.sha1(path) != facts['sha1']:
        raise ValueError('The source capture changed. Reindex before requesting payload previews.')
    with path.open('rb') as f:
        for i, record in enumerate(pcap.Reader(f), 1):
            if i in targets:
                packet = pcap.transport(record)
                if packet:
                    rows.append(
                        dict(
                            type='net-payload',
                            tick=record.tick,
                            direction=net.direction(targets[i]),
                            length=len(packet.payload),
                            preview=packet.payload[:limit].hex(' '),
                        )
                    )
                if len(rows) == len(targets):
                    break
    return rows


def render(row, base, full):
    time_text = f"{clock((row['tick'] - base) / net.NANO)} ({row['wall'][11:23]})"
    lead = f"{time_text} {row['type']} {row['direction']}"
    if row['type'] == 'net-flow':
        sizes = ','.join(f'{s}×{n}' for s, n in sorted(row['sizes'].items()))
        pps = '' if row['per_second'] is None else f" {row['per_second']:g}/s"
        series = row.get('per_second_series')
        tail = ''
        if series is not None:
            if series and isinstance(series[0], dict):
                values = [f"{v['second']}={v['count']}" for v in series]
            else:
                values = list(map(str, series))
            if not full and len(values) > 32:
                values = values[:16] + ['…'] + values[-16:]
            tail = ' /s [' + ','.join(values) + ']'
        return f"{lead} {row['protocol']} {row['count']} packets{pps}, last {row['last'][11:23]}, sizes {sizes}{tail}"
    if row['type'] == 'net-payload':
        return f"{lead} local preview {row['preview']}"
    times = [f"u{v['width'] * 8}@{v['offset']} {v['wall'][11:23]}" for v in row.get('sequence_stops', [])]
    suffix = '; stopped rising at ' + ', '.join(times) if times else ''
    return f"{lead} {row['summary']}{suffix}"


def run(args):
    key = net.index(args.file) if args.action == 'index' else args.sha1
    with closing(net.connect(key)) as db:
        facts = net.meta(db)
        start = bound(args.start, facts, facts['first'] or 0)
        stop = bound(args.stop, facts, facts['last'] or 0)
        if start > stop:
            raise ValueError('--from must precede --to')
        header = {k: v for k, v in facts.items() if k not in ('source_path', 'role_hash', 'first', 'last')}
        header.update(
            first=net.wall(facts['first']) if facts['first'] is not None else None,
            last=net.wall(facts['last']) if facts['last'] is not None else None,
            clock='US Central and time since first packet',
        )
        rows = list(flow_rows(db, start, stop, args.action == 'summary')) if args.action in ('index', 'summary') else []
        if args.action in TYPES:
            rows.extend(
                event_rows(db, TYPES[args.action], start, stop, minimum=args.minimum, largest=args.action == 'summary')
            )
        if args.show_payload:
            rows.extend(previews(db, facts, start, stop, args.show_payload))
    for r in rows:
        r['wall'] = net.wall(r['tick'])
        r['elapsed'] = round((r['tick'] - (facts['first'] or 0)) / net.NANO, 6)
    mask = Mask(cache_dir())
    rows = mask.apply(rows)
    truncated = not args.full and len(rows) > 39
    if not args.full:
        rows = rows[:38] if truncated else rows[:39]
    if args.json:
        print(json.dumps(dict(header=mask.apply(header), results=rows, truncated=truncated)))
    else:
        print('  '.join(f'{k}={v}' for k, v in mask.apply(header).items() if v is not None))
        for row in rows:
            print(render(row, facts['first'] or 0, args.full))
        if truncated:
            print('More capture events with --full')


def stage_timeline(db, base, last, capture):
    db.execute("""CREATE TEMP TABLE capture_events(type TEXT,gtime REAL,thread TEXT,lr INTEGER,
                addr INTEGER,summary TEXT,fields TEXT,line INTEGER)""")
    if base is None:
        if capture:
            raise ValueError('The log needs a wall-clock header or anchor to join a capture')
        return False
    if not capture:
        # Join the last indexed capture only when its cache is still present (a tool
        # update can retire an older cache version).
        marker = cache_dir() / 'current-net'
        if not marker.exists() or not net.cache_path(marker.read_text().strip()).exists():
            return False
    start = net.local_tick(base)
    stop = start + round((last or 0) * net.NANO)
    with closing(net.connect(net.index(capture) if capture else None)) as source:
        facts = net.meta(source)
        if facts['first'] is None or facts['last'] < start or facts['first'] > stop:
            return False
        rows = event_rows(source, ('net-flow', *TYPES['summary']), start, stop)
        for row in rows:
            typ, tick = row.pop('type'), row.pop('tick')
            row['capture_wall'] = net.wall(tick)
            desc = row.pop('summary')
            db.execute(
                'INSERT INTO capture_events VALUES (?,?,?,?,?,?,?,?)',
                (typ, (tick - start) / net.NANO, '', None, None, row['direction'] + ' ' + desc, json.dumps(row), 0),
            )
    return True


def main(argv):
    from pathlib import Path

    parser = argparse.ArgumentParser(prog='ps3ctx net')
    parser.add_argument('action', choices=COMMANDS)
    parser.add_argument('file', type=Path, nargs='?')
    parser.add_argument('--from', dest='start')
    parser.add_argument('--to', dest='stop')
    parser.add_argument('--min', dest='minimum', type=float)
    parser.add_argument('--sha1')
    parser.add_argument('--json', action='store_true')
    parser.add_argument('--full', action='store_true')
    parser.add_argument('--show-payload', type=int, default=0, help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    if (args.file is None) == (args.action == 'index'):
        parser.error('net index requires a capture file; other subcommands use the selected capture')
    if args.show_payload < 0:
        parser.error('Payload preview length cannot be negative')
    try:
        run(args)
    except (ValueError, OSError, sqlite3.Error, struct.error) as exc:
        parser.exit(1, 'error: ' + Mask(cache_dir()).text(str(exc)) + '\n')
