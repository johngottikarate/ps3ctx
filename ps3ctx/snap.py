# SPDX-License-Identifier: GPL-2.0-only
"""Snapshot classification, joins and private persistence."""

from collections import Counter
from contextlib import closing
from datetime import datetime
import json
from pathlib import Path
import re
import sqlite3

from .index import cache_dir
from .log_cli import annotate

BLOCKING = {
    'sys_cond_wait',
    'sys_event_queue_receive',
    'sys_semaphore_wait',
    '_sys_lwcond_queue_wait',
    'sys_lwmutex_lock',
    '_sys_lwmutex_lock',
    'sys_mutex_lock',
    'sys_timer_usleep',
    'sys_ppu_thread_join',
    'sys_rwlock_rlock',
    'sys_rwlock_wlock',
    'sys_event_flag_wait',
    'sys_net_bnet_select',
    'sys_net_bnet_poll',
    'sys_net_bnet_recvfrom',
}
NOISE = (
    'utils::',
    'atomic_wait_engine',
    'atomic_t<',
    'std::',
    'named_thread',
    'thread_base',
    'thread_ctrl',
    'ppu_func_detail',
    'ppu_module_manager',
    '<lambda',
    'ppu_execute_syscall',
)
PREFIX = (
    'cpu_thread::check_state',
    'ppu_thread::cpu_wait',
    'cpu_thread::test_stopped',
    'ppu_thread::test_stopped',
    'shared_mutex::',
)
HOST_WAIT = {
    'ntdll': re.compile(
        r'(?:Nt|Zw)(?:WaitFor\w+|DelayExecution|RemoveIoCompletion(?:Ex)?|SignalAndWait(?:ForSingleObject)?)'
    ),
    'win32u': re.compile(r'(?:Nt|Zw)User(?:MsgWaitForMultipleObjects(?:Ex)?|GetMessage)'),
}
GUEST_CODE = '[guest code]'


def host_wait(frame):
    pattern = HOST_WAIT.get(frame.get('module', '').casefold())
    return bool(pattern and pattern.fullmatch(frame['function']))


STATES = (
    (
        'parked',
        lambda frames, names, top: (
            'ppu_thread::cpu_wait' in frames
            and 'cpu_thread::check_state' in frames[frames.index('ppu_thread::cpu_wait') + 1 :]
        ),
    ),
    (
        'lock-wait',
        lambda frames, names, top: any(
            f in frames for f in ('shared_mutex::imp_wait', 'shared_mutex::lock', 'shared_mutex::lock_unlock')
        ),
    ),
    ('exited', lambda frames, names, top: '_sys_ppu_thread_exit' in names),
    (
        'interrupt-idle',
        lambda frames, names, top: 'ppu_interrupt_thread_entry' in names and not BLOCKING.intersection(names),
    ),
    ('idle', lambda frames, names, top: bool(BLOCKING.intersection(names))),
    ('host-wait', lambda frames, names, top: host_wait(top)),
)
WINDOWS_PATH = re.compile(r'(?i)(?:[a-z]:[/\\]|\\\\)[^\r\n"<>]*')


def short(name):
    return name.rsplit('::', 1)[-1]


def classify(thread):
    for frame in thread['frames']:
        if frame['module'].casefold() == 'rpcs3' and frame['function'] == '_tempoff':
            frame['function'] = GUEST_CODE
            frame.pop('file', None)
            frame.pop('line', None)
    frames = [f['function'] for f in thread['frames'] if f['module'].lower() == 'rpcs3']
    top = next(iter(thread['frames']), {})
    names = list(map(short, frames))
    meaningful = [f for f in frames if not f.startswith(NOISE + PREFIX) and '<lambda' not in f and f != GUEST_CODE]
    thread['state'] = next((state for state, match in STATES if match(frames, names, top)), 'running')
    if thread['state'] == 'idle':
        thread['state'] += ':' + next(n for n in names if n in BLOCKING)
    if thread['state'] == 'lock-wait':
        index = max(i for i, f in enumerate(frames) if f.startswith('shared_mutex::'))
        lock = next((f for f in frames[index + 1 :] if f in meaningful), None)
        if lock:
            thread['lock_user'] = short(lock)

    for i, f in enumerate(frames):
        if 'ppu_func_detail' in f or f.startswith('ppu_module_manager::<lambda'):
            call = next((v for v in reversed(frames[:i]) if v in meaningful), None)
            if call:
                thread['hle'] = short(call)
                break
    for i, f in enumerate(frames):
        if short(f) == 'ppu_execute_syscall':
            call = next((v for v in reversed(frames[:i]) if v in meaningful), None)
            if call:
                thread['syscall'] = short(call)
                break
    if 'syscall' not in thread and thread['state'].startswith('idle:'):
        thread['syscall'] = thread['state'].split(':', 1)[1]
    if thread.get('hle') and thread['hle'] == thread.get('syscall'):
        del thread['hle']
    anchor = thread.get('hle')
    if anchor and anchor in names:
        index = names.index(anchor)
        chain = [frames[index], *(f for f in reversed(frames[:index]) if f in meaningful)]
    else:
        chain = meaningful
    limit = 3 if GUEST_CODE in frames else 4
    thread['chain'] = list(dict.fromkeys(map(short, chain)))[:limit]
    if GUEST_CODE in frames:
        thread['chain'].append(GUEST_CODE)


def signatures(threads):
    candidates = json.loads(Path(__file__).with_name('signatures.json').read_text(encoding='utf-8'))
    for sig in (s for s in candidates if 'match' in s):  # 'log' entries are matched by the log reader

        def matches(thread, rule):
            return (
                thread['state'] == rule['state']
                and (not rule.get('ppu') or thread['ppu_id'])
                and all(any(word in f['function'] for f in thread['frames']) for word in rule['frames_include'])
            )

        if all(any(matches(t, rule) for t in threads) for rule in sig['match']['all']):
            yield {k: v for k, v in sig.items() if k != 'match'}


def join_log(threads, db, image, before=None):
    last = {}
    events = {}
    hle = {}
    if db:
        live = {t['ppu_id']: t for t in threads if t['ppu_id']}
        # Use host snapshot time to avoid pulling later log activity into the report.
        limit = float('inf') if before is None else before
        sql = """SELECT gtime,tid,thread,lr,addr,channel,text,hle FROM raw
                 WHERE tid IS NOT NULL AND kind='PPU' AND gtime<=? ORDER BY gtime,line"""
        for row in db.execute(sql, (limit,)):
            tid = hex(int(row['tid'], 16))
            last[tid] = dict(row)
            if row['hle'] and (call := re.match(r'([A-Za-z_]\w*)\(', row['text'])):
                hle[row['hle']] = call[1]
        sql = """SELECT e.type,e.gtime,e.summary,e.lr,e.fields,r.tid FROM events e
                 JOIN raw r USING(line) WHERE e.type IN ('loop','quiet') AND r.tid IS NOT NULL
                 AND e.gtime<=? ORDER BY e.gtime,e.line"""
        for row in db.execute(sql, (limit,)):
            tid = hex(int(row['tid'], 16))
            f = json.loads(row['fields'])
            record = dict(
                type=row['type'],
                gtime=row['gtime'],
                summary=row['summary'],
                lr=row['lr'],
                count=f.get('count'),
                end=f.get('end'),
            )
            previous = events.setdefault(tid, {})
            key = row['type']
            # Prefer the loop whose call matches the in-progress HLE operation in the dump.
            chosen = previous.get(key)
            thread = live.get(tid, {})
            hle_call = thread.get('hle')
            affinity = key == 'loop' and hle_call and f.get('call') == hle_call
            if not chosen or affinity or not chosen.get('affinity'):
                record['affinity'] = bool(affinity)
                previous[key] = record
    for t in threads:
        tid = t['ppu_id']
        if tid in last:
            row = last[tid]
            t['last'] = {k: row[k] for k in ('gtime', 'lr', 'addr', 'channel')}
            t['last']['text'] = row['text']
            if t.get('name') == tid:
                t['name'] = row['thread']
            annotate(image, t['last'])
        for e in events.get(tid, {}).values():
            annotate(image, e)
            e.pop('affinity')
            t[e['type']] = e
        reg = t.get('registers')
        if reg:
            guest = dict(addr=reg.get('cia'), lr=reg.get('lr'))
            annotate(image, guest)
            if reg.get('cia') in hle:
                guest['hle'] = hle[reg['cia']]
            elif guest['addr'] and image:
                cia = dict(addr=guest['addr'])
                annotate(image, cia)
                if 'function' in cia:
                    guest['cia_function'] = cia['function']
            t['guest'] = guest


def counts(threads):
    states = Counter(t['state'].split(':', 1)[0] for t in threads if t['ppu_id'])
    return dict(
        threads=len(threads),
        ppu=sum(bool(t['ppu_id']) for t in threads),
        ppu_states=dict(states),
        host_lock_wait=sum(t['state'] == 'lock-wait' and not t['ppu_id'] for t in threads),
        host_wait=sum(t['state'] == 'host-wait' and not t['ppu_id'] for t in threads),
        running=sum(t['state'] == 'running' for t in threads),
    )


def database():
    root = cache_dir()
    root.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(root / 'snapshots.sqlite')
    db.execute('''CREATE TABLE IF NOT EXISTS snapshots(
        id TEXT PRIMARY KEY, wall TEXT NOT NULL, log_sha1 TEXT, data TEXT NOT NULL, raw BLOB)''')
    return db


def save(snapshot, raw=None):
    with closing(database()) as db, db:
        db.execute(
            'INSERT OR REPLACE INTO snapshots VALUES (?,?,?,?,?)',
            (snapshot['id'], snapshot['wall'], snapshot.get('log_sha1'), json.dumps(snapshot), raw),
        )


def deserialize(data):
    snapshot = json.loads(data)
    if 'host_wait' not in snapshot['counts']:
        for thread in snapshot['threads']:
            if thread['frames']:
                classify(thread)
        snapshot['counts'] = counts(snapshot['threads'])
    return snapshot


def saved(snapshot_id=None):
    path = cache_dir() / 'snapshots.sqlite'
    if not path.exists():
        return []
    with closing(sqlite3.connect(path.as_uri() + '?mode=ro', uri=True)) as db:
        if snapshot_id:
            rows = db.execute('SELECT data FROM snapshots WHERE id LIKE ?', (snapshot_id + '%',))
        else:
            rows = db.execute('SELECT data FROM snapshots ORDER BY wall,id')
        return [deserialize(s) for (s,) in rows]


def stage_timeline(db, log_sha1, origin):
    db.execute('''CREATE TEMP TABLE snapshot_events(
        type TEXT, gtime REAL, thread TEXT, lr INTEGER, addr INTEGER, summary TEXT, fields TEXT, line INTEGER)''')
    path = cache_dir() / 'snapshots.sqlite'
    if origin is None or not path.exists():
        return
    with closing(sqlite3.connect(path.as_uri() + '?mode=ro', uri=True)) as snapshots:
        for (data,) in snapshots.execute('SELECT data FROM snapshots WHERE log_sha1=?', (log_sha1,)):
            row = deserialize(data)
            wall = datetime.fromisoformat(row['wall'])
            gtime = (wall.replace(tzinfo=None) - origin.replace(tzinfo=None)).total_seconds()
            if gtime >= 0:
                signatures = [s['id'] for s in row['matches']]
                fields = json.dumps(dict(id=row['id'], source=row['source'], counts=row['counts'], matches=signatures))
                db.execute(
                    'INSERT INTO snapshot_events VALUES (?,?,?,?,?,?,?,?)',
                    ('snapshot', gtime, '', None, None, ', '.join(signatures) or 'freeze snapshot', fields, 0),
                )
