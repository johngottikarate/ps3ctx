# SPDX-License-Identifier: GPL-2.0-only
"""RPCS3's Kernel Explorer dump: the emulated kernel's threads and sync objects at one moment.

In RPCS3, Utilities > Kernel Explorer > Log All writes the whole tree to the log as one SYS message: a line
"Kernel Explorer: <title> [<serial>]", then one line per node without a log prefix, indented one space per level,
ending at a blank line. The format is RPCS3's own (rpcs3qt/kernel_explorer.cpp) and was checked against a real dump.
"""

import re
from collections import Counter

HEAD = 'Kernel Explorer: '
# PPU 0x1000000: PRIO: 1001, “main_thread”Joiner: detached, Status: SLEEP, State: 0x224[w|s|mem], In func: “sys_timer_usleep” (0.0s)
PPU = re.compile(
    r'PPU (0x[0-9a-f]+): PRIO:\s*(-?\d+), “(.*)”Joiner: ([^,]*), Status: ([^,]*), State: ([^,]*), '
    r'(In|Last|After) func: “(.*?)”(?: \((?:([\d.]+)s|time underflow)\))?$'
)
# SPU 0x0000100: “_Multistream SPU Thread”, State: 00[], Type: Threaded, Func: ""
SPU = re.compile(
    r'SPU (0x[0-9a-f]+): “(.*)”, State: (\S*), Type: (\w+), Func: "(.*?)"(?: \((?:([\d.]+)s|time underflow)\))?$'
)
OBJECT = re.compile(r'(Mutex|Cond|RW Lock|Event Queue|LWMutex|Sema|LWCond|Event Flag) (0x[0-9a-f]+): “(.*?)”,? ?(.*)$')
OWNER = re.compile(r'Owner: (0x[0-9a-f]+|00|free|dead|reserved|unknown(?: \(0x[0-9a-f]+\))?)')
COND_MUTEX = re.compile(r'(?:Mutex|OG LWMutex): (0x[0-9a-f]+)')
WAITER = re.compile(r'Waiter: ID: (0x[0-9a-f]+)$')
SECTION = re.compile(r'(.+) \((\d+)\)$')
CHILDREN = re.compile(r' \(\d+\)$')  # Kernel Explorer adds a node's child count to its text
KINDS = {
    'Mutex': 'mutex',
    'LWMutex': 'lwmutex',
    'RW Lock': 'rwlock',
    'Cond': 'cond',
    'LWCond': 'lwcond',
    'Sema': 'semaphore',
    'Event Queue': 'event queue',
    'Event Flag': 'event flag',
}
HOST_LOCKS = (
    'Kernel Explorer lists only the game\'s kernel objects: a lock inside RPCS3 itself (an HLE module\'s mutex, '
    'such as cellAudio\'s) is not here; stuck with a stack dump shows those'
)
HELD = ('mutex', 'lwmutex', 'rwlock')  # kinds with an owner: a waiter on one of these waits for that thread
STATUS_NOTE = (
    'Status SLEEP = waiting in a kernel call, RUNNABLE or ONPROC = ready or running, STOP = not started or stopped, '
    'Zombie = exited and not yet joined by another thread; "In func … (N s)" = the call it is in and for how long '
    '("0 s" = it entered that call just now, so it is still running and calling it, as a sleep or poll loop does, '
    'not stuck in it), "Last func" = not in a call now.'
)
SPU_STOPPED = (
    'STOP in an SPU\'s state = it has stopped (a stop instruction, an error or a halt) and runs again only when '
    'restarted; the log\'s spu-stop events (timeline types ["spu-stop"]) give the stop code and address when RPCS3 '
    'logged one'
)


def parse(block):
    """block: (line number, text) pairs after the "Kernel Explorer:" line. Returns the dump's threads and objects."""
    dump = dict(sections={}, threads=[], spu=[], objects=[], last_line=None)
    obj = None
    role = None
    for n, text in block:
        s = text.strip()
        if not s:
            if dump['last_line'] is not None:
                break  # a blank line ends the dump
            continue
        dump['last_line'] = n
        depth = len(text) - len(text.lstrip(' '))
        if depth <= 2:
            obj = None
            if depth == 2 and (m := SECTION.match(s)):
                dump['sections'][m[1]] = int(m[2])
            continue
        if depth == 3:
            obj, role = None, None
            if m := PPU.match(s):
                dump['threads'].append(
                    dict(
                        id=m[1],
                        prio=int(m[2]),
                        name=m[3],
                        joiner=m[4],
                        status=m[5],
                        state=m[6],
                        place=m[7],
                        func=m[8],
                        waited=float(m[9]) if m[9] else None,
                        line=n,
                    )
                )
                continue
            if m := SPU.match(CHILDREN.sub('', s)):
                dump['spu'].append(
                    dict(
                        id=m[1],
                        name=m[2],
                        state=m[3],
                        type=m[4],
                        func=m[5],
                        waited=float(m[6]) if m[6] else None,
                        stopped='STOP' in m[3].partition('[')[2].rstrip(']').split('|'),
                        line=n,
                    )
                )
                continue
            if m := OBJECT.match(CHILDREN.sub('', s)):
                detail = m[4]
                owner = OWNER.search(detail)
                owner_text = owner[1] if owner else None
                obj = dict(
                    kind=KINDS[m[1]],
                    id=m[2],
                    name=m[3],
                    detail=detail,
                    owner=owner_text if owner_text and owner_text.startswith('0x') else None,
                    owner_text=owner_text,
                    waiters=[],
                    line=n,
                )
                if obj['kind'] in ('cond', 'lwcond') and (c := COND_MUTEX.search(detail)):
                    obj['mutex'] = c[1]
                dump['objects'].append(obj)
            continue
        if obj is None:
            continue
        if s in ('Reader Waiters', 'Writer Waiters') or s.startswith(('Reader Waiters (', 'Writer Waiters (')):
            role = s.split()[0].lower()
        elif m := WAITER.match(s):
            obj['waiters'].append(m[1] if role is None else f'{m[1]} ({role})')
    analyze(dump)
    return dump


def analyze(dump):
    """Tie each thread to the object it waits on and to the thread holding that object; find circles of waits."""
    names = {t['id']: t['name'] for t in dump['threads']}
    for t in dump['threads']:
        t['waits_on'] = [o['id'] for o in dump['objects'] if any(w.split()[0] == t['id'] for w in o['waiters'])]
        t['holds'] = [o['id'] for o in dump['objects'] if o['kind'] in HELD and o['owner'] == t['id']]
    by_id = {o['id']: o for o in dump['objects']}
    edges = {}
    for t in dump['threads']:
        for oid in t['waits_on']:
            o = by_id[oid]
            if o['kind'] in HELD and o['owner'] and o['owner'] != t['id']:
                edges[t['id']] = (oid, o['owner'])
                t['blocked_by'] = o['owner']
                break
    cycles, seen = [], set()
    for start in edges:
        path, node = [], start
        while node in edges and node not in path:
            path.append(node)
            node = edges[node][1]
        if node in path:
            cycle = path[path.index(node) :]
            key = frozenset(cycle)
            if key not in seen:
                seen.add(key)
                cycles.append([dict(thread=c, name=names.get(c, c), on=edges[c][0], holder=edges[c][1]) for c in cycle])
    dump['cycles'] = cycles
    dump['held'] = [o for o in dump['objects'] if o['kind'] in HELD and o['owner']]
    dump['blocked'] = [t['id'] for t in dump['threads'] if t.get('blocked_by')]
    dump['spu_stopped'] = [s['id'] for s in dump['spu'] if s['stopped']]
    return dump


def describe(o):
    kind = {'mutex': 'Mutex', 'lwmutex': 'LWMutex', 'rwlock': 'RW Lock'}.get(o['kind'], o['kind'])
    return f'{kind} {o["id"]}' + (f' “{o["name"]}”' if o['name'] else '')


def cycle_text(dump):
    names = {t['id']: t['name'] for t in dump['threads']}
    by_id = {o['id']: o for o in dump['objects']}
    out = []
    for cycle in dump['cycles']:
        steps = [
            f'{names.get(c["thread"], c["thread"])} waits on {describe(by_id[c["on"]])} held by '
            f'{names.get(c["holder"], c["holder"])}'
            for c in cycle
        ]
        out.append('deadlock: ' + ', '.join(steps))
    return out


def spu_name(s):
    return f'{s["type"]} {s["id"]}' + (f' “{s["name"]}”' if s['name'] else '')


def summary(dump):
    statuses = Counter(t['status'] for t in dump['threads'])
    status = ', '.join(f'{n} {s}' for s, n in statuses.most_common())
    waiting = sum(1 for t in dump['threads'] if t['waits_on'])
    if dump['cycles']:
        verdict = '; '.join(cycle_text(dump))
    elif dump['blocked']:
        verdict = f'{len(dump["blocked"])} threads wait on a lock another thread holds, no circle'
    else:
        verdict = 'no thread waits on a lock another thread holds'
    return (
        f'Kernel Explorer dump: {len(dump["threads"])} PPU threads ({status}), {len(dump["spu"])} SPU; '
        f'{len(dump["held"])} locks held, {waiting} threads wait on a kernel object; {verdict}'
        + ''.join(f'; SPU {spu_name(s)} stopped ({s["state"]})' for s in dump['spu'] if s['stopped'])
    )
