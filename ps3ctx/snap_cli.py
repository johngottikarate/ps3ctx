# SPDX-License-Identifier: GPL-2.0-only
"""Commands for inspecting captured RPCS3 freeze snapshots."""

import argparse
from collections import Counter
from contextlib import ExitStack, closing
from datetime import datetime, time, timedelta
import hashlib
import json
from pathlib import Path
import re
import sqlite3
import struct
import subprocess
import sys

from . import snap, snap_cdb, snap_gdb
from .index import cache_dir
from .log_cli import SOURCE_NOTE, Mask, clock, image_for
from .logs import log_index, open_log

COMMANDS = ('stuck', 'snap')


class SnapshotMask(Mask):
    def text(self, value):
        return super().text(snap.WINDOWS_PATH.sub('<path>', value))


STATES_NOTE = (
    'States: parked = stopped in ppu_thread::cpu_wait from check_state: RPCS3 holds the thread, which in a running '
    'game means it waits for the PPU scheduler to let it run (PPU Threads sets how many run at once), and it keeps '
    'any lock its HLE call took; lock-wait = blocked on an RPCS3 mutex (shared_mutex), keeping its PPU slot; '
    'idle = waiting in a game sync call (sys_cond_wait and the like); host-wait = an RPCS3 or OS thread waiting.'
)


def stop_rank(t):
    """Threads that stopped first: the ones the log saw stop, then parked, lock-wait, other PPU, the rest."""
    if 'loop' in t or 'quiet' in t:
        return -1
    return {'parked': 0, 'lock-wait': 1}.get(t['state'], 2 if t['ppu_id'] else 3)


def metadata(log):
    return {k: json.loads(v) for k, v in log.execute('SELECT * FROM meta')} if log else {}


def wall_of(override, base, session, path):
    if override:
        try:
            stamp = datetime.fromisoformat(override)
        except ValueError:
            date = (
                base.date()
                if base
                else (datetime.fromtimestamp(path.stat().st_mtime).date() if path else datetime.now().date())
            )
            stamp = datetime.combine(date, time.fromisoformat(override))
        return stamp, 'override'
    if session:
        return session, 'cdb session time'
    if path:
        return datetime.fromtimestamp(path.stat().st_mtime), 'file time'
    return datetime.now(), 'capture time'


def collect(args):
    if not (args.stacks or args.pid or args.gdb):
        raise ValueError('Choose --stacks, --pid, or --gdb')
    raw = exe = pid = session = symbols = None
    threads = []
    source = []
    mismatch = False
    if args.stacks or args.pid:
        source.append('cdb')
        if args.stacks:
            raw = args.stacks.read_bytes()
        else:
            raw, exe, mismatch, symbols = snap_cdb.capture(args.pid, args.allow_mismatch)
        encoding = 'utf-16' if raw.startswith((b'\xff\xfe', b'\xfe\xff')) else 'utf-8-sig'
        pid, session, threads = snap_cdb.parse_dump(raw.decode(encoding, errors='replace'))
        for t in threads:
            if mismatch:
                for f in t['frames']:
                    f['symbol_status'] = '[sym-mismatch]'
            snap.classify(t)
    if args.gdb:
        source.append('gdb')
        print('Connecting to the GDB stub pauses RPCS3. Resume from RPCS3 when ready.', file=sys.stderr)
        by_ppu = {t['ppu_id']: t for t in threads if t['ppu_id']}
        for id, registers in snap_gdb.capture(args.gdb).items():
            if id not in by_ppu:
                t = dict(name=id, ppu_id=id, host_id=None, state='running', frames=[], chain=[])
                threads.append(t)
                by_ppu[id] = t
            by_ppu[id]['registers'] = registers
    with ExitStack() as stack:
        log = None
        if args.log:
            log = stack.enter_context(closing(open_log(log_index(args.log))))
        elif (cache_dir() / 'current-log').exists():
            try:
                log = stack.enter_context(closing(open_log()))
            except ValueError:
                pass
        meta = metadata(log)
        base = datetime.fromisoformat(meta['start']) if 'start' in meta else None
        wall, method = wall_of(args.at, base, session, args.stacks)
        until = (wall.replace(tzinfo=None) - base.replace(tzinfo=None)).total_seconds() if base else None
        image = image_for(stack, meta, args.eboot)
        snap.join_log(threads, log, image, until)
        if base:
            for t in threads:
                for key in ('last', 'loop', 'quiet'):
                    if key in t:
                        row = t[key]
                        row['wall'] = (base + timedelta(seconds=row['gtime'])).isoformat(timespec='milliseconds')
        snapshot = dict(
            source='+'.join(source),
            wall=wall.isoformat(timespec='milliseconds'),
            time_source=method,
            process=dict(pid=pid, exe_sha1=exe),
            symbols_mismatch=mismatch,
            log_sha1=meta.get('sha1'),
            ppu_threads=meta.get('PPU Threads'),
            threads=threads,
            counts=snap.counts(threads),
            matches=list(snap.signatures(threads)),
        )
    content = raw if raw is not None and not args.gdb else json.dumps(snapshot, sort_keys=True).encode()
    snapshot['id'] = hashlib.sha1(content).hexdigest()
    if symbols:
        snapshot['pdb_dir'] = symbols
    snapshot = SnapshotMask(cache_dir()).apply(snapshot)
    for t in snapshot['threads']:
        if 'last' in t:
            t['last']['text'] = t['last']['text'][:160]
    snap.save(snapshot, raw if args.pid else None)
    return snapshot


def observation(t):
    parts = []
    if 'last' in t:
        row = t['last']
        wall = f" ({row['wall'].split('T', 1)[-1]})" if 'wall' in row else ''
        parts.append(f"last log {clock(row['gtime'])}{wall}")
    if 'loop' in t:
        loop = t['loop']
        parts.append(
            f"loop x{loop['count']} ending {clock(loop['end'])}" if loop.get('end') is not None else loop['summary']
        )
    if 'quiet' in t:
        parts.append('quiet from ' + clock(t['quiet']['gtime']))
    row = t.get('guest') or t.get('loop') or t.get('last') or {}
    addr = t.get('registers', {}).get('cia')
    if addr is not None:
        parts.append(
            f"CIA {addr:#x}"
            + (f" HLE {row['hle']}" if 'hle' in row else f" fn {row['cia_function']}" if 'cia_function' in row else '')
        )
    if row.get('lr'):
        detail = f"LR {row['lr']:#x}"
        if row.get('function'):
            detail += ' -> fn ' + row['function']
        if row.get('after'):
            detail += ', after ' + row['after']
        parts.append(detail)
    return ' | '.join(parts)


def frame_text(f):
    if f['function'] == snap.GUEST_CODE:
        return snap.GUEST_CODE
    location = f" [{f['file']}:{f['line']}]" if 'file' in f else ''
    return f"{f['module']}!{f['function']}{location} {f.get('symbol_status', '')}".rstrip()


def render(snapshot, threads, args, frames=False, hidden=None):
    counts = snapshot['counts']
    shown = dict(snapshot, threads=threads)
    cpu = ', '.join(f'{v} {k}' for k, v in counts['ppu_states'].items())
    digest = snapshot['process']['exe_sha1']
    exe = f'rpcs3.exe {digest}' if digest else 'exe not recorded'
    if not digest and snapshot['source'] == 'cdb':
        exe += ' (offline dump)'
    rows = [
        f"stuck {snapshot['source']} {snapshot['wall']} ({snapshot['time_source']}) "
        f"{exe}  {counts['threads']} threads, {counts['ppu']} PPU: {cpu}; "
        f"{counts['host_lock_wait']} host lock-wait, {counts['host_wait']} host-wait, {counts['running']} running"
    ]
    for sig in snapshot['matches']:
        rows += [
            f"MATCH {sig['id']} — {sig['meaning']}",
            f"  workaround {sig['workaround']} | fix {sig['fix']} | source {sig['see']} ({SOURCE_NOTE})",
        ]
    if snapshot.get('pdb_dir'):
        rows.append('PDB ' + snapshot['pdb_dir'])
    if hidden is not None:
        setting = snapshot.get('ppu_threads')
        rows.append(STATES_NOTE + (f' This run has PPU Threads={setting}.' if setting else ''))
        rows.append(
            f"Snapshot {snapshot['id'][:8]}: snapshots with that id and a thread (its name or PPU id) shows the "
            'thread\'s frames; with the id alone, every thread, the stopped ones first.'
        )
    if not snapshot['matches']:
        rows.append('No known signature matched')
    if snapshot.get('symbols_mismatch'):
        rows.append('[sym-mismatch] Executable and PDB identities differ')
    groups = []
    for t in threads:
        notes = ' '.join(f'{k.upper()} {t[k]}' for k in ('hle', 'syscall') if t.get(k))
        chain = ' > '.join(n for n in t['chain'] if n not in (t.get('hle'), t.get('syscall')))
        loc = next(
            (
                f" [{f['file']}:{f['line']}]"
                for f in t['frames']
                if f.get('file')
                and not f['function'].startswith(snap.NOISE)
                and snap.short(f['function']) in t['chain']
            ),
            '',
        )
        lines = [f"{t['name']} {t['ppu_id'] or 'host'} {t['state']}  {notes} {chain}{loc}".rstrip()]
        if evidence := observation(t):
            lines.append('  ' + evidence)
        if frames:
            lines.extend('  ' + frame_text(f) for f in t['frames'])
        groups.append(lines)
    cutoff = len(groups)
    footer = None
    if hidden is not None:
        idle = Counter(t['state'].split(':', 1)[0] for t in hidden if t['ppu_id'])
        foot = ' | '.join(f'{n} {s}' for s, n in sorted(idle.items()))
        footer = f"Other PPU: {foot or 'none'}"
    if not args.full:
        budget = 39 - len(rows) - bool(footer)
        cutoff = 0
        for lines in groups:
            if budget < len(lines) and not frames:
                break
            cutoff += 1
            budget -= len(lines) if not args.json else 1
            if budget <= 0:
                break
        shown['threads'] = threads[:cutoff]
        shown['truncated'] = cutoff < len(groups) or (frames and len(rows) + sum(map(len, groups)) > 39)
    if footer:
        unshown = hidden + threads[cutoff:]
        host = Counter(t['state'] for t in unshown if not t['ppu_id'])
        footer += f" | {host.pop('host-wait', 0)} host-wait"
        if host:
            footer += f" | {sum(host.values())} other host threads"
    if args.json:
        print(json.dumps(shown))
    else:
        full_rows = rows + [line for group in groups[:cutoff] for line in group]
        truncated = bool(shown.get('truncated'))
        if truncated:
            full_rows = full_rows[: 39 - bool(footer)] + ['More snapshot details with --full']
        if footer:
            full_rows.append(footer)
        print('\n'.join(full_rows))


def main(argv):
    parser = argparse.ArgumentParser(prog='ps3ctx ' + argv[0])
    parser.add_argument('--full', action='store_true')
    parser.add_argument('--json', action='store_true')
    if argv[0] == 'stuck':
        backends = parser.add_mutually_exclusive_group()
        backends.add_argument('--stacks', type=Path)
        backends.add_argument('--pid')
        parser.add_argument('--gdb', nargs='?', const=snap_gdb.DEFAULT)
        parser.add_argument('--log', type=Path)
        parser.add_argument('--eboot')
        parser.add_argument('--at')
        parser.add_argument('--allow-mismatch', action='store_true')
    else:
        parser.add_argument('action', choices=('list', 'show'))
        parser.add_argument('id', nargs='?')
        parser.add_argument('--thread')
    args = parser.parse_args(argv[1:])
    try:
        if argv[0] == 'stuck':
            s = collect(args)
            interesting = [
                t
                for t in s['threads']
                if t['state'] in ('parked', 'lock-wait') or t['state'] == 'running' or 'loop' in t or 'quiet' in t
            ]
            rank = {'parked': 0, 'lock-wait': 1, 'running': 3}
            interesting.sort(key=lambda t: rank.get(t['state'], 2) if not ('loop' in t or 'quiet' in t) else -1)
            hidden = [t for t in s['threads'] if t not in interesting]
            render(s, interesting, args, hidden=hidden)
        elif args.action == 'list':
            rows = [{k: s[k] for k in ('id', 'source', 'wall', 'counts')} for s in snap.saved()]
            if args.json:
                print(json.dumps(rows if args.full else rows[:40]))
            else:
                for s in rows if args.full else rows[:39]:
                    print(
                        f"{s['id']}  {s['wall']}  {s['source']}  {s['counts']['threads']} threads, {s['counts']['ppu']} PPU"
                    )
                if not args.full and len(rows) > 39:
                    print('More snapshots with --full')
        else:
            if not args.id or not re.fullmatch('[0-9a-f]{1,40}', args.id):
                raise ValueError('Supply a snapshot ID or hexadecimal prefix')
            entries = snap.saved(args.id)
            if len(entries) != 1:
                raise ValueError('Snapshot ID is missing or ambiguous')
            (s,) = entries
            threads = [
                t for t in s['threads'] if not args.thread or args.thread in (t['name'], t['host_id'], t['ppu_id'])
            ]
            if args.thread and not threads:
                raise ValueError('Snapshot thread not found')
            threads.sort(key=stop_rank)
            render(s, threads, args, frames=bool(args.thread or args.full))
    except (OSError, ValueError, sqlite3.Error, struct.error, subprocess.SubprocessError) as exc:
        parser.exit(1, 'error: ' + SnapshotMask(cache_dir()).text(str(exc)) + '\n')
