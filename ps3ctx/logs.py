# SPDX-License-Identifier: GPL-2.0-only
"""Stream RPCS3 logs into private, content-addressed timeline databases."""

from collections import namedtuple
from datetime import datetime
from functools import lru_cache
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import tempfile

from .index import cache_dir

LINE = re.compile(r'^·([!FEUSWTA]?)\s*(\d+:\d\d:\d\d(?:\.\d+)?)\s+(?:\{([^}]*)\}\s*)?(.*)')
PPU = re.compile(r'^(PPU|SPU|RawSPU)\[(0x[\da-fA-F]+)\]\s*(?:Thread \((.*?)\)|([^[]*?))\s*(?:\[(.*?)\])?$')
PATCH = re.compile(r"Applied patch \(hash='[^']*', description='([^']*)'")
ADDRESS = re.compile(r'(?:(\w+):\s*)?(0x[0-9a-fA-F]+)')
CONFIG = re.compile(
    r'^\s*(PPU Decoder|SPU Decoder|PPU Threads|Shader Mode|[^:]*MMIO[^:]*|Thread Scheduler(?: Mode)?|Scheduler):\s*(.+)',
    re.I,
)
# Settings that often decide graphics and SPU timing problems, from the "Used configuration" dump.
# The first occurrence wins (the Video section's Renderer comes before the Audio one).
SETTINGS = re.compile(
    r'^\s*(Renderer|Resolution|Resolution Scale|Frame limit|Write Color Buffers|Write Depth Buffer|Read Color Buffers'
    r'|Read Depth Buffer|Handle RSX Memory Tiling|Strict Rendering Mode|Strict Texture Flushing|Multithreaded RSX'
    r'|Force CPU Blit|Disable Blit Engine Upscaling|Asynchronous Texture Streaming|Disable ZCull Occlusion Queries'
    r'|Accurate SPU DMA|Accurate RSX reservation access|Accurate Cache Line Stores|RSX FIFO Fetch Accuracy'
    r'|SPU Block Size|SPU XFloat Accuracy|Preferred SPU Threads|VRAM allocation limit \(MB\)'
    r'|Internet enabled|Network [Ss]tatus|PSN [Ss]tatus):\s*(.+)$'
)
# RPCS3 writes where a fatal error happened (source file, function, the OS's last error code) on the line after it,
# without a log prefix. CI builds name the file by its full build path: keep the part from the source tree on.
FATAL_PLACE = re.compile(r'^\(in file ')
FATAL_SPILL = 2  # unprefixed lines read as the message of a fatal error logged empty
BUILD_PATH = re.compile(r'(?<=in file )\S*[\\/]rpcs3[\\/](?=\S*[\\/])')
GAME = ('Title:', 'Serial:', 'Version:')
BOOT_CHANNELS = ('SYS', 'LDR')  # builds before 2020 log the boot on LDR
# Audio and microphone settings from the "Audio" section of the configuration dump, under their header names.
AUDIO = {
    'Renderer': 'Audio Renderer',
    'Audio Provider': 'Audio Provider',
    'Audio Format': 'Audio Format',
    'Audio Device': 'Audio Device',
    'Enable Buffering': 'Audio Buffering',
    'Desired Audio Buffer Duration': 'Audio Buffer Duration',
    'Enable Time Stretching': 'Audio Time Stretching',
    'Microphone Type': 'Microphone Type',
    'Microphone Devices': 'Microphone Devices',
}
SECTION = re.compile(r'^(\S[^:]*):\s*$')
ENTRY = re.compile(r'^\s+([^:]+):\s*(.*)$')
USAGE_COUNT = re.compile(r'^\s*⁂\s+(\w+)\s+\[(\d+)\]')
# RPCS3's pad threads list each of the seven ports with its handler; Null means nothing is connected there.
PAD = re.compile(
    r"^(?:gui_pad_thread: )?Pad (\d+): device='.*', handler=([^,]+), VID=(0x[0-9a-fA-F]+), PID=(0x[0-9a-fA-F]+)"
)
LOG_CACHE_VERSION = 50
RAW = namedtuple('Raw', 'line gtime level kind tid thread hle lr addr library channel text')
SCHEMA = """
CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE raw(line INTEGER PRIMARY KEY,gtime REAL,level TEXT,kind TEXT,tid TEXT,thread TEXT,
 hle INTEGER,lr INTEGER,addr INTEGER,library TEXT,channel TEXT,text TEXT);
CREATE TABLE events(type TEXT,gtime REAL,wall TEXT,thread TEXT,lr INTEGER,addr INTEGER,
 summary TEXT,fields TEXT,line INTEGER);
CREATE TABLE counts(line INTEGER,gtime REAL,syscall TEXT,count INTEGER);
"""


def seconds(value):
    parts = value.split(':')
    if not 1 <= len(parts) <= 3 or not re.fullmatch(r'\d+(?::\d+){0,2}(?:\.\d+)?', value):
        raise ValueError('Expected a game time in seconds, M:SS, or H:MM:SS')
    result = 0.0
    for part in parts:
        result = result * 60 + float(part)
    return result


@lru_cache(maxsize=4096)
def thread_fields(thread):
    match = PPU.fullmatch(thread)
    if match:
        kind, tid, name, plain, location = match.groups()
        hle = lr = addr = library = None
        for label, value in ADDRESS.findall(location or ''):
            if label == 'HLE':
                hle = int(value, 16)
            elif label == 'LR':
                lr = int(value, 16)
            else:
                addr, library = int(value, 16), label or None
        # Raw SPU threads log as "RawSPU[0x0000000] Thread () [pc]" with an empty name.
        label = (name or plain or '').strip() or (f'{kind}[{tid}]' if kind == 'RawSPU' else kind)
        return kind, tid, label, hle, lr, addr, library
    name = thread.split(' [', 1)[0]
    kind = name.split(' ', 1)[0]
    addr = re.search(r'\[(0x[\da-fA-F]+)\]', thread)
    ident = re.search(r'(?:Worker |TID:\s*)(\d+)$', name)
    return kind, ident[1] if ident else None, name, None, None, int(addr[1], 16) if addr else None, None


def parse(line, n):
    match = LINE.match(line)
    if not match:
        return None
    level, clock, thread, message = match.groups()
    channel, sep, text = message.partition(':')
    h, m, s = clock.split(':')
    return RAW(
        n,
        int(h) * 3600 + int(m) * 60 + float(s),
        level or '·',
        *thread_fields(thread or ''),
        channel.strip() if sep else '',
        (text if sep else message).strip(),
    )


def device(name, value):
    """Device settings without device names, which can name a person."""
    value = value.strip().strip('"')
    if name == 'Microphone Devices':
        count = len([d for d in value.split('@@@') if d.strip('@')])
        return f'{count} set (names not shown)' if count else 'none'
    if name == 'Audio Device':
        return 'default' if value in ('', '@@@default@@@') else 'set (name not shown)'
    return value


def header(line, facts):
    if section := SECTION.match(line):
        facts['_section'] = section[1]
        return
    if facts.get('_section') == 'Video' and (entry := ENTRY.match(line)) and entry[1].strip() == 'Adapter':
        if entry[2].strip():
            facts.setdefault('_adapter', entry[2].strip())
        return
    if facts.get('_section') == 'Audio' and (entry := ENTRY.match(line)) and entry[1] in AUDIO:
        facts.setdefault(AUDIO[entry[1]], device(entry[1], entry[2]))
        return
    if line.startswith('RPCS3 v'):
        facts['build'] = line.split('|')[0].strip()
    elif line.startswith('Operating system:'):
        facts['os'] = line.partition(':')[2].strip()
    elif line.startswith('Current Time:'):
        # Older builds pad one-digit fields with a space ('2022-06- 7T18:57:36'); a time that still does not read is left out.
        stamp = re.sub(r'(?<=[-T:]) (?=\d)', '0', line.partition(':')[2].strip())
        try:
            facts['start'] = datetime.fromisoformat(stamp).isoformat()
        except ValueError:
            pass
    elif ' Threads |' in line or line.startswith('CPU:'):
        facts['cpu'] = line.split('|')[0].removeprefix('CPU:').strip()
        if m := re.search(r'([\d.]+) GiB RAM', line):
            facts['ram_total_mb'] = round(float(m[1]) * 1024)
    else:
        config = CONFIG.match(line)
        if config:
            facts[config[1].strip()] = config[2].strip()
        elif setting := SETTINGS.match(line):
            facts.setdefault(setting[1], setting[2].strip())


def pads(found):
    """The controller setup as one header value: connected ports with handler and USB IDs (device names hidden)."""
    used = [f'Pad {n} {h} (VID {v}, PID {p})' for n, (h, v, p) in sorted(found.items()) if h != 'Null']
    empty = sum(1 for h, _, _ in found.values() if h == 'Null')
    if not used:
        return f'none connected ({empty} ports Null)'
    return '; '.join(used) + (f'; {empty} more ports empty (Null)' if empty else '')


def unprefixed_notes(db, described, total):
    """An empty message line whose next lines have no log prefix says what they are (RPCS3 writes thread-context
    dumps and the game's TTY output that way), so a timeline of raw lines does not show it blank."""
    for (line,) in db.execute("SELECT line FROM raw WHERE text=''").fetchall():
        text = described.get(line)
        if text is None:
            end = (db.execute('SELECT min(line) FROM raw WHERE line>?', (line,)).fetchone()[0] or total + 1) - 1
            if end <= line:
                continue
            text = f'(the message continues without a log prefix: lines {line + 1}–{end})'
        db.execute('UPDATE raw SET text=? WHERE line=?', (text, line))


def log_index(path):
    from .log_events import Detector

    root = cache_dir()
    root.mkdir(parents=True, exist_ok=True)
    digest = hashlib.sha1()
    with path.open('rb') as src:
        for block in iter(lambda: src.read(1 << 20), b''):
            digest.update(block)
    key = digest.hexdigest()
    dest = root / f'log-{key}-v{LOG_CACHE_VERSION}.sqlite'
    if not dest.exists():
        fd, tmp = tempfile.mkstemp(dir=root, suffix='.partial')
        os.close(fd)
        db = sqlite3.connect(tmp)
        try:
            db.executescript(SCHEMA)
            facts = {'sha1': key}
            detect = Detector(db, facts)
            batch = []
            checked = hashlib.sha1()
            usage = frame_count = None
            gpus, default_gpu = {}, None
            firmware_boot = False
            ports = {True: {}, False: {}}  # the emulation pad thread's list, and the GUI's
            first = last = previous = None
            spilled = [None, 0]  # the fatal error whose message is being read from unprefixed lines
            n = 0
            with path.open('rb') as src:
                for n, data in enumerate(src, 1):
                    checked.update(data)
                    line = data.decode('utf-8-sig' if n == 1 else 'utf-8', 'replace').rstrip('\r\n')
                    raw = parse(line, n)
                    if raw is None:
                        fatal, previous = previous, None
                        if fatal is not None and fatal.level == 'F' and FATAL_PLACE.match(line):
                            # One error with its place: the event, the frozen notice and log search all see it.
                            whole = detect.fatal_place(fatal, BUILD_PATH.sub('', line.strip()))
                            if batch and batch[-1] is fatal:
                                batch[-1] = whole
                            else:
                                db.execute('UPDATE raw SET text=? WHERE line=?', (whole.text, whole.line))
                        elif (
                            fatal is not None
                            and fatal.level == 'F'
                            and line.strip()
                            and (not fatal.text.strip() or fatal.line == spilled[0])
                            and spilled[1] < FATAL_SPILL
                            and not line.startswith('Emu Thread Name')
                        ):
                            # A fatal error whose message RPCS3 wrote on the lines after an empty one (a crash in
                            # RPCS3's own code: 'SYS: ' then 'Segfault reading location ...').
                            whole = detect.fatal_place(fatal, line.strip())
                            spilled = [whole.line, spilled[1] + 1 if fatal.line == spilled[0] else 1]
                            if batch and batch[-1] is fatal:
                                batch[-1] = whole
                            else:
                                db.execute('UPDATE raw SET text=? WHERE line=?', (whole.text, whole.line))
                            previous = whole
                        elif usage and (m := USAGE_COUNT.match(line)):
                            count = int(m[2])
                            db.execute('INSERT INTO counts VALUES (?,?,?,?)', (n, usage.gtime, m[1], count))
                            if m[1] == 'sys_rsx_context_attribute':
                                frame_count = count
                        else:
                            if n < 10000:
                                header(line, facts)
                            detect.block_line(n, line)  # thread-context dumps RPCS3 writes without a log prefix
                        continue
                    detect.end_block(raw)
                    previous = raw
                    if raw.channel in BOOT_CHANNELS and raw.text.startswith('Path: '):
                        # RPCS3 can boot its own firmware folder first (Title: sys); the title is the game's.
                        firmware_boot = '/dev_flash/' in raw.text.replace('\\', '/') + '/'
                    if raw.channel in BOOT_CHANNELS and raw.text.startswith(GAME) and not firmware_boot:
                        name, _, value = raw.text.partition(':')
                        if value.strip():
                            facts.setdefault(name.lower(), value.strip())
                    if raw.channel == 'SYS' and raw.text.startswith('Applying database config'):
                        facts['database_config'] = 'applied (RPCS3 changed settings for this game)'
                    first = raw.gtime if first is None else min(first, raw.gtime)
                    last = raw.gtime if last is None else max(last, raw.gtime)
                    if usage:
                        detect.rate(usage, frame_count)
                    usage = raw if raw.thread == 'PPU Syscall Usage Thread' else None
                    frame_count = None
                    if 'found vulkan-compatible gpu:' in raw.text.lower():
                        found = raw.text.partition('GPU:')[2]
                        name = found.split(' running on')[0].strip(" '")
                        m = re.search(r'running on driver (\S+)', found)
                        gpus[name] = m[1] if m else None
                    elif raw.channel == 'CFG' and (m := re.search(r"Default GPU: '([^']+)'", raw.text)):
                        default_gpu = m[1]
                    if (
                        raw.channel == 'ppu_loader'
                        and 'executable hash' in raw.text.lower()
                        or raw.text.startswith('PPU-')
                    ) and (m := re.search(r'\bPPU-([a-fA-F0-9]{40})\b', raw.text)):
                        facts['ppu'] = m[1].lower()
                    if raw.channel in ('Input', 'GUI') and 'Pad Thread' in raw.thread and (m := PAD.match(raw.text)):
                        ports[raw.thread == 'Pad Thread'].setdefault(int(m[1]), (m[2], m[3], m[4]))
                    if raw.channel == 'PAT' and (m := PATCH.search(raw.text)):
                        applied = facts.setdefault('patches', [])
                        if m[1] not in applied:
                            applied.append(m[1])
                    detect.consume(raw)
                    batch.append(raw)
                    if len(batch) >= 2048:
                        db.executemany('INSERT INTO raw VALUES (?,?,?,?,?,?,?,?,?,?,?,?)', batch)
                        batch.clear()
            if usage:
                detect.rate(usage, frame_count)
            if checked.hexdigest() != key:
                raise ValueError('Log changed during indexing. Retry after capture finishes.')
            db.executemany('INSERT INTO raw VALUES (?,?,?,?,?,?,?,?,?,?,?,?)', batch)
            facts.pop('_section', None)
            # The GPU RPCS3 used: the config's Adapter, else its default, else the only one it found. RPCS3 lists every
            # Vulkan device, so on a laptop the last one listed is often the integrated GPU it does not use.
            used = facts.pop('_adapter', None) or default_gpu or (next(iter(gpus)) if len(gpus) == 1 else None)
            if used or gpus:
                facts['gpu'] = used or list(gpus)[-1]
                if gpus.get(facts['gpu']):
                    facts['gpu_driver'] = gpus[facts['gpu']]
                others = [g for g in gpus if g != facts['gpu']]
                if others:
                    facts['gpu_others'] = ', '.join(others) + ' (listed by RPCS3, not used)'
            if found := ports[True] or ports[False]:
                facts['Pads'] = pads(found)
            detect.finish(last or 0)
            unprefixed_notes(db, detect.unprefixed, n)
            facts.update(
                lines=n, first=first, last=last, events=db.execute('SELECT count(*) FROM events').fetchone()[0]
            )
            db.executemany('INSERT INTO meta VALUES (?,?)', ((k, json.dumps(v)) for k, v in facts.items()))
            db.execute('CREATE INDEX event_time ON events(gtime)')
            db.execute('CREATE INDEX event_type ON events(type,gtime)')
            db.execute('CREATE INDEX raw_time ON raw(gtime)')
            db.commit()
            db.close()
            if not dest.exists():
                os.replace(tmp, dest)
        finally:
            db.close()
            Path(tmp).unlink(missing_ok=True)
    with tempfile.NamedTemporaryFile(mode='w', dir=root, delete=False) as marker:
        marker.write(key)
    os.replace(marker.name, root / 'current-log')
    return key


def open_log(key=None):
    root = cache_dir()
    key = key or (root / 'current-log').read_text().strip()
    if not re.fullmatch('[0-9a-f]{40}', key):
        raise ValueError('Invalid log SHA-1')
    path = root / f'log-{key}-v{LOG_CACHE_VERSION}.sqlite'
    if not path.exists():
        raise ValueError('Log cache unavailable. Re-run log index on the source file.')
    db = sqlite3.connect(path.as_uri() + '?mode=ro', uri=True)
    db.row_factory = sqlite3.Row
    return db
