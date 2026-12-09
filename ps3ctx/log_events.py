# SPDX-License-Identifier: GPL-2.0-only
"""Stateful detectors. Each derived row retains the source line for verification."""

from collections import Counter, defaultdict, deque, OrderedDict
from datetime import datetime, timedelta
import json
from pathlib import Path
import re
from statistics import median
from types import SimpleNamespace

from . import kernel

NOISE = re.compile(
    '|'.join('(?:' + s + ')' for s in Path(__file__).with_name('log-noise.txt').read_text().splitlines() if s), re.I
)
CALL = re.compile(r"^([A-Za-z_]\w*)\([^)]*\)(?!:)")
SOCKET = re.compile(r'sys_net_bnet_(\w+)\(s=(\d+)')
ATTEMPT = re.compile(r'\[Native\] Attempting to connect on (.+):(\d+)')
FAIL = re.compile(r'(?:CELL_|SYS_NET_)?(E[A-Z0-9_]{2,})\b')
STOP = re.compile(r'stop_and_signal\(code=(0x[0-9a-fA-F]+)\)')
PERF = re.compile(r'CPU Usage: Total: ([\d.]+)%.*RAM Usage: (\d+)MB')
PERF_EVERY = 10  # seconds between kept perf samples
CORES = re.compile(r'Cores: ([\d.%, ]+?)(?:,? RAM|$)')
PINNED = 90  # per-core CPU % that counts as a core kept busy
# The game's own console output (sys_tty_write), collapsed into bursts of the same message.
TTY = re.compile(r'^sys_tty_write\(\): [\u201c\u201d"](.*?)[\u201c\u201d"]?(?: << endl)?\s*$')
TTY_GAP = 5  # seconds of silence that end a burst of one message
TTY_EVENTS = 500  # cap per log; the rest are counted, not stored
# sys_rsx_context_attribute counts frames only in games that flip through it: below this many per 10 s
# in every interval, the count says nothing about frames.
FRAME_TRUST = 30
FRAME_STEADY = 3
# What RPCS3 compiles while a game runs, by log channel: a game's PPU code modules before it starts, then its SPU
# code and shaders the first time it uses them. Each is cached, so a later boot compiles only what is new.
COMPILES = {
    'PPU': (re.compile(r'^LLVM: Compiling module'), 'PPU code modules'),
    'SPU': (re.compile(r'^(?:\[0x[0-9a-fA-F]+\] )?New SPU block compiled'), 'SPU code blocks'),
    'RSX': (re.compile(r'^Program compiled successfully'), 'shaders'),
}
COMPILE_LATE = 600  # seconds at the end of the log whose compiles are counted apart
SPU_REBUILD = 1000  # SPU blocks compiled on a boot whose PPU code all came from the cache: a rebuilt SPU cache
NET_RETRIES = 2  # network-start dialogs with the network off that make a note: the game kept asking
# RPCS3 could not boot the game: from the command line ("Booting '<path>' with cli argument failed: reason: X")
# or from its game list ("Boot failed: reason: X, path: <path>"). Only the reason is kept, never the path.
BOOTS_SHOWN = 6  # boots listed one by one in boots=; past that, the first ones and the last
STATES_SHOWN = 6  # thread-state dumps listed in thread_states=
BOOT_FAILED = re.compile(r"^(?:Booting '.*' with cli argument failed|Boot failed): reason: (.+?)(?:, path: .*)?$")
PPU_LOADED = re.compile(r'^LLVM: Loaded module')  # a PPU code module taken from RPCS3's cache, not compiled
# RPCS3's compiler worker pools (PPUW.1.3, SPUW.4, RSX.W11, and SPU Worker 2, which precompiles SPU code): they
# log only while compiling, so their silence means there was nothing left to compile, not a stall.
COMPILER_POOL = re.compile(r'^(?:(?:PPUW|SPUW|RSX\.W)[.\d]|SPU Worker \d)')
# A hang in the syscall stats: calls that ran at least STOP_RATE per second just before, then not once
# through the end of the log (at least STOP_AFTER usage intervals).
STOP_RATE, STOP_AFTER = 1.0, 2
# A loop running at least BACKGROUND_BEFORE seconds before those calls stopped, at a pace that changes by no more
# than BACKGROUND_PACE after, is background to the stop.
BACKGROUND_BEFORE, BACKGROUND_PACE = 60, 0.25
# RPCS3's own file-system and save-data logging, the same for every game.
FS_OPEN = re.compile(r"sys_fs_open\(\): fd=(\d+), [^,]+, '([^']*)'.*?Pos/Size: [^(]*\(0x[0-9a-f]+/0x([0-9a-f]+)\)")
FS_CLOSE = re.compile(
    r"sys_fs_close\(fd=(\d+)\): [^,]+, '([^']*)'.*?Read/Written: [^(]*\(0x([0-9a-f]+)/0x([0-9a-f]+)\)"
)
# A game file the game asked for and the file system did not have. Only the game's own files count: the disc
# (or its folder copy) and installed game data, not the cache folders the game copies them to.
FS_MISSING = re.compile(
    r"'sys_fs_(?:stat|open|opendir)' failed with 0x[0-9a-fA-F]+ : CELL_ENOENT, [\u201c\"]([^\u201d\"]+)[\u201d\"]"
)
GAME_FILES = ('/dev_bdvd/', '/dev_hdd0/game/')
OPEN_AT_FATAL = 60  # seconds before the first fatal error in which a game file still open was opened
PART = re.compile(r'^(.*)\.(\d{2,3})$')  # a numbered part of a split file: name.000, name.001, ...
SAVE = re.compile(r'\s*(cellSaveData\w+)\((?:.*?dirName=[\u201c"]([^\u201d"]*))?')
MOVIE_EXT = ('.sfd', '.usm', '.pam', '.pamf', '.bik', '.mp4', '.m2v', '.avi')  # common PS3 video containers
READ_BURST = 20  # sys_fs_read calls per 10 s that count as a burst
RAM_HIGH, RAM_CLEAR = 0.95, 0.90  # share of the PC's RAM that raises and re-arms ram-high
SIGNATURES = Path(__file__).with_name('signatures.json')
PATCH_NOTES = Path(__file__).with_name('patches.json')
PATCH_LINE = re.compile(r"Applied patch \(hash='(?:[A-Z]+-)?([^']*)', description='([^']*)'")
# RPCS3's own warnings about the emulator (not syscall traces), and its notice that it stopped emulation.
WARN_CHANNELS = {'RSX', 'SYS', 'VK', 'GL', 'sys_rsx'}
WARN_NOISE = re.compile(r'ROP reads from|NOPed out due to empty regions|\(\): Mapped address')
FROZEN = 'Emulation has been frozen'
# At a stop RPCS3 cuts short each thread's wait and says how long it had waited: 'sys_semaphore_wait' aborted (34.557083s)
ABORTED = re.compile(r"^'([^']+)' aborted \((\d+(?:\.\d+)?)s\)$")
WAIT_SHOWN = 8  # threads named in each group of waits at a stop
# RPCS3 ends a failed check's message with the thread's last OS error code, whatever call set it.
OS_ERROR = re.compile(r'\((?:error|errno)=')
OS_ERROR_NOTE = (
    " (the error=/errno= part is the thread's last OS error code, which RPCS3 adds to any failed check:"
    ' it can come from an earlier, unrelated call, so it is not proof of the cause)'
)
# Guest memory the game mapped and unmapped, from RPCS3's syscall logging (the same for every game).
HEX = r'(0x[0-9a-fA-F]+)'
SHM_ALLOC = re.compile(r'^sys_mmapper_allocate_shared_memory\w*\(.*?\bsize=' + HEX)
SHM_MAP = re.compile(r'^sys_mmapper_map_shared_memory\(addr=' + HEX + ', mem_id=' + HEX)
SHM_SEARCH = re.compile(r'^sys_mmapper_search_and_map\(start_addr=0x[0-9a-fA-F]+, mem_id=' + HEX)
SHM_FOUND = re.compile(r'^sys_mmapper_search_and_map\(\): Found ' + HEX + ' address')
SHM_UNMAP = re.compile(r'^sys_mmapper_unmap_shared_memory\(addr=' + HEX)
IO_MAP = re.compile(r'^sys_rsx_context_iomap\(context_id=0x[0-9a-fA-F]+, io=' + HEX + ', ea=' + HEX + ', size=' + HEX)
IO_UNMAP = re.compile(r'^sys_rsx_context_iounmap\(context_id=0x[0-9a-fA-F]+, io=' + HEX + ', size=' + HEX)
FAULT = re.compile(r'Access violation (reading|writing) location ' + HEX)
# Thread contexts RPCS3 writes (without a log prefix) when a thread hits a fatal error.
CONTEXT_LINES = 5000
CONTEXT_HEAD = re.compile(r"^(.+)'s thread context:$")


def context_label(name):
    """A thread-context dump's thread as the log names it elsewhere: main_thread, not PPU[0x1000000] main_thread."""
    label = name.split('] ', 1)[1] if name.startswith(('PPU[', 'SPU[')) and '] ' in name else name
    return 'RSX' if label == 'rsx::thread' else label


STACK_FRAME = re.compile(r'^(?:> from )?(0x[0-9a-fA-F]+) \((?:0x[0-9a-fA-F]+\) called|sp=)')
# Offline checks for causes outside RPCS3's own code, the kind RPCS3's support bot points out: a damaged or
# incomplete game copy, missing firmware or licenses, corrupted caches or saves, a broken storage read, and tools
# that hook into RPCS3. Each is a line RPCS3 writes; the wording is ps3ctx's. (id, kind, pattern, what it means)
NOTE_LINES = [
    (
        'edat-hash',
        'game copy',
        re.compile(r'EDAT: Block at offset 0x[0-9a-fA-F]+ has invalid hash'),
        'a game data file (EDAT) failed its hash check: the game copy or its DLC is damaged (re-dump or re-download)',
    ),
    (
        'self-decrypt',
        'game copy',
        re.compile(r'SELF: Failed to (?:decrypt|load SELF)|Failed to decrypt SELF'),
        'RPCS3 could not decrypt a game executable: its license (.rap) is missing or corrupted, or the dump is '
        'encrypted or damaged',
    ),
    (
        'npdrm-verify',
        'game copy',
        re.compile(r'Failed to verify (?:sce|npd) file'),
        'a game executable failed verification: its license or the file is bad, and the PPU recompiler may crash',
    ),
    (
        'dlc-license',
        'license',
        re.compile(r"Failed to decrypt '[^']*exdata[^']*\.edat'"),
        'a DLC file could not be decrypted: its license is missing, and DLC without a license can crash the game',
    ),
    (
        'bad-format',
        'game copy',
        re.compile(r'Invalid or unsupported file format:'),
        'RPCS3 could not boot the file: the dump is encrypted or damaged',
    ),
    ('corrupt-iso', 'game copy', re.compile(r'Corrupt ISO file'), 'the ISO file is corrupted (re-dump it)'),
    (
        'iso-key',
        'game copy',
        re.compile(r'Failed to open, or missing, key file'),
        "the disc's decryption key file is missing",
    ),
    (
        'firmware',
        'firmware',
        re.compile(r'PS3 firmware is not installed|do you have the PS3 firmware installed'),
        'the PS3 firmware is missing or corrupted (install the official firmware)',
    ),
    (
        'storage-crc',
        'storage',
        re.compile(r'\(e=0x17\): file::read'),
        'Windows reported a CRC error reading a file (error 0x17): a failing drive or cable, or a damaged file',
    ),
    (
        'savestate',
        'savestate',
        re.compile(r'Booting savestate from gamelist'),
        'the game was booted from a save state, not from a clean boot',
    ),
    (
        'save-remove',
        'save data',
        re.compile(r'Failed to remove save data'),
        'RPCS3 could not remove save data: the save may be corrupted',
    ),
    (
        'hdd0-write',
        'save data',
        re.compile(r"Failed to (?:remove|install) [^']*'[^']*/dev_hdd0/[^']*' \("),
        'RPCS3 could not write trophy or save files under dev_hdd0: they may be corrupted',
    ),
]
# A save whose PARAM.SFO RPCS3 could not read (PSF channel); the game survives it and reports the save as
# failed to load. Only the save's directory name is kept, never the path.
PSF_SAVE = re.compile(r"Error loading PSF '[^']*/savedata/([^/']+)/PARAM\.SFO': (.+?)(?:\s*\(in file .*)?$")
# Fatal errors whose text names the cause: (id, kind, test on the text and the failing thread, what it means)
NOTE_FATALS = [
    (
        'obs-hook',
        'hooked tool',
        lambda t, th: 'graphics-hook64.dll' in t,
        "the crash is inside OBS's game-capture hook (graphics-hook64.dll): update or remove OBS",
    ),
    (
        'bandicam-hook',
        'hooked tool',
        lambda t, th: 'bdcamvk64.dll' in t,
        "the crash is inside Bandicam's Vulkan hook (bdcamvk64.dll): update or remove Bandicam",
    ),
    (
        'cache-null',
        'cache',
        lambda t, th: 'file is null' in t,
        'a cached file was empty ("file is null"): the {cache} cache may be corrupted (remove it in RPCS3)',
    ),
    (
        'cache-jit',
        'cache',
        lambda t, th: 'Null function' in t and 'JIT' in t,
        'a compiled function was missing ("Null function", JIT): the {cache} cache may be corrupted (remove it)',
    ),
    (
        'save-psf',
        'save data',
        lambda t, th: 'psf.cpp' in t or 'invalid map<K, T>' in t or 'savedata' in th.lower(),
        "the fatal error is in reading save data (a PARAM.SFO or a save-data thread): the game's save data is likely corrupted",
    ),
    (
        'save-segfault',
        'save data',
        lambda t, th: False,  # set in fatal_notes: a crash on the line right after a cellSaveData call
        'a segfault right after a save-data call on directory {dir}: that save may be corrupted',
    ),
]
# Where RPCS3 is installed, from the path of its compatibility database (the path itself is never shown).
INSTALL = re.compile(r'(?:Finished reading database from file|Database file not found): (.*)compat_database\.dat')
SYNC_FOLDERS = ('onedrive', 'dropbox', 'google drive', 'googledrive', 'icloud', 'icloud drive', 'mega', 'pcloud', 'box')
GPR = re.compile(r'^(r\d{1,2})\s*: (0x[0-9a-fA-F]+)(?:\s+-> "(.*)")?')
# A printed instruction: [address]  four bytes: mnemonic operands
DISASM = re.compile(r'^\[([0-9a-fA-F]{8})\]\s+(?:[0-9a-fA-F]{2} ){3}[0-9a-fA-F]{2}:\s+(\S+)\s*(.*?)\s*$')
MEM_OPERAND = re.compile(r'(-?(?:0x[0-9a-fA-F]+|\d+))\((r\d{1,2})\)')
FIFO_CMD = re.compile(r'^\[([0-9a-fA-F]{8})\] \([^)]*\)\s+(.+)$')
MAPS_SCHEMA = """CREATE TABLE IF NOT EXISTS maps(kind TEXT,base INTEGER,size INTEGER,start REAL,start_line INTEGER,
 thread TEXT,end REAL,end_line INTEGER,end_thread TEXT,mem_id TEXT,io INTEGER)"""


def human(n):
    for unit in ('B', 'KB', 'MB', 'GB'):
        if n < 1024 or unit == 'GB':
            return f'{n:.0f} {unit}' if unit == 'B' else f'{n:.1f} {unit}'
        n /= 1024


def usage_blocks(db):
    """RPCS3's PPU syscall usage lists as [gtime, first line, {call: count in the interval}, {calls listed for the
    first time}]. A list names only the calls made since the last one, with running totals, so a call missing from a
    list made no calls in that interval; a call's first listing holds its whole total so far, not one interval."""
    blocks, totals = [], {}
    sql = 'SELECT gtime,min(line),syscall,max(count) FROM counts GROUP BY gtime,syscall ORDER BY gtime'
    for gtime, line, name, count in db.execute(sql):
        if not blocks or blocks[-1][0] != gtime:
            blocks.append([gtime, line, {}, set()])
        block = blocks[-1]
        block[1] = min(block[1], line)
        previous = totals.get(name)
        if previous is None:
            block[3].add(name)
        block[2][name] = count if previous is None or count < previous else count - previous
        totals[name] = count
    return blocks


def clock(t):
    """Game time as M:SS, for spans where milliseconds say nothing."""
    t = int(t)
    return f'{t // 60}:{t % 60:02}'


def stamp(t):
    ms = round(t * 1000)
    return f'{ms // 60000}:{ms // 1000 % 60:02}.{ms % 1000:03}'


class Detector:
    def __init__(self, db, facts):
        self.db, self.facts = db, facts
        self.activity = {}
        self.alphabet = defaultdict(OrderedDict)
        self.runs = defaultdict(dict)
        self.loop_paces = []  # (start, thread, call, calls per 10 s bucket) for each kept loop
        self.call_counts = defaultdict(Counter)
        self.dns = {}
        self.sockets = {}
        self.operation = {}
        self.bursts = {}
        self.errors = {}
        self.stops = {}
        self.perf_at = None
        self.open_files = {}
        self.opened_paths = {}  # path -> (first open row, last open row)
        self.missing = {}  # game path -> first row that did not find it
        self.notes = {}  # note id -> [row, count, text, kind]
        self.compiled = {channel: Counter() for channel in COMPILES}  # channel -> {whole second: compiles}
        self.ppu_loaded = 0  # PPU code modules loaded from RPCS3's cache
        self.net_dialog = [None, 0]  # the game's first network-start dialog (asking to connect) and how many
        self.ending = dict.fromkeys(('request', 'no_react', 'exit', 'stopping', 'frozen', 'boot'))  # first row of each
        # RPCS3 logs every boot until it is closed: each earlier boot as (its SYS: Path row, the path, its ending).
        self.boots = []
        self.device_lost = []  # each row where the graphics driver lost the GPU (VK_ERROR_DEVICE_LOST)
        self.states = []  # thread-context dumps written with no fatal error: (row before them, thread names)
        self.boot = (None, None)
        self.last_save_dir = None  # (row, dirName) of the latest cellSaveData call
        self.ram_high = False
        self.sample = None
        self.history = deque()
        self.last_other = {}
        self.warns = {}
        self.last_fatal = None
        self.traced = 0  # access violations traced to a mapping (capped: some logs repeat them thousands of times)
        self.mem_size, self.pending_alloc, self.searching = {}, {}, {}
        self.shared, self.io = {}, {}
        self.maps = []
        db.execute(MAPS_SCHEMA)
        self.last_row, self.block, self.block_from = None, [], None
        self.unprefixed = {}  # line of an empty message -> what the lines after it, without a log prefix, are
        self.tty, self.tty_kept, self.tty_dropped = {}, 0, 0

    def emit(self, kind, row, summary, **fields):
        wall = self.facts.get('start')
        if wall:
            wall = (datetime.fromisoformat(wall) + timedelta(seconds=row.gtime)).isoformat(timespec='milliseconds')
        self.db.execute(
            'INSERT INTO events VALUES (?,?,?,?,?,?,?,?,?)',
            (
                kind,
                row.gtime,
                wall,
                row.thread,
                row.lr,
                row.addr,
                summary,
                json.dumps(fields, separators=(',', ':')),
                row.line,
            ),
        )

    def rate(self, row, count):
        if self.sample is None:
            self.sample = count or 0, row.gtime
            self.emit('rate', row, 'baseline', baseline=True, counter=count)
            return
        previous, when = self.sample
        current = previous if count is None else count
        self.sample = current, row.gtime
        reset = current < previous
        frames = current if reset else current - previous
        elapsed = row.gtime - when
        normalized = round(frames * 10 / elapsed, 1) if elapsed > 0 else None
        while self.history and self.history[0][0] < row.gtime - 60.5:
            self.history.popleft()
        flag = 'zero' if frames == 0 else ''
        if not flag and normalized is not None and self.history and normalized < median(v for _, v in self.history) / 2:
            flag = 'drop'
        if normalized is not None:
            self.history.append((row.gtime, normalized))
        self.emit(
            'rate',
            row,
            f'{frames} frames / {elapsed:.2f}s {flag}'.rstrip(),
            frames=frames,
            elapsed=round(elapsed, 3),
            per_10s=normalized,
            reset=reset,
            flag=flag,
        )

    def file(self, opened, end, read=None, written=None):
        """A file the game opened, as one event at the open: movies get their own type."""
        row, path, size = opened
        parts = [f'{path} ({human(size)})']
        if read:
            parts.append(f'read {human(read)}')
        if written:
            parts.append(f'wrote {human(written)}')
        parts.append(f'open {end - row.gtime:.1f} s' if end is not None else 'still open at the end of the log')
        kind = 'movie' if path.lower().endswith(MOVIE_EXT) else 'file'
        self.emit(kind, row, ', '.join(parts), path=path, size=size, read=read, written=written, end=end)

    def read_bursts(self):
        """Intervals with many sys_fs_read calls, from the syscall-stat counters (reads themselves are not logged)."""
        previous = None
        sql = "SELECT line,gtime,count FROM counts WHERE syscall='sys_fs_read' ORDER BY gtime,line"
        for line, gtime, count in list(self.db.execute(sql)):
            if previous:
                reads = count if count < previous[1] else count - previous[1]
                seconds = round(gtime - previous[0], 1)
                # A stat block can be missing when nothing was read, so judge the rate per 10 s.
                if seconds > 0 and reads * 10 / seconds >= READ_BURST:
                    row = SimpleNamespace(gtime=gtime, thread='PPU Syscall Usage Thread', lr=None, addr=None, line=line)
                    self.emit('reads', row, f'{reads} file reads in {seconds:g} s', reads=reads, seconds=seconds)
            previous = gtime, count

    def patch(self, row, digest, name):
        """An applied game patch, with what it is for when patches.json knows it."""
        notes = json.loads(PATCH_NOTES.read_text(encoding='utf-8'))
        note = next((n for n in notes if n['name'] == name and n.get('ppu', digest) == digest), None)
        if note:
            self.emit(
                'patch',
                row,
                f"patch {name} \u2014 {note['what']} | {note['status']}",
                name=name,
                **{k: v for k, v in note.items() if k != 'name'},
            )
        else:
            self.emit('patch', row, f'patch {name} \u2014 no notes for this patch in patches.json', name=name)

    def perf(self, row, cpu, ram, cores=()):
        """RPCS3's Performance Sensor samples: keep one per PERF_EVERY seconds and flag RAM near the PC's total."""
        total = self.facts.get('ram_total_mb')
        share = round(ram / total, 3) if total else None
        self.facts['ram_peak_mb'] = max(ram, self.facts.get('ram_peak_mb', 0))
        if share is not None and share >= RAM_HIGH and not self.ram_high:
            self.ram_high = True
            self.emit(
                'ram-high',
                row,
                f'RAM {ram} MB of {total} MB ({share:.0%}) in use on the PC (all programs, not RPCS3 alone)',
                ram_mb=ram,
                total_mb=total,
                share=share,
            )
        elif share is not None and share < RAM_CLEAR:
            self.ram_high = False
        if self.perf_at is None or row.gtime - self.perf_at >= PERF_EVERY:
            self.perf_at = row.gtime
            busy = sorted(cores, reverse=True)
            pinned = [c for c in busy if c >= PINNED]
            if pinned:
                load = (
                    f' ({len(pinned)} of {len(busy)} cores at {PINNED}% or more: '
                    + ', '.join(f'{c:g}%' for c in pinned[:4])
                    + ')'
                )
            elif busy:
                load = f' (busiest core {busy[0]:g}%)'
            else:
                load = ''
            text = f'CPU {cpu:g}%{load}  RAM {ram} MB' + (f' ({share:.0%} of {total} MB)' if share is not None else '')
            self.emit('perf', row, text, cpu=cpu, ram_mb=ram, share=share, cores=busy[:8], pinned=len(pinned))

    def loop(self, row, identity, name):
        key = (row.channel, name, row.lr)
        recent, runs = self.alphabet[identity], self.runs[identity]
        others = set()
        if key in recent:
            for k in reversed(recent):
                if k == key:
                    break
                others.add(k)
        run = runs.get(key)
        if run and len(run[3] | others) > 24:
            self.end_loop(key, run)
            run = None
        totals = self.call_counts[identity]
        if run is None:
            run = runs[key] = [row, row, 0, set(), dict(totals), {}, Counter()]
        totals[key] += 1
        run[1] = row
        run[2] += 1
        run[6][int(row.gtime // 10)] += 1
        run[3].update(others)
        run[5] = {k: totals[k] - run[4].get(k, 0) for k in run[3] | {key}}
        recent[key] = True
        recent.move_to_end(key)
        if len(recent) > 32:
            old, _ = recent.popitem(last=False)
            self.end_loop(old, runs.pop(old))

    def end_loop(self, key, run):
        start, end, count, vocab, _, counts, buckets = run
        if count >= 50:
            channel, name, lr = key
            self.loop_paces.append((start.gtime, start.thread, name, buckets))
            self.emit(
                'loop',
                start,
                f'{name} ×{count}',
                call=name,
                channel=channel,
                count=count,
                end=end.gtime,
                last_line=end.line,
                intervening=len(vocab),
                calls=[
                    dict(channel=c, call=n, lr=lr, count=v)
                    for (c, n, lr), v in sorted(counts.items(), key=lambda item: (-item[1], item[0][1]))
                ],
            )

    def quiet(self, identity, last, recent, buckets, until, *, through_end=False):
        if COMPILER_POOL.match(last.thread or ''):
            return
        if len(recent) < 20 or last.gtime - recent[0] > 30 or until - last.gtime < 10:
            return
        occupied = {int((last.gtime - t) // 5) for bucket in buckets for t in bucket if 0 <= last.gtime - t < 30}
        if len(occupied) < 3:
            return
        if any(key != identity and t >= last.gtime + 10 for key, t in self.last_other.items()):
            # Quiet only means no more log lines: name the last call so a polling loop that
            # simply stopped (for example a menu reading a setting) is not mistaken for a hang.
            call = CALL.match(last.text)
            summary = 'thread went quiet through end of log' if through_end else 'thread went quiet'
            if call:
                summary += f' after {call[1]}'
            if through_end:
                summary += ' (no more log lines; not proof it hung)'
            self.emit(
                'quiet',
                last,
                summary,
                end=until,
                last_call=call[1] if call else None,
                last_channel=last.channel,
                last_message=last.text,
                seconds=round(until - last.gtime, 3),
                through_end=through_end,
            )

    def finish_socket(self, sock, row, result, evidence=None):
        item = self.sockets.pop(sock, None)
        if not item:
            return
        start, ip, port, pending = item
        elapsed = round(max(0, row.gtime - start.gtime), 6)
        self.emit(
            'connect',
            start,
            f'{ip}:{port} {result} ({elapsed:.3f}s)',
            socket=sock,
            peer=ip,
            port=port,
            outcome=result,
            einprogress=pending,
            end=row.gtime,
            seconds=elapsed,
            evidence=evidence,
        )

    def burst(self, identity):
        if identity in self.bursts:
            start, end, sockets = self.bursts.pop(identity)
            if len(sockets) >= 4:
                unique = list(dict.fromkeys(sockets))
                self.emit('teardown', start, 'shutdown/close burst', sockets=unique, count=len(sockets), end=end)

    def network(self, row, identity):
        msg = row.text
        if row.channel == 'DnsHook':
            if msg.startswith('DNS query for '):
                host = msg.split()[-1]
                old = self.dns.pop((identity, host), None)
                if old:
                    self.emit('dns', old, host + ' unresolved', host=host, resolved=False)
                self.dns[identity, host] = row
            elif msg.startswith('Solving ') and len(words := msg.split()) >= 4:
                host = words[1]
                old = self.dns.get((identity, host))
                if old and 0 <= row.gtime - old.gtime <= 0.001:
                    del self.dns[identity, host]
                    self.emit('dns', old, host + ' resolved', host=host, resolved=True)
            return
        if not (row.channel.startswith('sys_net') or row.channel == 'SYS'):
            return
        op = SOCKET.match(msg)
        if op:
            action, sock = op[1], int(op[2])
            self.operation[identity] = (action, sock)
            if action == 'connect' and sock in self.sockets:
                self.finish_socket(sock, row, 'unknown')
            if action in ('shutdown', 'close'):
                if identity in self.bursts and row.gtime - self.bursts[identity][0].gtime > 0.010:
                    self.burst(identity)
                burst = self.bursts.setdefault(identity, [row, row.gtime, []])
                burst[1] = row.gtime
                burst[2].append(sock)
                if action == 'close':
                    self.finish_socket(sock, row, 'no answer', 'close without observed data')
            return
        action, sock = self.operation.get(identity, ('', None))
        if action == 'connect' and (attempt := ATTEMPT.match(msg)):
            self.sockets[sock] = [row, attempt[1].strip('[]'), int(attempt[2]), False]
        elif sock in self.sockets:
            if action == 'connect' and self.sockets[sock][2] == 53 and 'using DNS' in msg:
                self.finish_socket(sock, row, 'dns-hook')
            elif 'ENOTCONN' in msg and action == 'shutdown':
                self.finish_socket(sock, row, 'no answer', 'ENOTCONN')
            elif 'EINPROGRESS' in msg and action == 'connect':
                self.sockets[sock][3] = True
            elif (
                action == 'connect'
                and re.search(r'(?:connect.*success|connected successfully)', msg, re.I)
                or action.startswith(('recv', 'send'))
                and re.search(r'(?:received|sent|returned)\s+[1-9]\d*', msg, re.I)
            ):
                pending = self.sockets[sock][3]
                self.finish_socket(sock, row, 'EINPROGRESS then success' if pending else 'success')

    def fatal_place(self, row, place):
        """Join a fatal error to its place (file, function, OS error), which RPCS3 logs on the next line."""
        whole = row._replace(text=f'{row.text} {place}'.strip())
        for state in self.errors.values():
            if state[0] is row:
                state[0] = whole
        if self.last_fatal is row:
            self.last_fatal = whole
        return whole

    def block_line(self, n, line):
        """Collect lines without a log prefix that follow a log line (RPCS3's thread-context dumps)."""
        if self.last_row is not None and len(self.block) < CONTEXT_LINES:
            if not self.block:
                self.block_from = self.last_row
            self.block.append((n, line))

    def end_block(self, row):
        """A prefixed line ends the block. Thread contexts written just before a fatal error are its crash state."""
        block, start = self.block, self.block_from
        self.block, self.last_row = [], row
        fatal = bool(block) and row.level == 'F' and row.gtime - start.gtime <= 1
        if block and start.text == '':
            self.describe_block(start, row, block, fatal)
        if block and start.channel == 'SYS' and start.text.startswith(kernel.HEAD):
            self.kernel_dump(start, block)
        if not fatal and not any(CONTEXT_HEAD.match(line) for _, line in block):
            return
        sections, name = {}, None
        for n, line in block:
            if m := CONTEXT_HEAD.match(line):
                name = m[1].strip()
                sections.setdefault(name, []).append((n, line))
            elif name:
                sections[name].append((n, line))
        for name, lines in sections.items():
            self.context(start, row if fatal else None, name, lines)
        if not fatal and sections:
            self.states.append((start, [context_label(n) for n in sections]))

    def kernel_dump(self, start, block):
        """RPCS3's Kernel Explorer "Log All": the kernel's threads and sync objects, who holds and who waits."""
        dump = kernel.parse(block)
        if not dump['threads']:
            return
        kept = [o for o in dump['objects'] if o['waiters'] or o['owner'] or o['owner_text'] not in (None, '00', 'free')]
        self.emit(
            'kernel',
            start,
            kernel.summary(dump),
            title=start.text[len(kernel.HEAD) :],
            last_line=dump['last_line'],
            sections=dump['sections'],
            threads=dump['threads'],
            spu=dump['spu'],
            objects=kept,
            cycles=dump['cycles'],
            blocked=dump['blocked'],
        )

    def describe_block(self, start, row, block, fatal):
        """Say what follows an empty message line, so a timeline of raw lines does not show it blank."""
        span = f'lines {start.line + 1}–{row.line - 1}'
        names = list(dict.fromkeys(context_label(m[1].strip()) for _, s in block if (m := CONTEXT_HEAD.match(s))))
        who = ', '.join(names[:4]) + (f' and {len(names) - 4} more' if len(names) > 4 else '')
        if names and fatal:
            text = f'(thread-context dump for {who} at the fatal error: {span}; timeline types ["context"] reads it)'
        elif names:
            text = f'(thread-context dump for {who}, with no fatal error: {span}; timeline types ["context"] reads it)'
        elif any(s.strip() == 'Accumulated RPCS3 TTY:' for _, s in block):
            text = f"(RPCS3's copy of the game's TTY output: {span})"
        else:
            text = f'(the message continues without a log prefix: {span})'
        self.unprefixed[start.line] = text

    def context(self, start, fatal, name, lines):
        text = [line for _, line in lines]
        state = next((s.split('State:', 1)[1].strip() for s in text if 'State:' in s), None)
        func = next((s.split(':', 1)[1].strip() for s in text if s.startswith('In function:')), None)
        # The RSX "call stack" is the FIFO command position, not guest code: keep it out of the PPU stack.
        stack = [int(m[1], 16) for s in text if (m := STACK_FRAME.match(s))] if not name.startswith('rsx') else []
        fifo = [s.removeprefix('FIFO: ') for s in text if s.startswith('FIFO: ')]
        commands = [(int(m[1], 16), m[2].strip()) for s in text if (m := FIFO_CMD.match(s))]
        label = context_label(name)
        if fatal is None:
            parts = [
                f"{label}'s state at {stamp(start.gtime)}, written with no fatal error (where the thread was then, "
                f'not a crash state): {state}'
            ]
        elif label == fatal.thread:
            parts = [f"{label}'s state at its own fatal error: {state}"]
        else:
            parts = [f"{label}'s state when {fatal.thread} hit the fatal error: {state}"]
        if func:
            parts.append(f'in {func}')
        if fatal is not None and label != fatal.thread:
            # Only the thread that failed is tied to the error; the others are where they happened to be.
            parts.append(f'the log does not say what it waits on, so this alone does not tie it to {fatal.thread}')
        if stack:
            parts.append('call stack ' + ' < '.join(hex(a) for a in stack[:8]) + (' < ...' if len(stack) > 8 else ''))
        get = None
        for item in fifo:
            if m := re.search(r'GET=(0x[0-9a-fA-F]+)', item):
                get = int(m[1], 16)
        if fifo:
            parts.append('FIFO ' + fifo[0])
        last = [c for c in commands if get is None or c[0] <= get][-6:]
        if last:
            parts.append('last commands: ' + ' | '.join(f'[{a:08x}] {c}' for a, c in last))
        registers, texts, code, candidates = {}, {}, [], []
        for s in text:
            if m := GPR.match(s):
                registers[m[1]] = int(m[2], 16)
                if m[3]:
                    texts.setdefault(m[3], []).append(m[1])
            elif m := DISASM.match(s):
                code.append((int(m[1], 16), m[2], m[3]))
        if fatal is None and code:
            # Where the thread was: RPCS3 prints the code around the CTR or the CIA (a polling loop reads as one).
            marks = {m[1]: int(m[2], 16) for s in text if (m := re.match(r'^(CIA|CTR): (0x[0-9a-fA-F]+)$', s.strip()))}
            anchor = next(
                (marks[k] for k in ('CTR', 'CIA') if k in marks and code[0][0] <= marks[k] <= code[-1][0]), code[0][0]
            )
            near = [c for c in code if c[0] >= anchor][:8]
            named = next((k for k in ('CTR', 'CIA') if marks.get(k) == anchor), None)
            parts.append(
                f'instructions RPCS3 printed from {anchor:#x}' + (f' (its {named})' if named else '') + ': '
                + ' | '.join(f'{a:#x} {op} {operands}'.rstrip() for a, op, operands in near)
            )
        fault = FAULT.search(fatal.text) if fatal is not None and label == fatal.thread else None
        if fault and code:
            target = int(fault[2], 16)
            for address, op, operands in code:
                operand = MEM_OPERAND.search(operands)
                if not operand or not op.startswith(('l', 'st')) or operand[2] not in registers:
                    continue
                displacement = int(operand[1], 0)
                if (registers[operand[2]] + displacement) & 0xFFFFFFFF == target:
                    candidates.append(
                        f'{op} {operands} at {address:#x} ({operand[2]}={registers[operand[2]]:#x} plus {operand[1]})'
                    )
            shown = f'{code[0][0]:#x}-{code[-1][0]:#x}'
            if candidates:
                parts.append(
                    f'the fault address {target:#x} is what {"; or ".join(candidates)} reads or writes, among the '
                    f'instructions RPCS3 printed ({shown}); the PC RPCS3 gives ({stack[0]:#x}) can be the return '
                    'point of a call with the LLVM recompiler, so this instruction is the likely fault, not a proven one'
                    if stack
                    else f'the fault address {target:#x} is what {"; or ".join(candidates)} reads or writes, among the '
                    f'instructions RPCS3 printed ({shown})'
                )
            else:
                parts.append(f'no instruction RPCS3 printed ({shown}) reads or writes {target:#x} from these registers')
            if target < 0x10000:
                parts.append(
                    f'an address as low as {target:#x} is never mapped: the game read through a value that was '
                    'not a valid pointer (null, unset or overwritten), plus an offset'
                )
        if fatal is not None and label == fatal.thread and texts:
            parts.append(
                'registers pointing at text: '
                + ', '.join(f'{"/".join(regs)} -> "{t[:60]}"' for t, regs in list(texts.items())[:4])
            )
        row = SimpleNamespace(
            gtime=start.gtime, thread=label, lr=None, addr=stack[0] if stack else None, line=lines[0][0]
        )
        self.emit(
            'context',
            row,
            '; '.join(parts),
            name=name,
            state=state,
            function=func,
            stack=[hex(a) for a in stack],
            fifo=fifo,
            commands=[f'[{a:08x}] {c}' for a, c in last],
            fatal_line=fatal.line if fatal is not None else None,
            registers={k: hex(v) for k, v in registers.items()},
            code=[f'[{a:08x}] {op} {operands}'.rstrip() for a, op, operands in code],
            fault_candidates=candidates,
        )

    def close_map(self, kind, base, size, start, thread, row, mem_id=None, io=None):
        self.maps.append(
            (
                kind,
                base,
                size,
                start.gtime,
                start.line,
                thread,
                row and row.gtime,
                row and row.line,
                row and row.thread,
                mem_id,
                io,
            )
        )

    def memory(self, row, identity, msg):
        """Track shared memory and RSX I/O mappings so a fault address can be traced to who unmapped it."""
        if m := SHM_ALLOC.match(msg):
            self.pending_alloc[identity] = int(m[1], 16)
        elif (m := SHM_MAP.match(msg)) or (m := SHM_FOUND.match(msg)):
            if m.re is SHM_MAP:
                base, mem_id = int(m[1], 16), m[2].lower()
            else:
                base, mem_id = int(m[1], 16), self.searching.pop(identity, None)
            # The size is logged at allocation; the map that follows on the same thread uses that block.
            size = self.mem_size.get(mem_id) or self.pending_alloc.pop(identity, None)
            if mem_id and size:
                self.mem_size[mem_id] = size
            if base in self.shared:  # mapped again without a logged unmap: the old mapping ends here
                old_size, old_start, old_thread, old_id = self.shared.pop(base)
                self.close_map('shared', base, old_size, old_start, old_thread, row, old_id)
            self.shared[base] = (size, row, row.thread, mem_id)
        elif m := SHM_SEARCH.match(msg):
            self.searching[identity] = m[1].lower()
        elif m := SHM_UNMAP.match(msg):
            base = int(m[1], 16)
            if base in self.shared:
                size, start, thread, mem_id = self.shared.pop(base)
                self.close_map('shared', base, size, start, thread, row, mem_id)
        elif m := IO_MAP.match(msg):
            io, ea, size = (int(v, 16) for v in m.groups())
            self.io[io] = (ea, size, row, row.thread)
        elif m := IO_UNMAP.match(msg):
            io, size = int(m[1], 16), int(m[2], 16)
            for start in [k for k in self.io if io <= k < io + size]:
                ea, length, first, thread = self.io.pop(start)
                self.close_map('rsx-io', ea, length, first, thread, row, io=start)

    def trace_fault(self, row):
        """Say which logged mapping held a faulting guest address, and whether it was gone by then."""
        m = FAULT.search(row.text)
        if not m:
            return
        addr, t = int(m[2], 16), row.gtime
        # Called when the fault is logged, so every mapping known so far is either closed or still live.
        maps = list(self.maps)
        maps += [
            ('shared', b, s, r.gtime, r.line, th, None, None, None, i, None) for b, (s, r, th, i) in self.shared.items()
        ]
        maps += [
            ('rsx-io', ea, s, r.gtime, r.line, th, None, None, None, None, io) for io, (ea, s, r, th) in self.io.items()
        ]
        found = {}  # the latest mapping of each kind that covered the address
        for kind, base, size, start, start_line, thread, end, end_line, end_thread, mem_id, io in maps:
            if size and base <= addr < base + size and (kind not in found or start > found[kind][3]):
                found[kind] = (kind, base, size, start, thread, end, end_thread, mem_id, io, start_line, end_line)
        parts = []
        for kind in ('shared', 'rsx-io'):
            if kind not in found:
                continue
            _, base, size, start, thread, end, end_thread, mem_id, io, start_line, end_line = found[kind]
            what = (
                f'shared memory {base:#x}-{base + size - 1:#x} ({human(size)})'
                if kind == 'shared'
                else f'RSX I/O map {base:#x}-{base + size - 1:#x}'
            )
            if end is not None and end <= t:
                parts.append(
                    f'{what} unmapped at {stamp(end)} (line {end_line}) by {end_thread}, {t - end:.1f} s before'
                    f' (mapped {stamp(start)}, line {start_line})'
                )
            else:
                parts.append(f'{what} mapped at {stamp(start)} (line {start_line}) by {thread}, still mapped')
        if parts:
            text = f'{m[2]} was in ' + '; in '.join(parts)
        else:
            text = f'No shared-memory or RSX I/O mapping logged in this run covers {m[2]}'
        gone = bool(found) and all(f[5] is not None for f in found.values())
        self.emit('mem', row, text, address=m[2], access=m[1], unmapped=gone, maps=len(found))

    def consume(self, row):
        identity = (row.kind, row.tid, row.thread)
        if row.thread:
            last, recent, buckets = self.activity.get(identity, (None, None, None))
            if last is None:
                recent = deque(maxlen=20)
                buckets = deque(maxlen=31)
            else:
                self.quiet(identity, last, recent, buckets, row.gtime)
            recent.append(row.gtime)
            # A one-second bucket spans at most two five-second slices.
            # Its endpoints preserve both without storing every log timestamp.
            if buckets and int(buckets[-1][0]) == int(row.gtime):
                buckets[-1] = (buckets[-1][0], row.gtime)
            else:
                buckets.append((row.gtime, row.gtime))
            self.activity[identity] = row, recent, buckets
            self.last_other[identity] = max(row.gtime, self.last_other.get(identity, 0))
        msg = row.text
        if row.channel in COMPILES and COMPILES[row.channel][0].match(msg):
            self.compiled[row.channel][int(row.gtime)] += 1
        elif row.channel == 'PPU' and PPU_LOADED.match(msg):
            self.ppu_loaded += 1
        if row.thread and (call := CALL.match(msg)):
            self.loop(row, identity, call[1])
        self.network(row, identity)
        if msg.startswith('Stat:'):
            stat = re.match(r"Stat: '([^']+)' (.*?) \[x(\d+)\]$", msg)
            if stat:
                self.emit('stat', row, stat[1], syscall=stat[1], result=stat[2], count=int(stat[3]))
        if row.channel == 'sys_fs' and (opened := FS_OPEN.search(msg)):
            self.open_files[opened[1]] = (row, opened[2], int(opened[3], 16))
            first = self.opened_paths.get(opened[2], (row,))[0]
            self.opened_paths[opened[2]] = (first, row)
        elif row.channel == 'sys_fs' and (gone := FS_MISSING.search(msg)) and gone[1].startswith(GAME_FILES):
            self.missing.setdefault(gone[1], row)
        elif row.channel == 'sys_fs' and (closed := FS_CLOSE.search(msg)):
            opened = self.open_files.pop(closed[1], None)
            if opened and opened[1] == closed[2]:
                self.file(opened, row.gtime, int(closed[3], 16), int(closed[4], 16))
        for note, kind, pattern, text in NOTE_LINES:
            if pattern.search(msg):
                self.note(note, kind, row, text)
        if row.channel == 'cellNetCtl' and msg.startswith('cellNetCtlNetStartDialogLoadAsync('):
            self.net_dialog[0] = self.net_dialog[0] or row
            self.net_dialog[1] += 1
        if row.channel == 'PSF' and (bad := PSF_SAVE.search(msg)):
            self.note(
                'save-param',
                'save data',
                row,
                f"the save {bad[1]} could not be read (its PARAM.SFO: {bad[2]}): that save is corrupted, and the "
                'game reports it failed to load or goes on without it (back it up, then delete it in RPCS3\'s Save '
                'Data Manager)',
            )
        if (install := INSTALL.search(msg)) and 'install' not in self.facts:
            self.install(row, install[1])
        if row.channel == 'cellSaveData' and (save := SAVE.match(msg)):
            if save[2]:
                self.last_save_dir = (row, save[2])
            where = f' {save[2]}' if save[2] else ''
            self.emit('save', row, f'{save[1]}{where}', call=save[1], dir=save[2])
        if row.channel == 'PAT' and (applied := PATCH_LINE.search(msg)):
            self.patch(row, applied[1], applied[2])
        if row.channel == 'PERF' and (perf := PERF.search(msg)):
            cores = CORES.search(msg)
            cores = [float(c) for c in re.findall(r'([\d.]+)%', cores[1])] if cores else []
            self.perf(row, float(perf[1]), int(perf[2]), cores)
        if row.channel == 'sys_tty' and (tty := TTY.match(msg)):
            self.console(row, tty[1])
        if row.channel in ('sys_mmapper', 'sys_rsx'):
            self.memory(row, identity, msg)
        if FROZEN in msg:
            fatal = self.last_fatal
            if fatal:
                text = f'RPCS3 stopped emulation itself, {row.gtime - fatal.gtime:.3f} s after a fatal error on {fatal.thread}: {fatal.text}'
                if OS_ERROR.search(fatal.text):
                    text += OS_ERROR_NOTE
            else:
                text = 'RPCS3 stopped emulation itself (no fatal error logged before it)'
            self.emit('frozen', row, text, after=fatal.line if fatal else None)
        elif row.level == 'W' and row.channel in WARN_CHANNELS and not CALL.match(msg) and not WARN_NOISE.search(msg):
            norm = re.sub(r'0x[0-9a-fA-F]+|\d+', '<n>', msg)
            state = self.warns.setdefault((row.channel, norm), [row, 0, row.gtime])
            state[1] += 1
            state[2] = row.gtime
        if row.level == 'F':
            if self.last_fatal is None:
                self.open_at_fatal(row)
            self.last_fatal = row
        if row.level == 'F':
            self.fatal_notes(row)
        if row.level in ('F', 'E') and self.traced < 20 and 'Access violation' in msg:
            self.traced += 1
            self.trace_fault(row)
        if row.channel == 'SPU' and (stop := STOP.match(msg)):
            # An SPU stop the emulator could not handle itself (RPCS3 logs it as a warning).
            key = (identity, int(stop[1], 16), row.addr)
            state = self.stops.setdefault(key, [row, 0, row.gtime])
            state[1] += 1
            state[2] = row.gtime
        low = msg.lower()
        if 'vulkan device lost' in low or ('rsx::thread' in low and 'too sleepy' in low):
            text = msg
            if self.ending['stopping'] and 'too sleepy' in low:
                text += (
                    ' (while RPCS3 was stopping emulation; normal stops show such waits too, so it does not show the '
                    'thread was stuck)'
                )
            self.emit('gpu', row, text, what='device-lost' if 'device lost' in low else 'rsx-sleepy')
        if row.level in ('E', 'F') and ('device lost' in low or 'vk_error_device_lost' in low):
            self.device_lost.append((row, len(self.boots) + 1))
        self.track_ending(row, msg, low)
        self.track_abort(row, msg)
        if any(
            s in low
            for s in (
                'requesting game to exit',
                'did not react to the exit request',
                'process quit',
                'process finished',
                'process exited',
                'sys_process_exit(',
            )
        ):
            self.emit('exit', row, msg)
        if row.level == 'F' or (row.level == 'E' and not NOISE.search(row.channel + ': ' + msg)):
            norm = re.sub(r'\s*\[(?:x)?\d+\]\s*$', '', msg)
            norm = re.sub(r'0x[0-9a-fA-F]+', '<hex>', norm)
            signature = (identity, row.channel, norm, row.level)
            state = self.errors.get(signature)
            if state is None:
                state = self.errors[signature] = [row, 0, row.gtime]
            state[1] += 1
            state[2] = row.gtime

    def note(self, note, kind, row, text):
        state = self.notes.get(note)
        if state:
            state[1] += 1
        else:
            self.notes[note] = [row, 1, text, kind]

    def network_off(self):
        """The game asked the system to connect (its network-start dialog) while RPCS3's network was off."""
        row, count = self.net_dialog
        settings = {k.lower(): v for k, v in self.facts.items() if isinstance(v, str)}
        internet = settings.get('internet enabled') or settings.get('network status')
        psn = settings.get('psn status')
        if not row or 'Disconnected' not in (internet, psn):
            return
        shown = ', '.join(f'{name} {value}' for name, value in (('Internet enabled:', internet), ('PSN status:', psn)) if value)
        if count < NET_RETRIES:
            # Many games offer to connect once (an online menu, a sign-in prompt) and go on offline.
            self.facts['network'] = (
                f'the game asked once to connect to the network (PSN), at {stamp(row.gtime)} [line {row.line}], while '
                f"RPCS3's network is off ({shown}); it did not ask again, so it likely went on offline"
            )
            return
        text = (
            f'the game asked to connect to the network (PSN) {count} times, first at {stamp(row.gtime)} '
            f"[line {row.line}], but RPCS3's network is off ({shown}): the game cannot sign in to PSN, so whatever "
            "needs it stops there (Configuration > Network turns the network and RPCN, RPCS3's PSN server, on; "
            'servers the game needs that RPCN does not provide may be gone). The log shows the requests, not what the '
            'player pressed or saw on screen when the game made them'
        )
        self.facts['network'] = (
            f"the game asked {count} times to connect to the network (PSN) while RPCS3's network is off ({shown}); "
            'see checks='
        )
        self.notes['network-off'] = [row, 1, text, 'network']

    def open_at_fatal(self, row):
        """The last game files the game opened shortly before the first fatal error, open or already closed: what it
        was loading when it failed (a file the issue reports name, or one to check for damage)."""
        still_open = {path: size for _, path, size in self.open_files.values()}
        recent = sorted(
            ((last, path) for path, (_, last) in self.opened_paths.items()
             if path.startswith(GAME_FILES) and row.gtime - last.gtime <= OPEN_AT_FATAL),
            key=lambda opened: opened[0].line,
            reverse=True,
        )[:3]
        if recent:
            self.facts['open_at_fatal'] = '; '.join(
                f'{path} (opened {row.gtime - at.gtime:.1f} s before, '
                + (f'still open, {human(still_open[path])}' if path in still_open else 'closed again')
                + f') [line {at.line}]'
                for at, path in recent
            )

    def fatal_notes(self, row):
        """Causes a fatal error's own text names (a hooked tool, an empty cache file, a bad PARAM.SFO)."""
        thread = row.thread or ''
        cache = 'shader' if thread.startswith('rsx') or thread == 'RSX' else 'SPU' if row.kind == 'SPU' else 'PPU'
        for note, kind, test, text in NOTE_FATALS:
            if test(row.text, thread):
                self.note(note, kind, row, text.format(cache=cache))
        save = self.last_save_dir
        crash = 'Segfault' in row.text or 'Access violation' in row.text or not row.text.strip(' :')
        if crash and save and 0 < row.line - save[0].line <= 2:
            self.note('save-segfault', 'save data', row, NOTE_FATALS[-1][3].format(dir=save[1]))

    def install(self, row, folder):
        """Where RPCS3 runs from, as categories only: the folder path names the user, so it is never shown."""
        folder = folder.replace('\\', '/').rstrip('/')
        if folder.lower().endswith('/guiconfigs'):
            folder = folder[: -len('/guiconfigs')].rstrip('/')
        parts = [p for p in folder.split('/') if p]
        lower = [p.lower() for p in parts]
        found = []
        if any(p in ('program files', 'program files (x86)') for p in lower):
            found.append('RPCS3 is under Program Files, whose permissions get in the way: move it to its own folder')
        if len(parts) == 1 and parts[0].endswith(':'):
            found.append("RPCS3 is in a drive's root folder: put it in a folder of its own")
        sync = next((p for p in parts if p.lower() in SYNC_FOLDERS or p.lower().endswith('sync') or p.startswith('OneDrive - ')), None)
        if sync:
            found.append(f'RPCS3 is in a file-sync folder ({sync}), which can lose or change its files')
        if any(p.startswith('Rar$') for p in parts):
            found.append('RPCS3 runs from inside a WinRAR archive: extract all its files first')
        self.facts['install'] = '; '.join(found) if found else 'no problem with where RPCS3 is installed'
        for text in found:
            self.note('install', 'install folder', row, text)

    def console(self, row, text):
        """The game's own console output. One event per burst of the same message from one thread."""
        key = (row.thread, re.sub(r'\d+', '<n>', text))
        state = self.tty.get(key)
        if state and row.gtime - state[2] <= TTY_GAP:
            state[1] += 1
            state[2] = row.gtime
            return
        if state:
            self.end_console(state)
        self.tty[key] = [row, 1, row.gtime, text]

    def end_console(self, state):
        row, count, end, text = state
        if self.tty_kept >= TTY_EVENTS:
            self.tty_dropped += 1
            return
        self.tty_kept += 1
        self.emit('tty', row, text, count=count, end=end)

    def frames_trusted(self):
        """Frames come from sys_rsx_context_attribute. The counter counts frames only in a game that flips through
        it steadily: FRAME_TRUST or more calls per 10 s in at least FRAME_STEADY intervals (in a shorter log, every
        interval but the last, which may be the freeze), and in at least half the intervals from the first such interval to the last. A game that
        draws another way calls it only in load bursts, so its zero counts mean 'unknown', not 'no frames'.
        Zeros after the last steady interval (a real freeze) do not count against the counter."""
        sql = (
            "SELECT json_extract(fields,'$.per_10s') FROM events WHERE type='rate' "
            "AND json_extract(fields,'$.baseline') IS NULL ORDER BY gtime, line"
        )
        values = [v for (v,) in self.db.execute(sql) if v is not None]
        if not values:
            return
        hits = [i for i, v in enumerate(values) if v >= FRAME_TRUST]
        if len(hits) >= min(FRAME_STEADY, max(1, len(values) - 1)) and 2 * len(hits) >= hits[-1] - hits[0] + 1:
            return
        peak = max(values)
        if not hits:
            why = f'never reached {FRAME_TRUST} calls per 10 s (peak {peak:g})'
        else:
            why = (
                f'reached {FRAME_TRUST} calls per 10 s in only {len(hits)} of {len(values)} intervals, '
                f'in bursts (peak {peak:g})'
            )
        shaders = self.compiled['RSX']
        if shaders:
            drew = (
                'so this game presents its frames another way and the log cannot count them (RSX compiled '
                f'{sum(shaders.values())} shaders for it, the last at {clock(max(shaders))}, so it drew at least until then)'
            )
        else:
            drew = 'so this game does not present frames through it or never rendered'
        note = f'unknown: sys_rsx_context_attribute, the frame counter, {why}, {drew}'
        self.facts['frames'] = note
        self.db.execute(
            "UPDATE events SET summary=printf('frames unknown / %.2fs (counter does not track frames in this game)', "
            "json_extract(fields,'$.elapsed')), fields=json_set(fields,'$.frames',NULL,'$.flag','','$.counter','unverified') "
            "WHERE type='rate' AND json_extract(fields,'$.baseline') IS NULL"
        )

    def track_ending(self, row, msg, low):
        """The lines that say how emulation ended: the player's stop, the game's own exit, RPCS3 freezing it."""
        if row.channel in ('SYS', 'LDR') and msg.startswith('Path: '):  # LDR in builds before 2020
            # A new boot: RPCS3 logs the path of everything it boots, the game or its own firmware folder. One boot can
            # log more than one path (the disc folder, then its EBOOT); a boot ends with its stop or exit.
            if any(self.ending.values()):
                self.boots.append((*self.boot, self.ending))
                self.ending = dict.fromkeys(self.ending)
                self.boot = (row, msg[6:].strip())
            else:
                self.boot = (self.boot[0] or row, msg[6:].strip())
            return
        if BOOT_FAILED.match(msg):
            kind = 'boot'
        elif row.channel == 'SYS' and msg.startswith('Requesting game to exit'):
            kind = 'request'
        elif 'did not react to the exit request' in low:
            kind = 'no_react'
        elif row.channel == 'sys_process' and msg.startswith(('_sys_process_exit(', 'sys_process_exit(')):
            kind = 'exit'
        elif row.channel == 'SYS' and msg.startswith('Stopping emulator'):
            kind = 'stopping'
        elif FROZEN in msg:
            kind = 'frozen'
        else:
            return
        if self.ending[kind] is None:
            self.ending[kind] = row

    def track_abort(self, row, msg):
        """Each wait RPCS3 cut short while stopping emulation: the thread, its call, how long it had waited, where."""
        stop = self.ending['stopping']
        if stop is None or row.gtime - stop.gtime > 5 or not (m := ABORTED.match(msg)) or not row.thread:
            return
        where = f'{row.library}: {row.addr:#x}' if row.library and row.addr is not None else (
            f'{row.addr:#x}' if row.addr is not None else None
        )
        waits = self.ending.get('aborted') or []
        waits.append((row, m[1], float(m[2]), where))
        self.ending['aborted'] = waits

    def waits_at_stop(self, since, ending):
        """When RPCS3 stopped the game: the threads that had blocked at the same moment (the freeze, when the game
        hung), and the game's threads that were not waiting long (still running, as a polling loop would)."""
        waits = ending.get('aborted') or []
        fall = self.frame_fall(since, ending)
        # Only once the picture had stopped: then the waits that began after the last interval at the normal frame rate
        # are the freeze. Threads that sat idle since the game started (a healthy game has many) are left out.
        # When RPCS3 froze emulation on an error, every thread stopped there: fatal= is the account, not these waits.
        if ending['frozen'] or fall is None or fall[1] >= fall[0] / 2:
            return ''
        if not waits:
            return self.rsx_before_stop(since, ending, None)
        long = [(row.gtime - secs, row, call, secs, where) for row, call, secs, where in waits if secs >= 1]
        long = [w for w in long if w[0] >= fall[3]]
        group = []
        for start, *_ in long:
            members = [w for w in long if start <= w[0] <= start + 1]
            if len(members) >= len(group):
                group = members
        text = ''
        if len(group) >= 3:
            group.sort(key=lambda w: w[0])
            named = [f'{row.thread} ({call}, {secs:.1f} s)' for _, row, call, secs, _ in group[:WAIT_SHOWN]]
            more = len(group) - WAIT_SHOWN
            span = f'{stamp(group[0][0])}' + (f'–{stamp(group[-1][0])}' if group[-1][0] - group[0][0] >= 0.01 else '')
            text += (
                f'. When RPCS3 stopped it, {len(group)} threads had been waiting since {span}, within a second of each '
                f'other (RPCS3 gives each wait\'s length as it cuts it short, lines {group[0][1].line}–'
                f'{max(w[1].line for w in group)}): ' + ', '.join(named) + (f' and {more} more' if more > 0 else '')
                + '. Threads that blocked together at one moment mark when the game stopped making progress'
            )
        busy = [
            f'{row.thread} ({call}{", at " + where if where else ""})'
            for row, call, secs, where in waits
            if secs < 1 and not row.thread.startswith(('vjob', 'SPURS', '_')) and call != 'MFC Events read'
        ]
        if busy and text:
            text += (
                f'; not waiting long then (running, or a short sleep in a loop): '
                + ', '.join(busy[:WAIT_SHOWN]) + (f' and {len(busy) - WAIT_SHOWN} more' if len(busy) > WAIT_SHOWN else '')
            )
        return text + self.rsx_before_stop(since, ending, (group[0][0], group[-1][0]) if len(group) >= 3 else None)

    def rsx_before_stop(self, since, ending, blocked):
        """RSX, RPCS3's graphics thread, going silent at a freeze: when it had logged steadily (a warning every frame,
        say) and stopped well before the stop, its last line is when the graphics side stopped, set against the
        threads that blocked. Called only when the frames had fallen before the stop."""
        stop = ending['request'] or ending['stopping']
        rows = self.db.execute(
            "SELECT gtime,line FROM raw WHERE (thread='RSX' OR thread LIKE 'rsx%') AND gtime>? AND gtime<=? ORDER BY gtime",
            (since, stop.gtime),
        ).fetchall()
        if not rows:
            return ''
        last, line = rows[-1]
        recent = [t for t, _ in rows if t >= last - 10]
        steady = len(recent) >= 50 and len({int(t) for t in recent}) >= 8
        if not steady or stop.gtime - last < 5:
            return ''
        text = (
            f'. RSX, the graphics thread, had logged steadily ({len(recent)} lines in the 10 s before) and logged '
            f'nothing after {stamp(last)} [line {line}], {stop.gtime - last:.0f} s before the stop'
        )
        if blocked and blocked[0] - 1 <= last <= blocked[1] + 1:
            return text + (
                ', at the moment the threads above blocked: the graphics side stopped with the game. A game waits on '
                'RSX every frame, so a freeze where RSX goes silent with the game\'s threads points to the graphics '
                'emulation (RSX) first. The log alone does not say which side waited on which: the game no longer sending '
                'frames and RSX no longer answering both fit, so neither is ruled out; a Kernel Explorer dump taken '
                'while frozen, or an issue for this game about an RSX hang, tells them apart'
            )
        if blocked and last < blocked[0] - 1:
            return text + (
                ', before the threads above blocked: the graphics side stopped first, so RSX (the graphics emulation) '
                'is the first place to look'
            )
        if blocked:
            return text + ', after the threads above blocked'
        return text + ' with the picture: the graphics side stopped. RSX (the graphics emulation) is the first place to look'

    def ended(self, last):
        """How the run ended, so a run that ended normally is not read as a freeze, and the reverse. A log with more
        than one boot says how each ended (boots=), and ended= is the last boot of the game."""
        boots = self.boots + [(*self.boot, self.ending)]
        if self.boot[0] is None and not self.boots and not any(self.ending.values()) and not self.activity:
            self.facts['ended'] = (
                'no game was booted in this log: it holds only RPCS3 starting up. RPCS3 starts a new RPCS3.log each time '
                'it opens, so the log of a run is replaced once RPCS3 is opened again; the log to read is the one '
                'saved right after the problem, before reopening RPCS3'
            )
            return
        if len(boots) == 1:
            since = self.boot[0].gtime if self.boot[0] is not None else 0
            self.facts['ended'] = (
                self.ending_text(self.ending, last)
                + self.frames_before_stop(since, self.ending)
                + self.waits_at_stop(since, self.ending)
            )
            return
        firmware = lambda path: bool(path) and '/dev_flash/' in path.replace('\\', '/') + '/'  # noqa: E731
        games = [b for b in boots if not firmware(b[1])]
        final = games[-1] if games else boots[-1]
        parts = []
        for n, (row, path, ending) in enumerate(boots, 1):
            what = "RPCS3's own firmware folder (dev_flash), not the game" if firmware(path) else 'the game'
            start = f'{stamp(row.gtime)} [line {row.line}]' if row is not None else 'the log start'
            text = self.ending_text(ending, last, final=(n == len(boots)))
            text += self.frames_before_stop(row.gtime if row is not None else 0, ending)
            text += self.waits_at_stop(row.gtime if row is not None else 0, ending)
            parts.append(f'{n}) from {start}, {what}: {text}')
        shown = parts if len(parts) <= BOOTS_SHOWN else parts[: BOOTS_SHOWN - 1] + [f'… {len(parts) - BOOTS_SHOWN + 1} more'] + parts[-1:]
        self.facts['boots'] = (
            f'{len(boots)} boots in this log (RPCS3 keeps one log until it is closed, so every boot since it opened is '
            'in it; the events, fatal= and the other lines cover all of them, and their times say which boot each '
            'is in): ' + '; '.join(shown)
        )
        n = boots.index(final) + 1
        self.facts['ended'] = (
            f'in boot {n} of {len(boots)} (boots=), the last of the game: '
            + self.ending_text(final[2], last, final=(n == len(boots)))
            + self.frames_before_stop(final[0].gtime if final[0] is not None else 0, final[2])
            + self.waits_at_stop(final[0].gtime if final[0] is not None else 0, final[2])
        )

    def frame_fall(self, since, ending):
        """The frames before a boot's stop: (frames per 10 s before, in the last interval, its end, and the start of the
        last interval at the earlier rate), or None when the counter does not count frames or is too short."""
        stop = ending['request'] or ending['stopping']
        if stop is None or self.facts.get('frames'):
            return None
        rows = self.db.execute(
            "SELECT gtime,json_extract(fields,'$.per_10s') FROM events WHERE type='rate' AND gtime>? AND gtime<=? "
            "AND json_extract(fields,'$.per_10s') IS NOT NULL ORDER BY gtime",
            (since, stop.gtime + 10),
        ).fetchall()
        rows = [r for r in rows if r[0] > stop.gtime - 10] and rows
        if len(rows) < 4:
            return None
        before = median(v for _, v in rows[:-1])
        end_at, at_stop = rows[-1]
        if before < FRAME_TRUST:
            return None
        good = [r for r in rows if r[1] >= before / 2]
        return before, at_stop, end_at, (good[-1][0] - 10 if good else since)

    def frames_before_stop(self, since, ending):
        """Whether the picture was still moving when the player or RPCS3 stopped a boot: the frames in the counter's
        last interval up to the stop against the boot's earlier ones. Only when the counter counts frames."""
        fall = self.frame_fall(since, ending)
        if fall is None:
            return ''
        before, at_stop, end_at, _ = fall
        if at_stop < before / 2:
            return (
                f'. Frames per 10 s fell to {at_stop:g} in the interval up to the stop (ending {stamp(end_at)}), from '
                f'about {before:g} before: the picture had slowed or stopped before the stop'
            )
        return f'. Frames held at about {before:g} per 10 s up to the stop: the picture was moving'

    def gpu_lost(self):
        """The graphics driver losing the GPU: RPCS3 stops on it (a fatal error) or, in newer builds, replaces its renderer
        and goes on, logging only an error line. Either way the player sees the picture stop."""
        if not self.device_lost:
            return
        row, boot = self.device_lost[0]
        more = len(self.device_lost) - 1
        boots = len(self.boots) + 1
        where = f' in boot {boot} of {boots} (boots=)' if boots > 1 else ''
        if row.level == 'F':
            after = 'RPCS3 stopped emulation on it (fatal= gives it)'
        elif 'renderer will be replaced' in row.text.lower():
            after = (
                'RPCS3 replaced its renderer and the game went on running. The frame counter after it counts the '
                "game's requests to show a frame, not pictures that reached the screen, so frames after it do not show "
                'that the picture moved'
            )
        else:
            after = 'RPCS3 logged it as an error and went on'
        self.facts['gpu_lost'] = (
            f'the graphics driver lost the GPU (VK_ERROR_DEVICE_LOST) at {stamp(row.gtime)} [line {row.line}]{where}'
            + (f', and {more} more time{"s" if more > 1 else ""} after' if more else '')
            + f': the driver crashed or stopped responding and was reset. {after}. To a player this looks like the '
            'picture freezing or going black, often while the sound goes on. A device loss comes from what RPCS3 asked '
            'the GPU to do, from the driver, or from the GPU itself (an overclock, heat); one at the same point of one '
            'game is usually RPCS3 or the driver, so a newer RPCS3 build and driver, and the issue tracker, come next'
        )

    def thread_states(self):
        """Thread states RPCS3 wrote with no fatal error: where each thread was then (a polling loop, a wait)."""
        if not self.states:
            return
        shown = [f'{stamp(row.gtime)} [line {row.line}] ({", ".join(names)})' for row, names in self.states[:STATES_SHOWN]]
        more = len(self.states) - STATES_SHOWN
        self.facts['thread_states'] = (
            f'RPCS3 wrote thread states with no fatal error {len(self.states)} time{"s" if len(self.states) > 1 else ""}: '
            + '; '.join(shown)
            + (f'; and {more} more' if more > 0 else '')
            + '. Each gives where those threads were then, their call stack and the instructions around them '
            '(timeline types ["context"]); none is a crash state'
        )

    def ending_text(self, e, last, final=True):
        at = lambda row: f'{stamp(row.gtime)} [line {row.line}]'  # noqa: E731
        if e['boot']:
            text = (
                f'the game never started: RPCS3 could not boot it ({BOOT_FAILED.match(e["boot"].text)[1]}) at '
                f'{at(e["boot"])}'
            )
        elif e['frozen']:
            text = f'RPCS3 stopped emulation itself at {at(e["frozen"])} (fatal= gives the error before it)'
        elif e['request'] and e['exit'] and e['exit'].gtime >= e['request'].gtime:
            status = re.search(r'status=(0x[0-9a-fA-F]+|-?\d+)', e['exit'].text)
            text = (
                f'the player stopped the game from RPCS3 at {at(e["request"])}, and the game took the exit request and '
                f'quit by itself at {at(e["exit"])}' + (f' (status {status[1]})' if status else '')
                + ': it was still running and answering the system then'
            )
        elif e['request'] and e['no_react']:
            text = (
                f'the player stopped the game from RPCS3 at {at(e["request"])}; it did not quit in time, so RPCS3 ended '
                f'it at {at(e["no_react"])}. Some games never answer the request while running normally, so this '
                'alone does not show a hang'
            )
        elif e['exit']:
            text = f'the game quit by itself at {at(e["exit"])}'
        elif e['stopping']:
            text = f'RPCS3 stopped emulation at {at(e["stopping"])}, with no exit request logged before it'
        elif not final:
            text = 'no stop or exit logged before the next boot'
        else:
            text = (
                f'the log ends at {stamp(last)} with no stop or exit logged: RPCS3 was closed or killed while the game '
                'ran, or the log was copied while it ran'
            )
        return text

    def compiles(self, end):
        """How much RPCS3 compiled and when: the usual cause of slow loading and stutter on a game's first boots."""
        parts = []
        for channel, (_, what) in COMPILES.items():
            seconds = self.compiled[channel]
            total = sum(seconds.values())
            if not total:
                continue
            done, most = 0, None
            for second in sorted(seconds):
                done += seconds[second]
                if most is None and done >= 0.9 * total:
                    most = second + 1
            late = sum(n for second, n in seconds.items() if second >= end - COMPILE_LATE)
            text = f'{what}: {total:,} compiled {clock(min(seconds))}–{clock(max(seconds) + 1)}'
            if most < max(seconds) + 1:
                text += f', 90% by {clock(most)}'
            if end - COMPILE_LATE > min(seconds):
                text += f', {late:,} in the last {COMPILE_LATE // 60} minutes'
            parts.append(text)
        ppu, loaded = sum(self.compiled['PPU'].values()), self.ppu_loaded
        if loaded and ppu:
            parts[0] += f", {loaded:,} loaded from RPCS3's cache"
        elif loaded:
            parts.insert(0, f"PPU code modules: none compiled, {loaded:,} loaded from RPCS3's cache")
        if not parts:
            return
        if ppu > loaded:
            boot = (
                ' Most PPU modules were compiled, not loaded from the cache: the first boot of this game on this '
                'RPCS3 (or since its cache was cleared or RPCS3 updated).'
            )
        elif loaded and not ppu:
            boot = ' Every PPU module came from the cache: not a first boot.'
            spu = sum(self.compiled['SPU'].values())
            if spu >= SPU_REBUILD:
                boot += (
                    f" Yet {spu:,} SPU blocks were compiled: RPCS3's SPU cache for the game (spu-*.dat in its cache "
                    'folder) was missing or empty and RPCS3 rebuilt it, or the game ran much SPU code it had not run '
                    'before.'
                )
        else:
            boot = ''
        if len(parts) == 1 and not ppu:
            note = ' Nothing was compiled, so slowness in this run did not come from compiling.'
        else:
            note = (
                " RPCS3 compiles a game's code and shaders the first time the game uses them, which slows loading "
                'and can make the game stutter while it happens; it keeps them in its cache, so later boots compile '
                'only what is new.'
            )
            if ppu > loaded:
                note += ' Many compiles early and few later is a first boot, not a fault.'
        self.facts['compiles'] = '; '.join(parts) + '.' + boot + note

    def missing_parts(self):
        """A numbered part of a split game file (name.001) the game could not find, after it had read the part before
        it (name.000). Games probe for many optional files that do not exist, and those failed lookups are normal;
        a missing next part of a file the game is reading is not optional, and points to an incomplete game copy."""
        found = []
        # Other split game files whose later parts the game read in this run: the game reads split files normally.
        parts_read = sorted(
            p for p in self.opened_paths if p.startswith(GAME_FILES) and (m := PART.match(p)) and int(m[2]) > 0
        )
        for path, row in self.missing.items():
            m = PART.match(path)
            if not m or int(m[2]) == 0 or path in self.opened_paths:
                continue
            before = f'{m[1]}.{int(m[2]) - 1:0{len(m[2])}d}'
            opened = self.opened_paths.get(before)
            if not opened or opened[0].gtime > row.gtime:
                continue
            read = opened[1] if opened[1].gtime <= row.gtime else opened[0]
            name, previous = path.rsplit('/', 1)[1], before.rsplit('/', 1)[1]
            others = [p for p in parts_read if p.rsplit('.', 1)[0] != m[1]]
            if others:
                shown = ', '.join(p.rsplit('/', 1)[1] for p in others[:3])
                read_fine = (
                    f'The game read {len(others)} later part(s) of other split files in this run ({shown}'
                    f'{", ..." if len(others) > 3 else ""}), so it reads split files normally; this part alone is gone. '
                )
            else:
                read_fine = ''
            self.emit(
                'missing',
                row,
                f'game file not found: {path}, the part after {previous}, which {read.thread} read '
                f'{row.gtime - read.gtime:.3f} s before [line {read.line}]. {read_fine}A split file missing its next part most likely '
                'means the game copy is incomplete or damaged (re-dump or verify the game files); the game\'s many other failed '
                'lookups are usually probes for optional files',
                path=path,
                part=name,
                previous=before,
                previous_line=read.line,
                previous_gtime=read.gtime,
                other_parts_read=others,
            )
            found.append(path)
        if found:
            self.facts['missing_game_files'] = (
                f'{len(found)} split game file part(s) not found after the part before was read: '
                + ', '.join(found[:5])
                + ' (timeline types ["missing"])'
            )

    def syscall_stops(self):
        """From the PPU syscall stats: the interval in which steady calls stopped for good, and what kept going.
        RPCS3 lists only the calls made since its last list, with running totals, so a call missing from a list
        made no calls in that interval."""
        blocks = usage_blocks(self.db)
        totals = {name for block in blocks for name in block[2]}

        def rate(i, name):
            if name in blocks[i][3]:
                return None
            return blocks[i][2].get(name, 0) / max(blocks[i][0] - blocks[i - 1][0], 1e-9)

        # For each call: the last list it appears in, if it is followed by STOP_AFTER or more lists without it,
        # and the three intervals before that list show it running steadily.
        groups = defaultdict(list)
        for name in totals:
            last = max(i for i, b in enumerate(blocks) if name in b[2])
            if last < 4 or len(blocks) - 1 - last < STOP_AFTER:
                continue
            rates = [rate(i, name) for i in range(last - 3, last)]
            if all(r is not None and r >= STOP_RATE for r in rates):
                groups[last].append((sum(rates) / 3, name))
        if not groups:
            return
        last, stopped = max(groups.items(), key=lambda kv: (len(kv[1]), kv[0]))
        if len(stopped) < 2:
            return
        span_before = blocks[last - 1][0] - blocks[last - 4][0]
        span_after = blocks[-1][0] - blocks[last][0]
        stopped_names = {n for _, n in stopped}
        fell, kept, rose = [], [], []
        for name in {n for b in blocks[last - 3 :] for n in b[2]} - stopped_names:
            if any(name in b[3] for b in blocks[last - 3 :]):
                continue
            pre = sum(b[2].get(name, 0) for b in blocks[last - 3 : last]) / span_before
            post = sum(b[2].get(name, 0) for b in blocks[last + 1 :]) / span_after
            if pre >= STOP_RATE and post <= pre * 0.2:
                fell.append((pre, name, post))
            elif pre >= 5 and 0.5 <= post / pre <= 2:
                kept.append((pre, name, post))
            elif post >= 5 and post >= pre * 5:
                rose.append((post, name, pre))

        def per_second(r):
            return f'{r:.0f}/s' if r >= 10 else f'{r:.1f}/s'

        def top(items, form, limit):
            items = sorted(items, reverse=True)
            text = ', '.join(form(*i) for i in items[:limit])
            return text + (
                f' and {len(items) - limit} more (quiet or rate list all)' if limit and len(items) > limit else ''
            )

        def describe(limit):
            parts = [
                f'Between {stamp(blocks[last - 1][0])} and {stamp(blocks[last][0])} these calls stopped and never '
                f'came back (rate before): ' + top(stopped, lambda r, n: f'{n} ({per_second(r)})', limit)
            ]
            if fell:
                parts.append('fell: ' + top(fell, lambda r, n, p: f'{n} {per_second(r)} to {per_second(p)}', limit))
            if kept:
                parts.append('kept their pace: ' + top(kept, lambda r, n, p: f'{n} ({per_second(r)})', limit))
            if rose:
                parts.append('rose: ' + top(rose, lambda r, n, p: f'{n} {per_second(p)} to {per_second(r)}', limit))
            return '; '.join(parts)

        row = SimpleNamespace(
            gtime=blocks[last][0], thread='PPU Syscall Usage Thread', lr=None, addr=None, line=blocks[last][1] - 1
        )
        self.emit(
            'usage',
            row,
            describe(6),
            since=blocks[last - 1][0],
            full_text=describe(None),  # every call in each list, shown outside the summary
            stopped=[n for _, n in sorted(stopped, reverse=True)],
            fell=[n for _, n, _ in sorted(fell, reverse=True)],
            kept=[n for _, n, _ in sorted(kept, reverse=True)],
            rose=[n for _, n, _ in sorted(rose, reverse=True)],
        )

    def background_loops(self):
        """A loop that ran long before the calls stopped for good and kept the same pace after is background:
        it was there while the game worked, so it is not what stopped it."""
        stop = self.db.execute("SELECT json_extract(fields,'$.since'),gtime FROM events WHERE type='usage'").fetchone()
        if not stop:
            return
        since, until = stop
        for start, thread, call, buckets in self.loop_paces:
            before = [n for b, n in buckets.items() if start + 10 <= b * 10 and b * 10 + 10 <= since]
            after = [n for b, n in buckets.items() if b * 10 >= until]
            if since - start < BACKGROUND_BEFORE or len(before) < 3 or len(after) < 3:
                continue
            pace, later = sum(before) / len(before) / 10, sum(after) / len(after) / 10
            if abs(later - pace) > BACKGROUND_PACE * pace:
                continue
            note = (
                f' (background: {pace:.1f}/s for {since - start:.0f} s before the calls stopped at '
                f'{since // 60:.0f}:{since % 60:04.1f}–{until // 60:.0f}:{until % 60:04.1f} and {later:.1f}/s after: '
                'it ran while the game worked, so it is not what stopped it)'
            )
            self.db.execute(
                "UPDATE events SET summary=summary||?, fields=json_set(fields,'$.background',json('true'),"
                "'$.pace_before',?,'$.pace_after',?) WHERE type='loop' AND gtime=? AND thread IS ? "
                "AND json_extract(fields,'$.call')=?",
                (note, round(pace, 2), round(later, 2), start, thread, call),
            )

    def match_signatures(self):
        """Known problems recognisable from the log alone ("log" entries in signatures.json).

        Entries are tried in file order and each event is claimed by the first entry that fits,
        so a more specific explanation listed earlier wins over a general one.
        """
        claimed = set()
        patches = set(self.facts.get('patches', []))
        for sig in json.loads(SIGNATURES.read_text(encoding='utf-8')):
            rule = sig.get('log')
            if not rule or ('ppu' in rule and self.facts.get('ppu') != rule['ppu']):
                continue
            if 'patch' in rule and (rule['patch']['name'] in patches) != rule['patch']['applied']:
                continue
            if any(self.facts.get(k) != v for k, v in rule.get('settings', {}).items()):
                continue
            sql = 'SELECT gtime,wall,thread,lr,addr,fields,line FROM events WHERE type=? ORDER BY gtime'
            for gtime, wall, thread, lr, addr, fields, line in list(self.db.execute(sql, (rule['event'],))):
                values = json.loads(fields)
                if line in claimed or not all(values.get(k) == v for k, v in rule.get('fields', {}).items()):
                    continue
                if rule.get('thread', thread) != thread:
                    continue
                if 'after_call' in rule:
                    call, window = rule['after_call']['text'], rule['after_call']['seconds']
                    found = self.db.execute(
                        'SELECT gtime FROM raw WHERE gtime BETWEEN ? AND ? AND instr(text,?)=1 ORDER BY gtime DESC LIMIT 1',
                        (gtime - window, gtime, call),
                    ).fetchone()
                    if not found:
                        continue
                if 'after_event' in rule and not self.event_before(rule['after_event'], gtime):
                    continue
                unwanted = rule.get('not_after_event', [])
                if any(self.event_before(w, gtime) for w in ([unwanted] if isinstance(unwanted, dict) else unwanted)):
                    continue
                if 'not_in_log' in rule and self.event_anywhere(rule['not_in_log']):
                    continue
                if 'stays_to_end' in rule:
                    # Every later event of this type (any thread) must still fit, to the end of the log.
                    want = rule['stays_to_end']
                    sql = 'SELECT fields FROM events WHERE type=? AND (gtime>? OR (gtime=? AND line>?))'
                    rows = self.db.execute(sql, (want['type'], gtime, gtime, line))
                    if not all(
                        all(json.loads(f).get(k) == v for k, v in want.get('fields', {}).items()) for (f,) in rows
                    ):
                        continue
                if 'then_event' in rule:
                    # Something that must follow on the same thread, within seconds of this event's end.
                    want = rule['then_event']
                    end = values['end'] if isinstance(values.get('end'), (int, float)) else gtime
                    sql = 'SELECT fields FROM events WHERE type=? AND thread IS ? AND gtime BETWEEN ? AND ?'
                    rows = self.db.execute(sql, (want['type'], thread, end, end + want['seconds']))
                    if not any(
                        all(json.loads(f).get(k) == v for k, v in want.get('fields', {}).items()) for (f,) in rows
                    ):
                        continue
                claimed.add(line)
                info = {k: v for k, v in sig.items() if k not in ('log', 'id', 'meaning', 'show_settings')}
                # Settings the reader needs next to the meaning, for example whether the
                # recommended workaround was already in place in this run.
                shown = {k: self.facts.get(k) for k in sig.get('show_settings', [])}
                meaning = sig['meaning'] + ''.join(f' [{k}: {v}]' for k, v in shown.items())
                if shown:
                    info['settings'] = shown
                self.db.execute(
                    'INSERT INTO events VALUES (?,?,?,?,?,?,?,?,?)',
                    (
                        'match',
                        gtime,
                        wall,
                        thread,
                        lr,
                        addr,
                        f"MATCH {sig['id']} \u2014 {meaning}",
                        json.dumps(dict(id=sig['id'], **info), separators=(',', ':')),
                        line,
                    ),
                )
                break

    def event_anywhere(self, want):
        """Whether an event of want['type'] (optional thread, fields) appears anywhere in the log."""
        for thread, fields in self.db.execute('SELECT thread,fields FROM events WHERE type=?', (want['type'],)):
            values = json.loads(fields)
            if want.get('thread', thread) == thread and all(
                values.get(k) == v for k, v in want.get('fields', {}).items()
            ):
                return True
        return False

    def event_before(self, want, gtime):
        """Whether an event of want['type'] was going on in the want['seconds'] before gtime.

        An event with an end field (a loop) counts from its start to its end. Optional: thread, fields.
        """
        sql = 'SELECT gtime,thread,fields FROM events WHERE type=? AND gtime<=?'
        for start, thread, fields in self.db.execute(sql, (want['type'], gtime)):
            values = json.loads(fields)
            end = values['end'] if isinstance(values.get('end'), (int, float)) else start
            if end < gtime - want['seconds'] or want.get('thread', thread) != thread:
                continue
            if all(values.get(k) == v for k, v in want.get('fields', {}).items()):
                return True
        return False

    def collapse_loops(self):
        # Several anchor calls can describe the same repeating cycle. Keep the
        # earliest anchor and the observed count for each member of that cycle.
        previous = None
        sql = "SELECT rowid,gtime,thread,fields FROM events WHERE type='loop' ORDER BY thread,gtime,line"
        for rid, start, thread, payload in list(self.db.execute(sql)):
            f = json.loads(payload)
            if previous:
                old_id, old_start, old_thread, old = previous
                tolerance = min(0.5, max(0.001, 2 * (old['end'] - old_start) / old['count']))
                calls = {(x['channel'], x['call'], x['lr']): x for x in old['calls']}
                if (
                    thread == old_thread
                    and start - old_start <= tolerance
                    and abs(f['end'] - old['end']) <= tolerance
                    and any(x['call'] == f['call'] and x['channel'] == f['channel'] for x in old['calls'])
                ):
                    for x in f['calls']:
                        key = (x['channel'], x['call'], x['lr'])
                        if key not in calls or calls[key]['count'] < x['count']:
                            calls[key] = x
                    old.update(
                        calls=list(calls.values()),
                        end=max(old['end'], f['end']),
                        last_line=max(old['last_line'], f['last_line']),
                    )
                    self.db.execute('UPDATE events SET fields=? WHERE rowid=?', (json.dumps(old), old_id))
                    self.db.execute('DELETE FROM events WHERE rowid=?', (rid,))
                    continue
            previous = rid, start, thread, f

    def finish(self, last):
        for identity, (row, recent, buckets) in self.activity.items():
            self.quiet(identity, row, recent, buckets, last, through_end=True)
        for runs in self.runs.values():
            for key, run in runs.items():
                self.end_loop(key, run)
        self.collapse_loops()
        for (_, host), row in self.dns.items():
            self.emit('dns', row, host + ' unresolved', host=host, resolved=False)
        for identity in list(self.bursts):
            self.burst(identity)
        for sock, (row, *_) in list(self.sockets.items()):
            self.finish_socket(sock, row, 'unknown')
        for (_, code, pc), (row, count, end) in self.stops.items():
            where = f' at {hex(pc)}' if pc is not None else ''
            self.emit(
                'spu-stop',
                row,
                f'SPU stop code {hex(code)}{where}',
                code=hex(code),
                pc=hex(pc) if pc is not None else None,
                count=count,
                end=end,
            )
        for opened in self.open_files.values():
            self.file(opened, None)
        self.read_bursts()
        for base, (size, start, thread, mem_id) in self.shared.items():
            self.close_map('shared', base, size, start, thread, None, mem_id)
        for io, (ea, size, start, thread) in self.io.items():
            self.close_map('rsx-io', ea, size, start, thread, None, io=io)
        self.db.executemany('INSERT INTO maps VALUES (?,?,?,?,?,?,?,?,?,?,?)', self.maps)
        for state in self.tty.values():
            self.end_console(state)
        if self.tty_dropped:
            self.facts['tty_not_stored'] = self.tty_dropped
        self.frames_trusted()
        self.compiles(last)
        self.ended(last)
        self.missing_parts()
        self.network_off()
        self.gpu_lost()
        self.thread_states()
        for note, (row, count, text, kind) in self.notes.items():
            self.emit('note', row, f'{kind}: {text}' + (f' (x{count})' if count > 1 else ''), id=note, cause=kind, count=count)
        if self.notes:
            self.facts['checks'] = (
                '; '.join(f'{kind}: {text}' for row, count, text, kind in self.notes.values())
                + ' (timeline types ["note"])'
            )
        self.syscall_stops()
        self.background_loops()
        for (channel, _), (row, count, end) in self.warns.items():
            self.emit('warn', row, row.text, channel=channel, count=count, end=end)
        self.match_signatures()
        for (_, channel, _, level), (row, count, end) in self.errors.items():
            counter = re.search(r'\[(?:x)?(\d+)\]$', row.text)
            self.emit(
                'error',
                row,
                row.text + (OS_ERROR_NOTE if level == 'F' and OS_ERROR.search(row.text) else ''),
                channel=channel,
                level=level,
                count=count,
                end=end,
                reported_count=int(counter[1]) if counter else None,
            )
