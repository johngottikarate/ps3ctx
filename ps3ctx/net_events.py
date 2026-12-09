# SPDX-License-Identifier: GPL-2.0-only
"""Index transport metadata and derive packet-flow events without saving payloads."""

from collections import Counter, defaultdict, deque, namedtuple
from contextlib import closing
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import subprocess
import tempfile

from . import pcap
from .index import cache_dir

NANO = 10**9
VERSION = 2
Sample = namedtuple('Sample', 'tick ordinal size prefix digest')
SCHEMA = """
CREATE TABLE meta(key TEXT PRIMARY KEY,value TEXT);
CREATE TABLE flows(id INTEGER PRIMARY KEY,protocol TEXT,source TEXT,sport INTEGER,destination TEXT,dport INTEGER);
CREATE TABLE packets(flow INTEGER,tick INTEGER,ordinal INTEGER,size INTEGER,header BLOB,digest BLOB);
CREATE TABLE events(type TEXT,tick INTEGER,flow INTEGER,summary TEXT,fields TEXT);
CREATE TABLE sequences(flow INTEGER,offset INTEGER,width INTEGER,score REAL,highest INTEGER,tick INTEGER);
CREATE TABLE packet_sequences(flow INTEGER,ordinal INTEGER,offset INTEGER,width INTEGER,value INTEGER);
"""


def central(value):
    utc = datetime.fromtimestamp(value / NANO, timezone.utc)

    # US Central since 2007: second Sunday of March through first Sunday of November.
    def sunday(month, occurrence, hour):
        day = datetime(utc.year, month, 1, hour, tzinfo=timezone.utc)
        return day + timedelta(days=(6 - day.weekday()) % 7 + 7 * (occurrence - 1))

    dst = sunday(3, 2, 8) <= utc < sunday(11, 1, 7)
    return utc.astimezone(timezone(timedelta(hours=-5 if dst else -6), 'CDT' if dst else 'CST'))


def wall(tick):
    # Keep millisecond truncation independent of float rounding.
    return central((tick // 10**6) * 10**6).isoformat(timespec='milliseconds')


def local_tick(value):
    if value.tzinfo is not None:
        return round(value.timestamp() * NANO)
    for offset in (-6, -5):
        aware = value.replace(tzinfo=timezone(timedelta(hours=offset)))
        tick = round(aware.timestamp() * NANO)
        if central(tick).replace(tzinfo=None) == value:
            return tick
    raise ValueError('Wall time falls in the US Central daylight saving transition')


def flow_key(packet):
    return packet.protocol, packet.source, packet.sport, packet.destination, packet.dport


class Deduper:
    def __init__(self):
        self.recent = {}
        self.expiry = deque()
        self.latest = 0
        # Copies recorded per kept packet, indexed in keep order.
        self.copies = []

    def add(self, key, tick):
        self.latest = max(self.latest, tick)
        # Keep a bounded reorder cushion. The duplicate window itself stays at 5 ms.
        while self.expiry and self.expiry[0][0] < self.latest - NANO:
            age, expired = self.expiry.popleft()
            if self.recent.get(expired, (None,))[0] == age:
                del self.recent[expired]
        previous = self.recent.get(key)
        if previous is not None and abs(tick - previous[0]) <= 5_000_000:
            self.copies[previous[1]] += 1
            return False
        self.recent[key] = tick, len(self.copies)
        self.copies.append(1)
        self.expiry.append((tick, key))
        return True

    def summary(self):
        # For example "2x1883": every packet was recorded twice.
        return ','.join(f'{n}x{c}' for n, c in sorted(Counter(self.copies).items()))


def kind(sample):
    prefix = sample.prefix
    if sample.size >= 6 and int.from_bytes(prefix[:2], 'big') == sample.size - 2:
        return prefix[5]
    return None


def packet_fields(sample):
    prefix = sample.prefix[:6]
    data = {'length': sample.size}
    if len(prefix) >= 2:
        data['length_field'] = int.from_bytes(prefix[:2], 'big')
    if len(prefix) == 6:
        data['kind_header'] = prefix[2:].hex(' ')
        if kind(sample) is not None:
            data['kind'] = kind(sample)
    return data


def candidates(samples):
    if len(samples) < 4:
        return []
    width_limit = min(len(s.prefix) for s in samples)
    ranked = []
    for width in (4, 2):
        modulus = 1 << (8 * width)
        for off in range(width_limit - width + 1):
            vals = [int.from_bytes(s.prefix[off : off + width], 'big') for s in samples]
            advances = sum(b == a + 1 or (a == modulus - 1 and b == 0) for a, b in zip(vals, vals[1:]))
            if advances * 2 >= len(vals) - 1:
                highest = max(vals)
                ranked.append((advances, width, off, highest, samples[vals.index(highest)].tick))
    selected = []
    for row in sorted(ranked, key=lambda r: (-r[0], -r[1], r[2])):
        _, width, off, _, _ = row
        if not any(off < o + w and o < off + width for _, w, o, _, _ in selected):
            selected.append(row)
    return [(off, width, adv / (len(samples) - 1), highest, tick) for adv, width, off, highest, tick in selected]


def derive(db, flow, samples, reverse, udp):
    def emit(typ, tick, summary, **fields):
        db.execute('INSERT INTO events VALUES (?,?,?,?,?)', (typ, tick, flow, summary, json.dumps(fields)))

    first, last = samples[0].tick, samples[-1].tick
    sizes = Counter(s.size for s in samples)
    dominant = sizes.most_common(1)[0][0]
    emit(
        'net-flow',
        first,
        f'{len(samples)} packets',
        count=len(samples),
        last=wall(last),
        sizes=dict(sizes),
        per_second=round(len(samples) * NANO / (last - first), 2) if last > first else None,
    )
    steady = [s for s in samples if s.size == dominant]
    steady_start, steady_end = steady[0].tick, steady[-1].tick
    if udp:
        for off, width, score, highest, tick in candidates(steady):
            db.execute('INSERT INTO sequences VALUES (?,?,?,?,?,?)', (flow, off, width, score, highest, tick))
            db.executemany(
                'INSERT INTO packet_sequences VALUES (?,?,?,?,?)',
                ((flow, s.ordinal, off, width, int.from_bytes(s.prefix[off : off + width], 'big')) for s in steady),
            )
            emit(
                'net-seq',
                tick,
                f'u{width * 8} offset {off}: stopped rising at {highest}',
                offset=off,
                width=width,
                score=round(score, 4),
                highest=highest,
                length=dominant,
            )
        if len(steady) > 1:
            emit('net-last-steady', steady_end, f'last steady {dominant}-byte packet', **packet_fields(steady[-1]))
    for a, b in zip(samples, samples[1:]):
        elapsed = (b.tick - a.tick) / NANO
        if elapsed >= 5 and (a.tick < steady_start or b.tick > steady_end):
            emit('net-pause', a.tick, f'edge pause {elapsed:.3f}s', seconds=round(elapsed, 6), next=wall(b.tick))
        elif elapsed >= 0.3 and a.size == dominant and len(steady) > 1:
            emit('net-gap', a.tick, f'steady gap {elapsed:.3f}s', seconds=round(elapsed, 6), next=wall(b.tick))
    if udp:
        seen = {}
        dominant_kind = Counter(kind(s) for s in steady).most_common(1)[0][0]
        latest_steady = None
        for sample in samples:
            key = sample.size, kind(sample)
            if key == (dominant, dominant_kind):
                latest_steady = sample.tick
            elif (
                latest_steady is not None
                and sample.tick - steady_start >= 10 * NANO
                and sample.tick - latest_steady <= 10 * NANO
                and sample.tick - seen.get(key, -10 * NANO) > 10 * NANO
            ):
                desc = f'new {sample.size}-byte kind'
                if key[1] is not None:
                    desc += f' 0x{key[1]:02x}'
                emit('net-new-kind', sample.tick, desc, **packet_fields(sample))
            seen[key] = sample.tick
    extra = max(0, (reverse[-1].tick - last) / NANO) if reverse else None
    emit(
        'net-stop',
        last,
        'last packet' + (f'; reverse continued {extra:.3f}s' if extra else ''),
        reverse_seconds=round(extra, 6) if extra is not None else None,
        **packet_fields(samples[-1]),
    )


def sha1(path):
    digest = hashlib.sha1()
    with path.open('rb') as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b''):
            digest.update(chunk)
    return digest.hexdigest()


def input_path(path, root, key):
    if path.suffix.casefold() != '.etl':
        return path, None
    converted = root / f'{key}.pcapng'
    if not converted.exists():
        with tempfile.TemporaryDirectory(dir=root) as temp:
            output = Path(temp) / 'converted.pcapng'
            try:
                result = subprocess.run(
                    ['pktmon', 'etl2pcap', str(path), '--out', str(output)], capture_output=True, timeout=180
                )
            except (OSError, subprocess.TimeoutExpired):
                raise ValueError('pktmon conversion unavailable. Supply the pcapng capture.') from None
            if result.returncode or not output.exists():
                raise ValueError('pktmon could not convert the capture. Supply the pcapng capture.')
            os.replace(output, converted)
    return converted, 'pktmon etl2pcap'


def role_map(root):
    roles = root / 'roles.json'
    return json.loads(roles.read_text(encoding='utf-8-sig')) if roles.exists() else {}


def populate(db, path, key, conversion, roles, role_hash):
    unknown = {}

    def label(ep):
        ip = pcap.address(ep)
        return roles.get(ip) or unknown.setdefault(ep, f'<ip#{len(unknown) + 1}>')

    flows = defaultdict(list)
    dedup = Deduper()
    raw = skipped = 0
    with path.open('rb') as f:
        reader = pcap.Reader(f)
        for i, record in enumerate(reader, 1):
            raw += 1
            packet = pcap.transport(record)
            if packet is None:
                skipped += 1
                continue
            flow = flow_key(packet)
            digest = hashlib.sha256(packet.payload).digest()
            # A game can send one payload twice in a row. Those sends carry different
            # IPv4 identifications, so only true capture copies collapse.
            if dedup.add((flow, packet.ident, digest) if packet.ident else (flow, digest), packet.tick):
                # Bytes remain in memory through sequence detection. SQLite retains
                # only the six-byte header, the digest and detected counter values.
                flows[flow].append(Sample(packet.tick, i, len(packet.payload), packet.payload, digest))
    first = last = None
    for id, (key_tuple, samples) in enumerate(flows.items(), 1):
        protocol, src, sport, dst, dport = key_tuple
        samples.sort()
        start, end = samples[0].tick, samples[-1].tick
        first = start if first is None else min(first, start)
        last = end if last is None else max(last, end)
        db.execute(
            'INSERT INTO flows VALUES (?,?,?,?,?,?)',
            (id, 'UDP' if protocol == 17 else 'TCP', label(src), sport, label(dst), dport),
        )
        db.executemany(
            'INSERT INTO packets VALUES (?,?,?,?,?,?)',
            ((id, s.tick, s.ordinal, s.size, s.prefix[:6], s.digest) for s in samples),
        )
        reverse = flows.get((protocol, dst, dport, src, sport))
        if reverse:
            reverse.sort()
        derive(db, id, samples, reverse, protocol == 17)
    facts = dict(
        sha1=key,
        format=reader.format,
        conversion=conversion,
        interfaces=reader.interfaces,
        raw=raw,
        skipped=skipped,
        unique=sum(map(len, flows.values())),
        copies=dedup.summary(),
        first=first,
        last=last,
        source_path=str(path.resolve()),
        role_hash=role_hash,
    )
    db.executemany('INSERT INTO meta VALUES (?,?)', ((k, json.dumps(v)) for k, v in facts.items()))
    db.execute('CREATE INDEX packet_flow_tick ON packets(flow,tick)')
    db.execute('CREATE INDEX event_tick ON events(tick)')


def index(path):
    root = cache_dir()
    root.mkdir(parents=True, exist_ok=True)
    key = sha1(path)
    dest = root / f'net-{key}-v{VERSION}.sqlite'
    roles = role_map(root)
    role_hash = hashlib.sha256(json.dumps(roles, sort_keys=True).encode()).hexdigest()
    reuse = False
    if dest.exists():
        with closing(connect(key)) as db:
            previous = meta(db)
            complete = db.execute("SELECT 1 FROM sqlite_master WHERE name='packet_sequences'").fetchone()
        reuse = (
            complete and previous.get('role_hash') == role_hash and Path(previous.get('source_path') or '.').is_file()
        )
    if not reuse:
        source, conversion = input_path(path, root, key)
        with tempfile.TemporaryDirectory(dir=root) as temp:
            pending = Path(temp) / 'index.sqlite'
            with closing(sqlite3.connect(pending)) as db, db:
                db.executescript(SCHEMA)
                populate(db, source, key, conversion, roles, role_hash)
            os.replace(pending, dest)
    with tempfile.NamedTemporaryFile(mode='w', dir=root, delete=False) as marker:
        marker.write(key)
    os.replace(marker.name, root / 'current-net')
    return key


def cache_path(key):
    return cache_dir() / f'net-{key}-v{VERSION}.sqlite'


def connect(key=None):
    root = cache_dir()
    key = key or (root / 'current-net').read_text().strip()
    if not re.fullmatch('[0-9a-f]{40}', key):
        raise ValueError('Invalid capture SHA-1')
    path = cache_path(key)
    if not path.exists():
        raise ValueError('Capture cache unavailable. Re-run net index on the source file.')
    db = sqlite3.connect(path.as_uri() + '?mode=ro', uri=True)
    db.row_factory = sqlite3.Row
    return db


def meta(db):
    return {k: json.loads(v) for k, v in db.execute('SELECT * FROM meta')}


def direction(row):
    return f"{row['source']}:{row['sport']} → {row['destination']}:{row['dport']}"
