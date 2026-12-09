"""Which game files a disc really has, from its IRD file, to tell an incomplete dump from a game probing for files.

An IRD file describes a PS3 disc: among other things, the disc's file system header, which lists every file and
folder on the disc. The public IRD database (FlexBy420/playstation_3_ird_database, the one RPCS3's support bot uses)
has them by serial. When the log shows the game failing to find a file under /dev_bdvd/ that the disc has, the
dump is missing that file. Both downloads need network use on (see online.py); what was read is cached.

The IRD and ISO 9660 readers here are written from the formats, not copied from another program.
"""

import gzip
import hashlib
import json
import re
import struct
import time
import urllib.error
import urllib.parse
import urllib.request
import zlib

from . import online
from .index import cache_dir

LIST = 'https://flexby420.github.io/playstation_3_ird_database/all.json'
FILES = 'https://github.com/FlexBy420/playstation_3_ird_database/raw/main/'
TTL = 24 * 3600
MAGIC = b'3IRD'
SECTOR = 2048
# A failed look-up of a disc path: the bot's rule, any error but CELL_EBUSY-like 0x8001002c (a busy file).
# sys_fs_open(): fd=3, Regular file, '/dev_bdvd/PS3_GAME/USRDIR/bind/app.001', Mode: 0x0, Flags: 0x0,
#   Pos/Size: 0/2.512MB (0x0/0x2832c7), Read/Written: 0/0 (0x0/0x0)
DISC_OPEN = re.compile(
    r"sys_fs_open\(\): fd=\d+, Regular file, '/dev_bdvd/([^']+)', .*?Pos/Size: [^(]*\(0x[0-9a-f]+/(0x[0-9a-f]+)\)"
)
DISC_MISS = re.compile(
    r"^'sys_fs_(stat|open|opendir)' failed with (0x[0-9a-fA-F]+)(?: : (\w+))?, [“\"](/dev_bdvd/[^”\"]+)[”\"]"
)


def fetch(url, timeout=60):
    online.require('Reading the disc\'s file list from the IRD database needs the network.', 'disc')
    request = urllib.request.Request(url, headers={'User-Agent': 'ps3ctx'})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.read()
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        reason = getattr(exc, 'reason', None) or exc
        raise ValueError(f'Could not read the IRD database ({reason}).') from None


def catalogue():
    """The IRD database's list: serial -> [entries with title, versions and link], cached for a day."""
    cached = cache_dir() / 'ird-all.json'
    if cached.exists() and time.time() - cached.stat().st_mtime < TTL:
        return json.loads(cached.read_text(encoding='utf-8'))
    data = json.loads(fetch(LIST))
    cache_dir().mkdir(parents=True, exist_ok=True)
    cached.write_text(json.dumps(data), encoding='utf-8')
    return data


def ird_bytes(link):
    """One IRD file, cached for good (an IRD describes a pressed disc and does not change)."""
    key = hashlib.sha1(link.encode('utf-8')).hexdigest()[:16]
    cached = cache_dir() / f'ird-{key}.ird'
    if cached.exists():
        return cached.read_bytes()
    data = fetch(FILES + urllib.parse.quote(link.lstrip('/')))
    cache_dir().mkdir(parents=True, exist_ok=True)
    cached.write_bytes(data)
    return data


def parse(data):
    """An IRD file's serial, title, versions and its disc header (the start of the disc image, as bytes)."""
    if data[:4] != MAGIC:
        data = gzip.decompress(data)
    if data[:4] != MAGIC:
        raise ValueError('not an IRD file')
    (stored,) = struct.unpack_from('<I', data, len(data) - 4)
    if zlib.crc32(data[:-4]) != stored:
        raise ValueError('the IRD file is damaged (its checksum does not match)')
    pos = 4
    version = data[pos]
    pos += 1
    serial = data[pos : pos + 9].decode('ascii', 'replace')
    pos += 9
    length = data[pos]
    pos += 1
    title = data[pos : pos + length].decode('utf-8', 'replace')
    pos += length
    update, game, app = (data[pos : pos + 4], data[pos + 4 : pos + 9], data[pos + 9 : pos + 14])
    pos += 14
    if version == 7:
        pos += 4  # an id
    (header_len,) = struct.unpack_from('<i', data, pos)
    pos += 4
    header = gzip.decompress(data[pos : pos + header_len])
    return {
        'version': version,
        'serial': serial,
        'title': title,
        'firmware': update.decode('ascii', 'replace').strip(),
        'game_version': game.decode('ascii', 'replace').strip(),
        'app_version': app.decode('ascii', 'replace').strip('\x00 '),
        'header': header,
    }


def iso_files(image):
    """Every file and folder an ISO 9660 image's header lists, as paths without a leading slash. Joliet names are
    read when the image has them (long names), else the primary ones (version suffix ;1 dropped)."""
    files, dirs, _ = iso_entries(image)
    return files, dirs


def iso_entries(image):
    """iso_files with each file's size in bytes (a file over 4 GB has several records, whose sizes add up)."""
    primary = joliet = None
    sector = 16
    while (sector + 1) * SECTOR <= len(image):
        desc = image[sector * SECTOR : (sector + 1) * SECTOR]
        if desc[1:6] != b'CD001':
            break
        kind = desc[0]
        if kind == 1 and primary is None:
            primary = desc
        elif kind == 2 and desc[88:91] in (b'%/@', b'%/C', b'%/E'):
            joliet = desc
        elif kind == 255:
            break
        sector += 1
    desc = joliet or primary
    if desc is None:
        raise ValueError('the IRD holds no ISO 9660 header')
    wide = desc is joliet

    def name_of(raw):
        # A name without an extension keeps its dot in the primary names and, on some discs, in the Joliet ones too
        # (Saints Row 2: "bitmaps_ps3."); no PS3 game file ends in a dot.
        return raw.decode('utf-16-be' if wide else 'ascii', 'replace').split(';')[0].rstrip('.')

    files, dirs, sizes = set(), set(), {}
    root = desc[156:190]
    stack = [('', struct.unpack_from('<I', root, 2)[0], struct.unpack_from('<I', root, 10)[0])]
    seen = set()
    while stack:
        path, extent, size = stack.pop()
        if extent in seen:
            continue
        seen.add(extent)
        data = image[extent * SECTOR : extent * SECTOR + size]
        pos = 0
        while pos < len(data):
            length = data[pos]
            if length == 0:  # records do not cross sectors: skip to the next one
                pos = (pos // SECTOR + 1) * SECTOR
                continue
            record = data[pos : pos + length]
            pos += length
            name_len = record[32]
            raw = record[33 : 33 + name_len]
            if raw in (b'\x00', b'\x01'):
                continue
            name = name_of(raw)
            child = f'{path}/{name}' if path else name
            if record[25] & 2:
                dirs.add(child)
                stack.append((child, struct.unpack_from('<I', record, 2)[0], struct.unpack_from('<I', record, 10)[0]))
            else:
                files.add(child)
                sizes[child] = sizes.get(child, 0) + struct.unpack_from('<I', record, 10)[0]
    return files, dirs, sizes


def disc_misses(db):
    """The game's failed look-ups of disc paths in the log: path (without /dev_bdvd/) -> first line, call, error."""
    found = {}
    for line, text in db.execute(
        "SELECT line, text FROM raw WHERE channel='sys_fs' AND text LIKE '''sys_fs_%' AND instr(text, '/dev_bdvd/') > 0 "
        'ORDER BY line'
    ):
        m = DISC_MISS.match(text)
        if not m or m[2].lower() == '0x8001002c':
            continue
        path = m[4][len('/dev_bdvd/') :].rstrip('/')
        found.setdefault(path, {'line': line, 'call': f'sys_fs_{m[1]}', 'error': m[3] or m[2]})
    return found


def booted_from_iso(db):
    """Whether RPCS3 ran the game from an ISO image (it mounts the image as a virtual device), not a folder copy."""
    return (
        db.execute(
            "SELECT 1 FROM raw WHERE instr(text, '/vfsv0_virtual_iso_overlay_fs_dev') > 0 "
            "OR (text LIKE 'Booting application%' AND lower(text) LIKE '%.iso') LIMIT 1"
        ).fetchone()
        is not None
    )


def disc_opens(db):
    """The disc files the game opened, with the size RPCS3 gave at the first open: path (without /dev_bdvd/) -> line,
    size."""
    found = {}
    for line, text in db.execute(
        "SELECT line, text FROM raw WHERE channel='sys_fs' AND text LIKE 'sys_fs_open(): fd=%' "
        "AND instr(text, '/dev_bdvd/') > 0 ORDER BY line"
    ):
        if m := DISC_OPEN.search(text):
            found.setdefault(m[1], {'line': line, 'size': int(m[2], 16)})
    return found


def disc_check(db, serial):
    """Compare the log's failed disc look-ups with the disc's own file list from its IRD files."""
    if not serial or serial[0] not in 'BM':
        raise ValueError(
            f'{serial or "This game"} is not a disc game (disc serials start with B or M), so it has no IRD file.'
        )
    misses = disc_misses(db)
    opens = disc_opens(db)
    entries = catalogue().get(serial.upper(), [])
    if not entries:
        return {
            'serial': serial,
            'irds': [],
            'misses': misses,
            'missing': [],
            'absent_on_disc': sorted(misses),
            'opened': len(opens),
            'size_same': 0,
            'size_differs': [],
            'case_only': [],
            'iso': booted_from_iso(db),
        }
    irds, files, dirs, versions = [], set(), set(), set()
    exact = set()  # the disc's paths as the disc spells them
    sizes = {}  # path -> the sizes it has in the disc versions read
    for entry in entries:
        # Several IRDs of one disc version list the same files: read one per version.
        version = entry.get('game-ver')
        if version in versions:
            continue
        try:
            ird = parse(ird_bytes(entry['link']))
            disc_files, disc_dirs, disc_sizes = iso_entries(ird['header'])
        except (ValueError, OSError, EOFError, struct.error, zlib.error) as exc:
            irds.append({'link': entry['link'], 'error': str(exc)})
            continue
        versions.add(version)
        exact |= set(disc_files) | set(disc_dirs)
        files |= {f.lower() for f in disc_files}
        for f, size in disc_sizes.items():
            sizes.setdefault(f.lower(), set()).add(size)
        dirs |= {d.lower() for d in disc_dirs}
        irds.append(
            {
                'link': entry['link'],
                'title': ird['title'],
                'game_version': ird['game_version'],
                'app_version': ird['app_version'],
                'files': len(disc_files),
            }
        )
    # RPCS3's ISO reader matches each name by its exact case (Loader/ISO.cpp, iso_archive::retrieve), a folder copy on
    # Windows does not: from an ISO, a look-up that differs from the disc's name only in case fails for that reason.
    iso = booted_from_iso(db)
    on_disc = {p: p.lower() in files or p.lower() in dirs for p in misses}
    case_only = [
        dict(path='/dev_bdvd/' + p, disc_name=next(e for e in exact if e.lower() == p.lower()), **m)
        for p, m in misses.items()
        if iso and on_disc[p] and p not in exact
    ]
    missing = [
        dict(path='/dev_bdvd/' + p, kind='folder' if p.lower() in dirs else 'file', **m)
        for p, m in misses.items()
        if on_disc[p] and not (iso and p not in exact)
    ]
    absent = sorted(p for p in misses if p.lower() not in files and p.lower() not in dirs)
    # A disc file's size is fixed: one that differs in the dump was cut short, padded or replaced.
    differs = [
        dict(path='/dev_bdvd/' + p, size_in_dump=o['size'], size_on_disc=sorted(sizes[p.lower()]), line=o['line'])
        for p, o in opens.items()
        if p.lower() in sizes and o['size'] not in sizes[p.lower()]
    ]
    same = sum(1 for p, o in opens.items() if o['size'] in sizes.get(p.lower(), ()))
    return {
        'serial': serial,
        'irds': irds,
        'misses': misses,
        'missing': missing,
        'absent_on_disc': absent,
        'opened': len(opens),
        'size_same': same,
        'size_differs': differs,
        'case_only': case_only,
        'iso': iso,
    }
