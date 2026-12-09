# SPDX-License-Identifier: GPL-2.0-only
"""Known RPCS3 issues for a game, from GitHub's public issue search.

The only network calls in ps3ctx, made only when network use is on (see online.py). It sends the game's title and serial from the log header, then asks for the
comments of the open issues it found by their public numbers, and downloads a few RPCS3 logs attached to them to
read their fatal errors; nothing else (no token, no log content). Answers are kept for a day in the cache folder and
what an attached log showed is kept for good (attachments do not change), so repeated questions stay offline.
"""

import gzip
import hashlib
import io
import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile

from . import online
from .index import cache_dir

API = 'https://api.github.com'
REPO = 'RPCS3/rpcs3'
TTL = 24 * 3600
BODY = 1000  # characters of an issue's opening text
COMMENTS = 3  # newest comments read for each open issue
COMMENT = 400  # characters of each comment
OPEN_WITH_COMMENTS = 5  # open issues whose comments are read
OPEN_WITH_LOGS = 3  # open issues whose attached logs are read
LOGS_PER_ISSUE = 3  # attached logs read per issue, newest first
DOWNLOAD_LIMIT = 40 << 20  # bytes downloaded per attachment
SCAN_LIMIT = 600 << 20  # bytes of log text read per attachment
# GitHub's attachment links: user-attachments (since 2024) and the repository's older files links.
ATTACHMENT = re.compile(
    r'https://github\.com/(?:user-attachments/files|RPCS3/rpcs3/files)/\d+/[^\s)\]>"\']+\.(?:log|txt|gz|zip)(?![^\s)\]>"\'])',
    re.I,
)
# The guest PC in the thread prefix ({PPU[..] Thread (name) [0x005e6800]}) and the text after the channel.
FATAL_LINE = re.compile(r'^·F \S+ (?:\{[^}]*?(?:\[(0x[0-9a-fA-F]+)\])?\} )?(?:\w+: )?(.*)$')
# Newer builds quote the function ('void f(int)'); older ones do not (in function poke_query).
PLACE = re.compile(r"in file (?:\S*[\\/])?([^\\/\s]+?:\d+)(?:\[:\d+\])?, in function (?:'([^']*)'|([^\s)]+))")


def plain(text):
    """An issue's text as one line: links and images as their text, no heading marks."""
    text = re.sub(r'!?\[([^\]]*)\]\([^)]*\)', r'\1', text)
    text = re.sub(r'(?m)^\s*#+\s*', '', text)
    return ' '.join(text.split())


def title_words(title):
    """The title as GitHub's search matches it: no quotes, brackets or trademark signs ("[PROTOTYPE]™" finds nothing)."""
    return ' '.join(re.sub(r'["\[\]™®©]', ' ', title).split())


def get(path, params):
    """One GitHub API read, cached for a day: (data, fetched_at)."""
    url = API + path + '?' + urllib.parse.urlencode(params)
    key = hashlib.sha1(url.encode('utf-8')).hexdigest()[:16]
    cached = cache_dir() / f'issues-{key}.json'
    if cached.exists() and time.time() - cached.stat().st_mtime < TTL:
        stored = json.loads(cached.read_text(encoding='utf-8'))
        if 'data' in stored:  # files from before comments were read hold only the parsed search
            return stored['data'], stored['fetched']
    online.require("Reading RPCS3's issues on GitHub needs the network.", 'issues')
    request = urllib.request.Request(url, headers={'Accept': 'application/vnd.github+json', 'User-Agent': 'ps3ctx'})
    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            data = json.load(response)
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
        reason = getattr(exc, 'reason', None) or exc
        raise ValueError(
            f"Could not read GitHub's issues ({reason}). Open the links in log summary's known_issues instead."
        ) from None
    fetched = time.strftime('%Y-%m-%d %H:%M', time.localtime())
    cache_dir().mkdir(parents=True, exist_ok=True)
    cached.write_text(json.dumps({'data': data, 'fetched': fetched}), encoding='utf-8')
    return data, fetched


def search(query):
    """One GitHub issue search: (issues without pull requests, fetched_at)."""
    data, fetched = get('/search/issues', {'q': query, 'per_page': 30, 'sort': 'updated'})
    items = [
        {
            'number': i['number'],
            'state': i['state'],
            'title': i['title'],
            'created': i['created_at'][:10],
            'updated': i['updated_at'][:10],
            'comments': i.get('comments', 0),
            'labels': [label['name'] for label in i.get('labels', [])],
            'url': i['html_url'],
            'body': plain(i.get('body') or '')[:BODY],
            'attachments': list(dict.fromkeys(ATTACHMENT.findall(i.get('body') or ''))),
        }
        for i in data.get('items', [])
        if 'pull_request' not in i
    ]
    return items, fetched


def newest_comments(number, count):
    """An issue's newest comments, newest last: what people found after the report (builds, workarounds, logs).
    Also the attachment links in the comments read, oldest first."""
    page = max(1, -(-count // 100))
    data, fetched = get(f'/repos/{REPO}/issues/{number}/comments', {'per_page': 100, 'page': page})
    found = [{'created': c['created_at'][:10], 'body': plain(c.get('body') or '')[:COMMENT]} for c in data]
    links = [u for c in data for u in ATTACHMENT.findall(c.get('body') or '')]
    return found[-COMMENTS:], fetched, list(dict.fromkeys(links))


def function_name(signature):
    """The function RPCS3 names in a fatal error's place, without return type or parameters, so builds compare:
    "bool VKGSRender::bind_texture_env(void)" and "bool VKGSRender::bind_texture_env()" are the same."""
    return signature.split('(', 1)[0].strip().rsplit(' ', 1)[-1]


def fatal_place(text):
    """(file:line, function) from a fatal error joined to its place, or (None, None)."""
    m = PLACE.search(text)
    return (m[1], function_name(m[2] or m[3])) if m else (None, None)


def scan(stream):
    """An RPCS3 log's build line and its first fatal errors, each joined to the place on its next line, and the
    guest PC each happened at (None when the line names none)."""
    build, fatals, pcs, joined, read = None, [], [], False, 0
    for data in stream:
        read += len(data)
        if read > SCAN_LIMIT:
            break
        line = data.decode('utf-8', 'replace').lstrip('﻿').rstrip('\r\n')  # RPCS3 logs open with a BOM
        if build is None and line.startswith('RPCS3 v'):
            build = line.split('|')[0].strip()
        if joined and line.startswith('(in file '):
            fatals[-1] += ' ' + line.strip()
        joined = False
        if len(fatals) < 3 and (m := FATAL_LINE.match(line)):
            fatals.append(m[2].strip())
            pcs.append(hex(int(m[1], 16)) if m[1] and int(m[1], 16) else None)
            joined = True
    return build, fatals, pcs


def attached_logs(url):
    """What one attached file shows: for each RPCS3 log in it (a zip can hold several), its build and fatal errors.
    The file is read as text and only those lines are kept; what it showed is cached for good."""
    key = hashlib.sha1(url.encode('utf-8')).hexdigest()[:16]
    cached = cache_dir() / f'attached2-{key}.json'  # 2: with each fatal error's PC
    if cached.exists():
        return json.loads(cached.read_text(encoding='utf-8'))
    name = urllib.parse.unquote(url.rsplit('/', 1)[-1])
    online.require('Reading a log attached to an RPCS3 issue needs the network.', 'issues')
    try:
        request = urllib.request.Request(url, headers={'User-Agent': 'ps3ctx'})
        with urllib.request.urlopen(request, timeout=60) as response:
            data = response.read(DOWNLOAD_LIMIT + 1)
        if len(data) > DOWNLOAD_LIMIT:
            return [{'name': name, 'url': url, 'error': 'larger than 40 MB, not read'}]
        if data[:2] == b'\x1f\x8b':
            streams = [(name, gzip.GzipFile(fileobj=io.BytesIO(data)))]
        elif data[:4] == b'PK\x03\x04':
            archive = zipfile.ZipFile(io.BytesIO(data))
            members = [i for i in archive.infolist() if i.filename.lower().endswith(('.log', '.txt', '.log.gz'))]
            streams = [
                (
                    f'{name}/{i.filename}',
                    gzip.GzipFile(fileobj=archive.open(i)) if i.filename.endswith('.gz') else archive.open(i),
                )
                for i in members[:4]
            ]
        else:
            streams = [(name, io.BytesIO(data))]
        found = []
        for label, stream in streams:
            build, fatals, pcs = scan(stream)
            if build:  # an RPCS3 log; other text files are not
                found.append({'name': label, 'url': url, 'build': build, 'fatals': fatals, 'pcs': pcs})
    except (urllib.error.URLError, TimeoutError, OSError, EOFError, zipfile.BadZipFile, ValueError) as exc:
        return [{'name': name, 'url': url, 'error': f'not read ({getattr(exc, "reason", None) or exc})'}]
    cache_dir().mkdir(parents=True, exist_ok=True)
    cached.write_text(json.dumps(found), encoding='utf-8')
    return found


# A build as RPCS3 names it: v0.0.38-18299-abcd1234; the number after the version counts builds.
BUILD = re.compile(r'v?(\d+\.\d+\.\d+)-(\d+)(?:-([0-9a-f]{6,}))?')
BUILDS = '/repos/RPCS3/rpcs3-binaries-win/releases/latest'  # the newest Windows build RPCS3 published


def build_age(build):
    """How far this log's RPCS3 build is behind the newest published one: a dict, or None when either is unknown."""
    mine = BUILD.search(build or '')
    if not mine:
        return None
    release, _ = get(BUILDS, {})
    newest = next(
        (m for text in (release.get('name'), release.get('tag_name'), release.get('body')) if (m := BUILD.search(text or ''))),
        None,
    )
    if not newest:
        return None
    behind = int(newest[2]) - int(mine[2])
    published = (release.get('published_at') or '')[:10]
    return {
        'build': mine[0],
        'newest_build': newest[0],
        'newest_published': published,
        'builds_behind': max(behind, 0),
    }


def known_issues(title, serial):
    """RPCS3 issues whose title names the game, or that mention its serial: open first, then the ones that name the
    serial (a title word can match other games), newest first. The first open ones carry their newest comments."""
    queries = []
    if title and (words := title_words(title)):
        queries.append((f'repo:{REPO} is:issue in:title "{words}"', False))
    if serial:
        queries.append((f'repo:{REPO} is:issue {serial}', True))
    found, fetched = {}, []
    for query, by_serial in queries:
        items, when = search(query)
        fetched.append(when)
        for item in items:
            found.setdefault(item['number'], dict(item, names_serial=False))['names_serial'] |= by_serial
    issues = sorted(found.values(), key=lambda i: i['updated'], reverse=True)
    issues.sort(key=lambda i: (i['state'] != 'open', not i['names_serial']))
    for issue in [i for i in issues if i['state'] == 'open' and i['comments']][:OPEN_WITH_COMMENTS]:
        issue['newest_comments'], when, links = newest_comments(issue['number'], issue['comments'])
        issue['attachments'] = list(dict.fromkeys(issue['attachments'] + links))
        fetched.append(when)
    # The logs other players attached: their fatal errors can be compared with this run's, which the reports'
    # words (a black screen, the game stops responding) cannot.
    for issue in [i for i in issues if i['state'] == 'open' and i['attachments']][:OPEN_WITH_LOGS]:
        logs = []
        newest = issue['attachments'][::-1]
        named = [u for u in newest if 'log' in u.rsplit('/', 1)[-1].lower()]  # RPCS3.log.gz before save data
        for url in (named + [u for u in newest if u not in named])[:LOGS_PER_ISSUE]:
            logs += attached_logs(url)
        issue['attached_logs'] = logs
    for issue in issues:
        issue.pop('attachments', None)
    return issues, [q for q, _ in queries], min(fetched) if fetched else None
