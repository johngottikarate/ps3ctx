"""Known RPCS3 issues for a game, from GitHub's public issue search.

The only network call in ps3ctx. It sends the game's title and serial from the log header, nothing else (no
token, no log content), and keeps each answer for a day in the cache folder so repeated questions stay offline.
"""

import hashlib
import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request

from .index import cache_dir

API = 'https://api.github.com/search/issues'
REPO = 'RPCS3/rpcs3'
TTL = 24 * 3600


def plain(text):
    """An issue's opening text as one line: links and images as their text, no heading marks."""
    text = re.sub(r'!?\[([^\]]*)\]\([^)]*\)', r'\1', text)
    text = re.sub(r'(?m)^\s*#+\s*', '', text)
    return ' '.join(text.split())


def search(query):
    """One GitHub issue search, cached for a day: (issues, fetched_at)."""
    key = hashlib.sha1(query.encode('utf-8')).hexdigest()[:16]
    path = cache_dir() / f'issues-{key}.json'
    if path.exists() and time.time() - path.stat().st_mtime < TTL:
        stored = json.loads(path.read_text(encoding='utf-8'))
        return stored['items'], stored['fetched']
    url = API + '?' + urllib.parse.urlencode({'q': query, 'per_page': 30, 'sort': 'updated'})
    request = urllib.request.Request(url, headers={'Accept': 'application/vnd.github+json', 'User-Agent': 'ps3ctx'})
    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            data = json.load(response)
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
        reason = getattr(exc, 'reason', None) or exc
        raise ValueError(
            f"Could not read GitHub's issue search ({reason}). Open the links in log summary's known_issues instead."
        ) from None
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
            'body': plain(i.get('body') or '')[:400],
        }
        for i in data.get('items', [])
        if 'pull_request' not in i
    ]
    fetched = time.strftime('%Y-%m-%d %H:%M', time.localtime())
    cache_dir().mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({'items': items, 'fetched': fetched}), encoding='utf-8')
    return items, fetched


def known_issues(title, serial):
    """RPCS3 issues whose title names the game, or that mention its serial: open first, newest first."""
    queries = []
    if title:
        queries.append(f'repo:{REPO} is:issue in:title "{title.replace(chr(34), "")}"')
    if serial:
        queries.append(f'repo:{REPO} is:issue {serial}')
    found, fetched = {}, []
    for query in queries:
        items, when = search(query)
        fetched.append(when)
        for item in items:
            found.setdefault(item['number'], item)
    issues = sorted(found.values(), key=lambda i: i['updated'], reverse=True)
    issues.sort(key=lambda i: i['state'] != 'open')
    return issues, queries, min(fetched) if fetched else None
