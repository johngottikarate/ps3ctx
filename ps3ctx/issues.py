"""Known RPCS3 issues for a game, from GitHub's public issue search.

The only network call in ps3ctx. It sends the game's title and serial from the log header, and then asks for the
newest comments of the open issues it found by their public numbers; nothing else (no token, no log content). Each
answer is kept for a day in the cache folder so repeated questions stay offline.
"""

import hashlib
import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request

from .index import cache_dir

API = 'https://api.github.com'
REPO = 'RPCS3/rpcs3'
TTL = 24 * 3600
BODY = 1000  # characters of an issue's opening text
COMMENTS = 3  # newest comments read for each open issue
COMMENT = 400  # characters of each comment
OPEN_WITH_COMMENTS = 5  # open issues whose comments are read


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
        }
        for i in data.get('items', [])
        if 'pull_request' not in i
    ]
    return items, fetched


def newest_comments(number, count):
    """An issue's newest comments, newest last: what people found after the report (builds, workarounds, logs)."""
    page = max(1, -(-count // 100))
    data, fetched = get(f'/repos/{REPO}/issues/{number}/comments', {'per_page': 100, 'page': page})
    found = [{'created': c['created_at'][:10], 'body': plain(c.get('body') or '')[:COMMENT]} for c in data]
    return found[-COMMENTS:], fetched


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
        issue['newest_comments'], when = newest_comments(issue['number'], issue['comments'])
        fetched.append(when)
    return issues, [q for q, _ in queries], min(fetched) if fetched else None
