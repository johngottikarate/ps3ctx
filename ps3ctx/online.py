# SPDX-License-Identifier: GPL-2.0-only
"""Whether ps3ctx may use the network. It is off unless the user turns it on.

Off by default, ps3ctx makes no network calls at all. Three switches turn it on:
- `--online` on one command, for that run only;
- `ps3ctx online on`, kept in a config file (`ps3ctx online off` turns it off again);
- the environment variable PS3CTX_ONLINE=1 (0 turns it off and wins over the config file), the easy switch for an MCP
  server's launch settings.
The config file and the variable also take a list of features instead of on: `disc` (the IRD check, evidence from
the disc itself) and `issues` (the known-issue lookup). PS3CTX_ONLINE=disc keeps the known-issue lookup off and the
disc check on.

Every place that contacts a server calls require() first, and ENDPOINTS lists every server it can contact.
"""

import json
import os
from pathlib import Path

ENV = 'PS3CTX_ONLINE'
ON = ('1', 'on', 'yes', 'true')
OFF = ('0', 'off', 'no', 'false')
# Every server ps3ctx can contact, and what it sends there.
ENDPOINTS = [
    (
        'api.github.com',
        "`issues` (MCP known_issues): searches RPCS3's public issues for the game's title and serial, reads the "
        "comments of the issues it found, and reads which RPCS3 build is newest (RPCS3's public release list) to say "
        "how far behind the log's build is. No token, no log content.",
    ),
    (
        'github.com',
        '`issues` (MCP known_issues): downloads a few RPCS3 logs attached to those issues to read their fatal '
        'errors. `disc` (MCP disc_files): downloads the disc\'s IRD file from the public IRD database by its serial.',
    ),
    (
        'flexby420.github.io',
        '`disc` (MCP disc_files): reads the public IRD database\'s list of discs (which serials have IRD files).',
    ),
]
FEATURES = ('issues', 'disc')
forced = False  # set by --online for this run


def config_path():
    root = os.environ.get('APPDATA')
    return (Path(root) if root else Path.home() / '.config') / 'ps3ctx' / 'config.json'


def config():
    try:
        return json.loads(config_path().read_text(encoding='utf-8'))
    except (OSError, ValueError):
        return {}


def features(value):
    """The features a switch value turns on: all for on, none for off, else the ones it lists (comma-separated)."""
    if value is True or (isinstance(value, str) and value.strip().lower() in ON):
        return set(FEATURES)
    if not value or value is False or (isinstance(value, str) and value.strip().lower() in OFF):
        return set()
    items = value if isinstance(value, list) else value.split(',')
    return {f.strip().lower() for f in items} & set(FEATURES)


def enabled(feature=None):
    """Whether network use is on (for a feature, or for any): --online, then PS3CTX_ONLINE, then the config file;
    off when none says on."""
    if forced:
        return True
    value = os.environ.get(ENV, '').strip()
    on = features(value) if value else features(config().get('online'))
    return bool(on) if feature is None else feature in on


HOW = (
    'ps3ctx makes no network calls unless they are turned on: add --online to the command, run `ps3ctx online on` '
    'to keep them on, or set PS3CTX_ONLINE=1 in the environment (for an MCP server, in its launch settings).'
)


NAMES = {'issues': 'the known-issue lookup (issues, MCP known_issues)', 'disc': 'the disc check (disc, MCP disc_files)'}


def others_on(feature):
    """The other network features that are on, so a feature that is off is not read as all of them off."""
    on = [NAMES[f] for f in FEATURES if f != feature and enabled(f)]
    return f" Network use is on here for {' and '.join(on)}." if on else ''


def require(what, feature):
    """Stop before a network call when network use is off for this feature."""
    if not enabled(feature):
        raise ValueError(
            f'skipped: needs --online. {what} {HOW} (PS3CTX_ONLINE={feature} turns on only this.)' + others_on(feature)
        )


def main(argv):
    """`ps3ctx online [on|off]`: show or set the kept switch, and list every server ps3ctx can contact."""
    if argv and (argv[0] in ('on', 'off') or features(argv[0])):
        path = config_path()
        settings = config()
        settings['online'] = argv[0] == 'on' if argv[0] in ('on', 'off') else sorted(features(argv[0]))
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(settings, indent=1), encoding='utf-8')
    elif argv:
        raise SystemExit('usage: ps3ctx online [on|off|disc|issues|disc,issues]')
    source = (
        f'{ENV}={os.environ[ENV]}'
        if os.environ.get(ENV, '').strip()
        else f'the config file {config_path()}'
        if 'online' in config()
        else 'the default'
    )
    on = [f for f in FEATURES if enabled(f)]
    state = 'off' if not on else 'on' if len(on) == len(FEATURES) else 'on for ' + ', '.join(on)
    print(f'network use: {state} (from {source})')
    print('servers ps3ctx can contact when it is on:')
    for host, use in ENDPOINTS:
        print(f'  {host}: {use}')
