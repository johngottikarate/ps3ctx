"""Whether ps3ctx may use the network. It is off unless the user turns it on.

Off by default, ps3ctx makes no network calls at all. Three switches turn it on:
- `--online` on one command, for that run only;
- `ps3ctx online on`, kept in a config file (`ps3ctx online off` turns it off again);
- the environment variable PS3CTX_ONLINE=1 (0 turns it off and wins over the config file), the easy switch for an MCP
  server's launch settings.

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
forced = False  # set by --online for this run


def config_path():
    root = os.environ.get('APPDATA')
    return (Path(root) if root else Path.home() / '.config') / 'ps3ctx' / 'config.json'


def config():
    try:
        return json.loads(config_path().read_text(encoding='utf-8'))
    except (OSError, ValueError):
        return {}


def enabled():
    """Whether network use is on: --online, then PS3CTX_ONLINE, then the config file; off when none says on."""
    if forced:
        return True
    value = os.environ.get(ENV, '').strip().lower()
    if value in ON:
        return True
    if value in OFF:
        return False
    return config().get('online') is True


HOW = (
    'ps3ctx makes no network calls unless they are turned on: add --online to the command, run `ps3ctx online on` '
    'to keep them on, or set PS3CTX_ONLINE=1 in the environment (for an MCP server, in its launch settings).'
)


def require(what):
    """Stop before a network call when network use is off."""
    if not enabled():
        raise ValueError(f'skipped: needs --online. {what} {HOW}')


def main(argv):
    """`ps3ctx online [on|off]`: show or set the kept switch, and list every server ps3ctx can contact."""
    if argv and argv[0] in ('on', 'off'):
        path = config_path()
        settings = config()
        settings['online'] = argv[0] == 'on'
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(settings, indent=1), encoding='utf-8')
    elif argv:
        raise SystemExit('usage: ps3ctx online [on|off]')
    value = os.environ.get(ENV, '').strip().lower()
    source = (
        f'{ENV}={os.environ[ENV]}'
        if value in ON + OFF
        else f'the config file {config_path()}'
        if 'online' in config()
        else 'the default'
    )
    print(f'network use: {"on" if enabled() else "off"} (from {source})')
    print('servers ps3ctx can contact when it is on:')
    for host, use in ENDPOINTS:
        print(f'  {host}: {use}')
