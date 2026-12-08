# ps3ctx

ps3ctx turns what a PS3 game leaves behind in [RPCS3](https://github.com/RPCS3/rpcs3) into short answers with sources: the RPCS3 log, the decrypted EBOOT, freeze stack dumps and packet captures. It was built to find out why *Blitz: The League II* froze online, and it is now tested blind on other games. It runs as a command-line tool and as an MCP server, so an AI assistant (Claude Code, Codex) can ask it "why did it freeze?" instead of reading a 150,000-line log.

Every answer cites where it came from: an event's line in the log (`[line 110593]`), the EBOOT (`[elf]`), RPCS3's import table (`[nid]`) or a heuristic (`[heuristic]`). IP addresses and user names are masked.

## What it reads

| Input | Commands | What you get |
|---|---|---|
| RPCS3 log | `log summary`, `timeline`, `quiet`, `threads`, `calls`, `search`, `issues`, `loops`, `rate`, `perf`, `files`, `mem` | The game, its serial and the settings in effect (audio and microphone too); where to check whether it is a known RPCS3 bug for that game; threads that went quiet, and each thread's first and last line, longest silence and last message; every syscall's rate around a hang; repeating loops; frame rate; CPU (with pinned cores) and RAM; files, movies and saves; memory faults traced to the mapping that held the address; RPCS3's own warnings and crash state; the syscalls that stopped at a hang and the ones that kept going; the game's own console messages; known problems recognised from the log alone |
| Decrypted EBOOT | `index`, `at`, `fn`, `xrefs`, `imports`, `strings`, `spu` | Functions, callers, string and global references (TOC- and `.bss`-aware), named imports, embedded SPU programs |
| Freeze stack dump (cdb) | `stuck`, `snap` | Host and guest threads classified (parked, lock wait, running), joined to the log and the EBOOT, matched against known freeze signatures |
| Packet capture | `net index`, `net summary`, `net gaps`, `net seq`, `net changes` | Flows, gaps, sequence counters and traffic changes, on the same clock as the log |

The log reader works from RPCS3's own logging, so it works for any game. Only the `match` labels in `signatures.json` and the patch notes in `patches.json` are about Blitz.

## Quick start

Python 3.10 or newer. From the repo folder:

    python -m pip install -r ps3ctx/requirements.txt
    python -m ps3ctx log summary "path\to\RPCS3.log"
    python -m ps3ctx quiet
    python -m ps3ctx timeline --from 6:00 --to 6:15

For an EBOOT (decrypted):

    python -m ps3ctx index EBOOT.elf
    python -m ps3ctx fn 0x52248c
    python -m ps3ctx xrefs "cellAudioPortOpen"

Caches live in `%LOCALAPPDATA%\ps3ctx`. Your files never leave the machine. The one network call is `issues` (MCP `known_issues`): it sends the game's title and serial from the log header to GitHub's public issue search, then reads the found issues' comments and up to nine RPCS3 logs other players attached to them, keeping only their build and fatal-error lines. Nothing from your files is sent; answers are kept for a day.

## Using it from an AI assistant (MCP)

`python -m ps3ctx mcp` serves 26 tools over stdio with no extra dependencies. Each tool runs the matching CLI command and returns its text, 40 lines unless the call asks for more (up to 400). Start with `case_open` on a folder that holds the run's files (`RPCS3.log`, `EBOOT.elf`, a cdb stack dump, captures).

Claude Code (`.mcp.json`):

    {"mcpServers": {"ps3ctx": {"command": "python", "args": ["-m", "ps3ctx", "mcp"], "env": {"PYTHONPATH": "<repo folder>"}}}}

Codex (`config.toml`):

    [mcp_servers.ps3ctx]
    command = "python"
    args = ["-m", "ps3ctx", "mcp"]
    env = { PYTHONPATH = "<repo folder>" }

## How it was tested

- **58 synthetic tests**: `python -m unittest discover -s ps3ctx/tests`.
- **54 real-file acceptance checks** on Blitz, Split/Second, Saints Row 2, Tales of Xillia, Prototype and Need for Speed: ProStreet logs, an EBOOT, cdb dumps and captures: `python -m ps3ctx.tests.acceptance_local`. Only names, SHA-1s, counts and times are committed; the files stay on the machine that made them, so the checks skip what you do not have. Each new feature is checked by turning it off and watching its check fail.
- **Blind tests**: a fresh AI session gets only a case folder and the MCP server, and its diagnosis is graded against a key sealed before the run. Every raw-log read it needed became a feature. Seven cases, eighteen runs, 6.5 to 10 out of 10. The latest, the Prototype rerun, scored 8.5 with no raw-log reads, but ruled out the matching RPCS3 issue because its reports describe a black screen, not a fatal error; `known_issues` now compares the fatal errors in the issues' attached logs. See [blind testing](docs/blind-testing.md).

## Docs

- [Reference](docs/reference.md): every command, event type and option.
- [What it found](docs/case-studies.md): the Blitz freezes, Split/Second and Saints Row 2.
- [Blind testing](docs/blind-testing.md): the method and every run.
- [Acceptance checks](ps3ctx/tests/ACCEPTANCE.md): each real-file check and its result.
- [Roadmap](docs/roadmap.md): open gaps and next steps.
- [Build log](docs/build-log.md): how it was built, phase by phase.

## Privacy

Never commit logs, EBOOTs, dumps, captures, keys or account data: they hold game code and personal details. The `.gitignore` keeps the usual ones out. Local-only files in the cache folder: `roles.json` (names for IP addresses), `redact.txt` (literals to hide), `acceptance-paths.json` (where your test files are) and `snapshot-config.json`.

## Origin and credits

Built by **Jonny** with Claude (Anthropic) while getting *Blitz: The League II* to play online in RPCS3, first inside a private repo (moved here from its commit 02fddb0; the earlier history and pull requests stay there). It stands on RPCS3: its logs, its symbol names and its source.

## License

`ps3ctx/spu.py` is ported from RPCS3's SPU decoder (`SPUOpcodes.h`, `SPUDisAsm`) and is GPL-2.0-only, like RPCS3 (`ps3ctx/RPCS3-LICENSE.txt`). `ps3ctx/nids.json` is generated by `ps3ctx/generate_nids.py` from RPCS3 revision ee50b804. No license has been chosen for the rest yet.
